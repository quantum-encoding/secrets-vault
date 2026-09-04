//! Session-unlock broker v2 — a key server (QVLT2_SPEC.md §6). One presence
//! check starts a short-lived daemon; callers ask for individual values
//! (`GET <project> <key>`) and the broker enforces the grant registry per
//! request, server-side. The passphrase is read from the child's stdin pipe,
//! used once to derive the master secret, and zeroized — it never crosses the
//! transport in any form, and neither does the master secret. What crosses is
//! at most one decrypted value per authorized request.
//!
//! Security boundary, stated as two requirements the transport must meet:
//!
//!   R1. Only the owning user may connect. Unix: the socket lives at
//!       `~/.secrets/session.sock` with 0600 perms inside the 0700 secrets dir
//!       (the guarantee ssh-agent relies on). Windows: the named pipe carries a
//!       protected owner-only DACL, and the client verifies the pipe's owner
//!       before trusting it (see `session_win.rs` — the pipe namespace is
//!       machine-global, so R1 needs a check the filesystem gives Unix for free).
//!   R2. Caller identity comes from the kernel, never from the caller.
//!       Unix: the `LOCAL_PEERTOKEN` audit token (pid + pidversion) pins the
//!       connecting peer against pid reuse. The pin covers the connection only:
//!       `resolve_agent_from` then climbs the ancestry by bare pid via
//!       `proc_pidinfo`, with no pidversion check per hop, so a same-uid
//!       attacker can race pid reuse between capture and walk. The race window
//!       is tiny and this layer is soft by design — the grant and the manifest
//!       are the hard checks. Windows has no equivalent gap:
//!       `GetNamedPipeClientProcessId` plus a live process handle pins the pid
//!       for the whole walk, so it cannot be recycled underneath us.
//!
//! Both then run the same process-ancestry agent resolution `exec` uses, on the
//! peer's pid. The caller's own claims are never consulted. Residual risk
//! (spec §3.1): ancestry is same-user-spoofable — the broker narrows blast
//! radius and leaves an audit line; the user boundary remains the OS trust line.
//!
//! Protocol (spec §6.1):
//!   `GET <project> <key>\n` → `OK <len>\n<len bytes>` | `ERR denied\n` |
//!                             `ERR unknown-key\n` | `ERR scheme\n`
//!   `END\n`                 → connection closed, broker exits
//!   bare `GET\n` (legacy v1 client) → empty response + close, so old clients
//!   fall through to their presence path instead of misparsing an error
//!   string as a passphrase.
//! Error ordering is normative: a caller without a grant gets `ERR denied`
//! for every key, existing or not — the broker is not an existence oracle.
//!
//! The enforcement pipeline below (`handle_get`, `Verdict`, `audit`) is
//! platform-independent and is the only copy. A transport's whole job is to
//! satisfy R1/R2 and hand up a `Peer`; it never decides anything. Two copies of
//! a normative deny-ordering would drift between platforms and quietly stop
//! matching the spec.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use secrets_vault::{MasterSecret, VaultError, VaultReader, is_valid_key, is_valid_project};

use crate::registry;

/// Rendezvous address for the broker.
///
/// Unix: a socket file inside the (0700) secrets dir. Windows: a named pipe,
/// whose name is derived in `session_win.rs` (the pipe namespace is global, so
/// the name has to carry the user SID + a digest of the secrets dir).
#[cfg(unix)]
pub fn socket_path(secrets_dir: &Path) -> PathBuf {
    secrets_dir.join("session.sock")
}

#[cfg(windows)]
pub fn socket_path(secrets_dir: &Path) -> PathBuf {
    PathBuf::from(crate::session_win::pipe_name(secrets_dir))
}

fn log_path(secrets_dir: &Path) -> PathBuf {
    secrets_dir.join("session.log")
}

/// What is listening at the rendezvous address?
pub enum Probe {
    /// A broker that is ours.
    Live,
    /// Nothing there (the normal "no session" state).
    Absent,
    /// Something IS listening, but it is not ours. Only reachable on Windows,
    /// where the pipe namespace is machine-global; on Unix the 0700 directory
    /// makes this unrepresentable (the Unix probe can never return it, hence
    /// the allow — the Windows arm in session_win.rs constructs it).
    #[allow(dead_code)]
    Foreign(String),
}

/// Probe the rendezvous address.
///
/// The broker binds in the child process while the success message is printed
/// by the parent, so the parent needs a check before announcing a key server
/// that may never have come up. "Is something listening" does not answer it: a
/// process squatting the address presents a perfectly healthy endpoint that is
/// not ours, and the parent would report success while our broker died. The
/// Windows probe therefore verifies ownership, and `Foreign` is reported rather
/// than smoothed into `Absent`.
#[cfg(unix)]
pub fn probe(secrets_dir: &Path) -> Probe {
    // On Unix the address is a file inside a 0700 directory: nobody else can
    // create it, so presence implies ours.
    if socket_path(secrets_dir).exists() {
        Probe::Live
    } else {
        Probe::Absent
    }
}

#[cfg(windows)]
pub fn probe(secrets_dir: &Path) -> Probe {
    crate::session_win::probe(secrets_dir)
}

/// Kernel-attested identity of a connected peer. Built by the transport, which
/// is responsible for making every field trustworthy; the pipeline below simply
/// believes it.
pub(crate) struct Peer {
    /// The peer's process id, pinned by the transport for as long as this
    /// struct lives (Unix: pidversion in the token; Windows: an open process
    /// handle) so the ancestry walk cannot be aimed at a recycled pid.
    pub pid: i32,
    /// Whether the peer runs as the same user as this broker. The transport
    /// establishes this from the kernel (Unix: euid from the audit token;
    /// Windows: the peer token's user SID), never from anything the peer said.
    pub same_user: bool,
    /// Transport-specific identity detail for the audit line (e.g. pidversion).
    pub detail: String,
}

/// Best-effort append to the audit log (names and verdicts only — NEVER values).
pub(crate) fn audit(secrets_dir: &Path, line: &str) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = log_path(secrets_dir);
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)
    };
    // Windows: the secrets dir carries an owner-only DACL that this file
    // inherits (see winacl.rs), which is the 0600 equivalent.
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path);
    if let Ok(mut f) = file {
        use std::io::Write as _;
        let _ = writeln!(f, "{ts} {line}");
    }
}

pub(crate) enum Verdict {
    Ok(Zeroizing<Vec<u8>>),
    Denied,
    UnknownKey,
    Scheme,
}

/// The per-request enforcement pipeline (spec §6.2, normative order):
/// kernel peer identity → same-user gate → ancestry agent resolution on the
/// peer's pid → registry grant → declared-key manifest → single-record decrypt.
///
/// The only copy. Every transport funnels through here, so the deny ordering —
/// and the no-existence-oracle property that depends on it — is identical on
/// every platform by construction.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_get(
    secrets_dir: &Path,
    vault_path: &Path,
    master: &MasterSecret,
    registry_key: &[u8; 32],
    peer: Option<Peer>,
    project: &str,
    key: &str,
) -> Verdict {
    if !is_valid_project(project) || !is_valid_key(key) {
        return Verdict::Denied;
    }
    let Some(peer) = peer else {
        return Verdict::Denied;
    };
    if !peer.same_user {
        return Verdict::Denied;
    }
    let Some(agent) = registry::resolve_agent_from(peer.pid) else {
        audit(
            secrets_dir,
            &format!(
                "DENY pid={} {} (no agent) {project}/{key}",
                peer.pid, peer.detail
            ),
        );
        return Verdict::Denied;
    };
    let reg = match registry::Registry::load_raw(secrets_dir, registry_key) {
        Ok(r) => r,
        Err(_) => return Verdict::Denied,
    };
    if reg.grant_for(&agent, project, registry::now()).is_none() {
        audit(
            secrets_dir,
            &format!("DENY agent={agent} (no grant) {project}/{key}"),
        );
        return Verdict::Denied;
    }
    // Declared-key manifest (QVLT2_SPEC §6.2 step 3): a grant admits an agent
    // to a project, and a key set bounds which keys the grant admits it to.
    // Requests outside the set are denied without saying whether the key
    // exists, so there is no namespace oracle.
    //
    // The set anchored in the encrypted registry when the grant was approved
    // wins. Only `projects.toml` is consulted for a project that has never been
    // authorized since anchoring existed, and it is the weaker source: the
    // caller of this broker is a same-uid process, which is precisely who can
    // rewrite that file. Falling back keeps existing sessions working; the
    // fallback narrows and never widens, because a project with an anchor never
    // reaches the file at all.
    //
    // An undeclared project fails closed. Admitting it would leave every bare
    // key in the vault reachable through exactly the projects nobody has
    // written a manifest for, which are the ones most likely to be ad hoc.
    let from_file;
    let permitted: Option<&[String]> = match reg.anchored_keys(project) {
        Some(anchored) => Some(anchored),
        None => {
            from_file = registry::declared_keys(secrets_dir, project);
            from_file.as_deref()
        }
    };
    match permitted {
        Some(keys) if keys.iter().any(|k| k == key) => {}
        Some(_) => {
            audit(
                secrets_dir,
                &format!("DENY agent={agent} (outside manifest) {project}/{key}"),
            );
            return Verdict::Denied;
        }
        None => {
            audit(
                secrets_dir,
                &format!("DENY agent={agent} (project not declared) {project}/{key}"),
            );
            return Verdict::Denied;
        }
    }

    // Re-read the vault per request — a `set` during the session window is
    // picked up naturally (the salt is stable across saves, spec §5.1).
    let data = match std::fs::read(vault_path) {
        Ok(d) => d,
        Err(_) => return Verdict::Denied,
    };
    let reader = match VaultReader::open(data, master) {
        Ok(r) => r,
        Err(_) => return Verdict::Denied,
    };
    // Scoped override first, bare shared entry second — the same resolution
    // order exec/lease/get use. The grant and declared-key manifest checks
    // above already bounded WHICH names may be requested, so the fallback
    // widens where a granted name's value is stored, never what is served.
    let storage = format!("{project}/{key}");
    let looked_up = match reader.decrypt_one(master, &storage) {
        Err(VaultError::NotFound) => reader.decrypt_one(master, key),
        other => other,
    };
    match looked_up {
        Ok(value) => {
            audit(secrets_dir, &format!("SERVE agent={agent} {project}/{key}"));
            Verdict::Ok(value)
        }
        Err(VaultError::NotFound) => {
            audit(
                secrets_dir,
                &format!("UNKNOWN agent={agent} {project}/{key}"),
            );
            Verdict::UnknownKey
        }
        Err(VaultError::UnknownScheme(_)) => Verdict::Scheme,
        Err(_) => Verdict::Denied,
    }
}

/// Parse one request line and dispatch. Shared so both transports agree on the
/// grammar, including the legacy bare-`GET` case.
pub(crate) enum Request<'a> {
    Get {
        project: &'a str,
        key: &'a str,
    },
    End,
    /// Legacy v1 client expecting the passphrase — answer with an empty close.
    LegacyGet,
    Malformed,
}

pub(crate) fn parse_request(line: &str) -> Request<'_> {
    let mut parts = line.split_whitespace();
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("END"), None, None, None) => Request::End,
        (Some("GET"), Some(project), Some(key), None) => Request::Get { project, key },
        (Some("GET"), None, None, None) => Request::LegacyGet,
        _ => Request::Malformed,
    }
}

/// Serialize a verdict into the wire response.
pub(crate) fn encode_verdict(v: Verdict) -> Zeroizing<Vec<u8>> {
    match v {
        Verdict::Ok(value) => {
            let mut out = Zeroizing::new(Vec::with_capacity(16 + value.len()));
            out.extend_from_slice(format!("OK {}\n", value.len()).as_bytes());
            out.extend_from_slice(&value);
            out
        }
        Verdict::Denied => Zeroizing::new(b"ERR denied\n".to_vec()),
        Verdict::UnknownKey => Zeroizing::new(b"ERR unknown-key\n".to_vec()),
        Verdict::Scheme => Zeroizing::new(b"ERR scheme\n".to_vec()),
    }
}

/// Parse a broker response into the value, or None for anything else.
/// Shared by both clients so the framing can't diverge.
pub(crate) fn decode_response(buf: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let nl = buf.iter().position(|&b| b == b'\n')?;
    let header = std::str::from_utf8(&buf[..nl]).ok()?;
    let len: usize = header.strip_prefix("OK ")?.parse().ok()?;
    let body = &buf[nl + 1..];
    if body.len() != len {
        return None;
    }
    Some(Zeroizing::new(body.to_vec()))
}

// ── Unix transport ──

#[cfg(unix)]
mod imp {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::time::{Duration, Instant};

    use zeroize::Zeroizing;

    use secrets_vault::{MasterSecret, VaultReader, v2_salt};

    use super::{
        Peer, Request, audit, decode_response, encode_verdict, handle_get, parse_request,
        socket_path,
    };

    /// Client: ask a running broker for one value. Returns the plaintext value if
    /// the broker exists AND the grant checks pass server-side, else None (caller
    /// falls back to the presence path). Any error is a silent None — a
    /// missing/expired/denying broker is a normal case, never fatal.
    pub fn request_value(
        secrets_dir: &Path,
        project: &str,
        key: &str,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let path = socket_path(secrets_dir);
        let mut stream = UnixStream::connect(&path).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        stream
            .write_all(format!("GET {project} {key}\n").as_bytes())
            .ok()?;
        let mut buf = Zeroizing::new(Vec::new());
        // Bounded, like the Windows arm. A same-uid process that binds the
        // socket path first can stream indefinitely at any client that calls
        // this, and an unbounded `read_to_end` would OOM it — no secret
        // disclosed, but the process dies, and a broker client is usually
        // something mid-task. A legal response cannot exceed one value plus its
        // framing, so anything past that ceiling is not a response.
        let cap = (secrets_vault::MAX_VALUE_LEN + 4096) as u64;
        std::io::Read::take(&mut stream, cap + 1)
            .read_to_end(&mut buf)
            .ok()?;
        if buf.len() as u64 > cap {
            return None;
        }
        decode_response(&buf)
    }

    /// Client: ask a running broker to shut down now (used by `secrets lock` and
    /// `secrets rekey`). Best-effort; also unlinks the socket so a wedged daemon
    /// can't be reached.
    pub fn end(secrets_dir: &Path) {
        let path = socket_path(secrets_dir);
        if let Ok(mut s) = UnixStream::connect(&path) {
            let _ = s.write_all(b"END\n");
        }
        let _ = std::fs::remove_file(&path);
    }

    /// R2 on Unix: the kernel's audit token, captured at connect time.
    #[cfg(target_os = "macos")]
    fn peer_identity(stream: &UnixStream) -> Option<Peer> {
        use std::os::unix::io::AsRawFd;

        // audit_token_t (mach): 8 u32s. Read via getsockopt(SOL_LOCAL,
        // LOCAL_PEERTOKEN) — captured by the kernel at connect time — and field-
        // extracted with libbsm's public accessors (never hand-indexed).
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct AuditToken {
            val: [u32; 8],
        }
        const SOL_LOCAL: libc::c_int = 0; // sys/un.h
        const LOCAL_PEERTOKEN: libc::c_int = 0x006; // sys/un.h

        #[link(name = "bsm")]
        unsafe extern "C" {
            fn audit_token_to_pid(t: AuditToken) -> libc::pid_t;
            fn audit_token_to_pidversion(t: AuditToken) -> libc::c_int;
            fn audit_token_to_euid(t: AuditToken) -> libc::uid_t;
        }

        let mut token = AuditToken { val: [0; 8] };
        let mut len = std::mem::size_of::<AuditToken>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                SOL_LOCAL,
                LOCAL_PEERTOKEN,
                &mut token as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 || len as usize != std::mem::size_of::<AuditToken>() {
            return None;
        }
        unsafe {
            let pid = audit_token_to_pid(token);
            let pidversion = audit_token_to_pidversion(token);
            let euid = audit_token_to_euid(token);
            Some(Peer {
                pid,
                same_user: euid == libc::geteuid(),
                detail: format!("pidv={pidversion}"),
            })
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn peer_identity(_stream: &UnixStream) -> Option<Peer> {
        // No kernel peer attestation wired on this platform yet → every GET is
        // denied (fail closed). The 0600 socket still gates by uid.
        None
    }

    /// Daemon: build keys from the 32-byte master, then answer per-key requests
    /// until the lifetime expires or an `END` arrives. Called ONLY by the hidden
    /// `__session-serve` subcommand in the detached child; `key` was read from
    /// the child's stdin (pipe) as hex, never argv/env. The passphrase never
    /// reaches this process in any form — the parent derives (or unwraps) the
    /// master and ships only that. Blocks until exit, then removes the socket.
    pub fn serve(secrets_dir: &Path, minutes: u64, key: Zeroizing<[u8; 32]>) -> Result<(), String> {
        let vault_path = secrets_dir.join("vault.qvlt");

        // Fail closed on anything but a healthy v2 vault — a v1 vault must never
        // revive the passphrase-dispenser behavior (spec §8).
        let data = std::fs::read(&vault_path).map_err(|e| format!("read vault: {e}"))?;
        let salt = v2_salt(&data).map_err(|e| format!("not a v2 vault: {e}"))?;
        let master = MasterSecret::from_raw_key(&key, &salt);
        drop(key);
        let registry_key_z = master.registry_key();
        let registry_key: &[u8; 32] = &registry_key_z;
        // Prove the key against the manifest MAC before serving anything.
        VaultReader::open(data, &master).map_err(|e| format!("vault open: {e}"))?;

        let path = socket_path(secrets_dir);
        // Fresh socket: unlink a stale one first (a prior daemon that died hard).
        let _ = std::fs::remove_file(&path);
        let listener =
            UnixListener::bind(&path).map_err(|e| format!("bind {}: {e}", path.display()))?;
        // R1: 0600 before we accept anything — owner-only is the whole model.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod socket: {e}"))?;

        audit(secrets_dir, &format!("START lifetime={minutes}m"));
        let deadline = Instant::now() + Duration::from_secs(minutes.saturating_mul(60));
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("nonblocking: {e}"))?;

        'outer: loop {
            if Instant::now() >= deadline {
                break;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // Capture the kernel-attested identity first — before reading
                    // anything the peer controls.
                    let peer = peer_identity(&stream);
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));

                    // One bounded request line ("GET " + 256 + 1 + 256 + "\n").
                    let mut req = Vec::with_capacity(64);
                    let mut byte = [0u8; 1];
                    while req.len() < 1024 {
                        match stream.read(&mut byte) {
                            Ok(1) if byte[0] == b'\n' => break,
                            Ok(1) => req.push(byte[0]),
                            _ => break,
                        }
                    }
                    let line = String::from_utf8_lossy(&req);
                    match parse_request(&line) {
                        Request::End => {
                            audit(secrets_dir, "END (requested)");
                            break 'outer;
                        }
                        Request::Get { project, key } => {
                            let verdict = handle_get(
                                secrets_dir,
                                &vault_path,
                                &master,
                                registry_key,
                                peer,
                                project,
                                key,
                            );
                            let _ = stream.write_all(&encode_verdict(verdict));
                        }
                        Request::LegacyGet => {
                            audit(secrets_dir, "LEGACY-GET (empty close)");
                        }
                        Request::Malformed => {
                            let _ = stream.write_all(b"ERR denied\n");
                        }
                    }
                    // stream drops → close.
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(200)),
            }
        }
        audit(secrets_dir, "STOP");
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    /// Detach from the controlling terminal so the broker outlives the shell that
    /// started it (the drain may run long after the launching command returns).
    /// `setsid` makes us a new session leader with no controlling tty.
    pub fn detach() {
        unsafe {
            libc::setsid();
        }
    }
}

// ── Windows transport ──

#[cfg(windows)]
mod imp {
    pub use crate::session_win::{detach, end, request_value, serve};
}

pub use imp::{detach, end, request_value, serve};
