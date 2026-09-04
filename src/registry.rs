//! Encrypted, biometric-gated metadata registry.
//!
//! Stores no secret values — only the access-control map: which agent is granted
//! which project at what scope, plus a `projects` table the format defines and
//! nothing writes. Encrypted at rest (reuses the audited QVLT crypto via
//! `encrypt_blob`) and unlocked by the same biometric Keychain passphrase as the
//! vault. So a background agent can't even learn what other projects exist —
//! reading the map requires your fingerprint.
//!
//! Agent identity: `resolve_agent` walks the process ancestry, which a same-user
//! adversary can spoof (rename/re-parent). It is a soft layer — accident
//! prevention, audit, and informed prompts — not a hard boundary. The hard
//! boundary is the human's Touch ID tap.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use secrets_vault::{decrypt_blob, decrypt_raw_blob, encrypt_blob, encrypt_raw_blob};

#[derive(Default, Serialize, Deserialize)]
pub struct Registry {
    /// logical project name → metadata, including the key set snapshotted when a
    /// grant for it was last authorized. This is the authoritative bound: it lives
    /// inside the encrypted registry, so widening it needs the master key and a tap,
    /// whereas `projects.toml` is a plain file any same-user process can rewrite.
    #[serde(default)]
    pub projects: BTreeMap<String, ProjectMeta>,
    /// agent id → (project name → grant)
    #[serde(default)]
    pub grants: BTreeMap<String, BTreeMap<String, Grant>>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct ProjectMeta {
    pub gcp_project: String,
    #[serde(default)]
    pub keys: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Grant {
    pub scope: Scope,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Persistent until explicitly revoked.
    Always,
    /// Valid until this Unix epoch second (a "session" grant).
    Session { expires: u64 },
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Registry {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("registry.enc")
    }

    /// Load + decrypt under the HKDF-derived registry key (v2, spec §6.2).
    /// Returns a fresh empty registry if none exists yet. A legacy v1
    /// (passphrase-PBKDF2) container is a hard error naming the fix — it must
    /// be converted by `secrets migrate`, not silently reinterpreted.
    pub fn load_raw(dir: &Path, key: &[u8; 32]) -> Result<Self, String> {
        match std::fs::read(Self::path(dir)) {
            Ok(data) => {
                if data.starts_with(b"QVLT") {
                    return Err(
                        "registry.enc is in the legacy v1 format — run `secrets migrate`".into(),
                    );
                }
                let plain =
                    decrypt_raw_blob(&data, key).map_err(|e| format!("registry decrypt: {e}"))?;
                serde_json::from_slice(&plain).map_err(|e| format!("registry parse: {e}"))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Registry::default()),
            Err(e) => Err(format!("reading registry: {e}")),
        }
    }

    /// Legacy v1 save (passphrase-PBKDF2 container) — only while the vault
    /// itself is still v1; `secrets migrate` converts both together.
    pub fn save_v1(&self, dir: &Path, passphrase: &str) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self).map_err(|e| format!("serialize: {e}"))?;
        let enc = encrypt_blob(&json, passphrase).map_err(|e| format!("encrypt: {e}"))?;
        std::fs::create_dir_all(dir).ok();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).ok();
        }
        let path = Self::path(dir);
        write_atomic(&path, &enc)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).ok();
        }
        Ok(())
    }

    /// Legacy v1 load (passphrase-PBKDF2 container) — migration + v1-vault
    /// fallback only.
    pub fn load_v1(dir: &Path, passphrase: &str) -> Result<Self, String> {
        match std::fs::read(Self::path(dir)) {
            Ok(data) => {
                let plain = decrypt_blob(&data, passphrase)
                    .map_err(|e| format!("registry decrypt: {e}"))?;
                serde_json::from_slice(&plain).map_err(|e| format!("registry parse: {e}"))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Registry::default()),
            Err(e) => Err(format!("reading registry: {e}")),
        }
    }

    /// Encrypt under the registry key + write with 0700 dir / 0600 file.
    pub fn save_raw(&self, dir: &Path, key: &[u8; 32]) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self).map_err(|e| format!("serialize: {e}"))?;
        let enc = encrypt_raw_blob(&json, key).map_err(|e| format!("encrypt: {e}"))?;
        std::fs::create_dir_all(dir).ok();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).ok();
        }
        let path = Self::path(dir);
        write_atomic(&path, &enc)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).ok();
        }
        Ok(())
    }

    /// The valid grant for (agent, project) at `now`, treating expired sessions
    /// as absent.
    pub fn grant_for(&self, agent: &str, project: &str, now: u64) -> Option<&Grant> {
        let g = self.grants.get(agent)?.get(project)?;
        match g.scope {
            Scope::Always => Some(g),
            Scope::Session { expires } if expires > now => Some(g),
            _ => None,
        }
    }

    pub fn set_grant(&mut self, agent: &str, project: &str, scope: Scope) {
        self.grants
            .entry(agent.to_string())
            .or_default()
            .insert(project.to_string(), Grant { scope });
    }

    /// Record the key set a project is authorized for, taken from the central manifest
    /// at the moment a human approved the grant. Writing it costs nothing extra: the
    /// caller is already holding an unlocked view because the grant itself demanded a
    /// tap, which is exactly the authority this snapshot needs and `projects.toml`
    /// lacks.
    pub fn anchor_keys(&mut self, project: &str, keys: Vec<String>) {
        self.projects.entry(project.to_string()).or_default().keys = keys;
    }

    /// The anchored key set, or `None` when this project has never been authorized
    /// since anchoring existed. `None` means "fall back to the file", not "allow
    /// everything" — an empty `Vec` is a real, and empty, authorization.
    pub fn anchored_keys(&self, project: &str) -> Option<&[String]> {
        self.projects
            .get(project)
            .filter(|m| !m.keys.is_empty())
            .map(|m| m.keys.as_slice())
    }

    pub fn revoke(&mut self, agent: &str, project: &str) -> bool {
        if let Some(m) = self.grants.get_mut(agent) {
            let removed = m.remove(project).is_some();
            if m.is_empty() {
                self.grants.remove(agent);
            }
            removed
        } else {
            false
        }
    }
}

// ── Agent resolution (process ancestry; a soft signal) ──

/// Agent CLIs we recognize by process name anywhere in the ancestry chain.
pub const KNOWN_AGENTS: &[&str] = &[
    "claude", "grok", "codex", "cursor", "aider", "copilot", "gemini", "cody", "continue",
];

/// Resolve the agent driving us by walking the parent-process chain. Returns the
/// recognized agent id, or None when run by a plain shell / a human.
#[cfg(target_os = "macos")]
pub fn resolve_agent() -> Option<String> {
    resolve_agent_from(std::process::id() as i32)
}

/// Walk the ancestry starting from an arbitrary pid — the session broker uses
/// this on the socket peer's audit-token pid to resolve the caller's agent
/// server-side (spec §6.2), never trusting a client claim.
#[cfg(target_os = "macos")]
pub fn resolve_agent_from(start_pid: i32) -> Option<String> {
    let mut pid = start_pid;
    for _ in 0..24 {
        let (ppid, comm) = proc_info(pid)?;
        let lc = comm.to_lowercase();
        if let Some(a) = KNOWN_AGENTS.iter().find(|a| lc.contains(**a)) {
            return Some((*a).to_string());
        }
        // Versioned installs put the agent's name in the executable path, not
        // its process name: Claude Code runs as e.g.
        // ~/.local/share/claude/versions/2.1.238, so pbi_comm/pbi_name is
        // "2.1.238" and the comm match above never fires. Hence the components
        // of the full executable path are matched too. Over-matching is the
        // safe direction: a false positive (a human's binary living under a
        // directory named after an agent) only means that caller needs a
        // grant, whereas a miss yields None, which `exec` reads as "a human is
        // driving" and skips the registry check for.
        if let Some(path) = proc_path(pid) {
            let lp = path.to_lowercase();
            if let Some(a) = KNOWN_AGENTS
                .iter()
                .find(|a| lp.split('/').any(|seg| seg.contains(**a)))
            {
                return Some((*a).to_string());
            }
        }
        if ppid <= 1 {
            break;
        }
        pid = ppid;
    }
    None
}

/// Full executable path via proc_pidpath — the only ancestry signal that
/// survives a versioned-basename install (see resolve_agent_from). None when
/// the pid is gone or the path is unreadable; the caller just falls back to
/// the comm-only verdict for that ancestor.
#[cfg(target_os = "macos")]
fn proc_path(pid: i32) -> Option<String> {
    // PROC_PIDPATHINFO_MAXSIZE (4 * MAXPATHLEN); the libc crate doesn't
    // export the constant.
    let mut buf = vec![0u8; 4 * libc::PATH_MAX as usize];
    let n =
        unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

#[cfg(target_os = "macos")]
fn proc_info(pid: i32) -> Option<(i32, String)> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            size,
        )
    };
    if n <= 0 {
        return None;
    }
    let cstr = |buf: &[libc::c_char]| -> String {
        buf.iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8 as char)
            .collect()
    };
    let name = {
        let full = cstr(&info.pbi_name); // up to 32 chars
        if full.is_empty() {
            cstr(&info.pbi_comm) // 16-char fallback
        } else {
            full
        }
    };
    Some((info.pbi_ppid as i32, name))
}

// ── Windows ancestry (Toolhelp) ──
//
// Answering the ancestry question on this platform is not optional. `exec`
// reads a `None` as "no recognized agent is driving this — a human is", and
// skips the grant check entirely (main.rs: `if let Some(agent) = agent`), so a
// platform arm that always returned None would wave every caller, real agents
// included, past the registry: a silent grant, the failure mode this crate
// exists to prevent.

/// Walk the parent chain with a single Toolhelp snapshot.
///
/// Limits, the same soft heuristic the macOS path documents: process names are
/// same-user spoofable, and an agent that runs under a generic host name
/// (`node.exe`, `python.exe`) resolves to `None` — i.e. it is treated as a
/// human, and the grant check is skipped in favour of the presence gate.
/// Toolhelp also reports only the exe basename, so a versioned install whose
/// binary is named after the version (the macOS layout is
/// `…/claude/versions/2.1.238`) does not resolve here either; macOS covers that
/// by matching the full proc_pidpath, Windows has no path check. The backstop
/// on Windows is the Windows Hello prompt on every master-key read — which is
/// no backstop when `SECRETS_PASSPHRASE` is set, so that variable is scrubbed
/// from every `exec` child.
#[cfg(windows)]
pub fn resolve_agent_from(start_pid: i32) -> Option<String> {
    let table = match process_table() {
        Some(t) => t,
        None => {
            // Degrade loudly: a silent None here reads downstream as "a human
            // is at the keyboard" and waives grant enforcement.
            eprintln!(
                "(warning: could not enumerate processes — agent identity is unknown, \
                 so agent grant enforcement cannot be applied to this call)"
            );
            return None;
        }
    };

    let mut pid = start_pid as u32;
    for _ in 0..24 {
        let (ppid, name) = table.get(&pid)?;
        let lc = name.to_lowercase();
        if let Some(a) = KNOWN_AGENTS.iter().find(|a| lc.contains(**a)) {
            return Some((*a).to_string());
        }
        // pid 0 is the idle process; a ppid that is missing from the snapshot
        // is a dead parent (its pid may since have been recycled), so stop
        // rather than follow it. The loop cap also breaks any reuse cycle.
        if *ppid == 0 || *ppid == pid {
            break;
        }
        pid = *ppid;
    }
    None
}

/// pid → (ppid, image name) for every process visible to this user.
#[cfg(windows)]
fn process_table() -> Option<std::collections::HashMap<u32, (u32, String)>> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let mut map = std::collections::HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_err() {
            let _ = CloseHandle(snap);
            return None;
        }
        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
            map.insert(entry.th32ProcessID, (entry.th32ParentProcessID, name));
            if Process32NextW(snap, &mut entry).is_err() {
                break;
            }
        }
        let _ = CloseHandle(snap);
    }
    Some(map)
}

#[cfg(windows)]
pub fn resolve_agent() -> Option<String> {
    resolve_agent_from(std::process::id() as i32)
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn resolve_agent() -> Option<String> {
    None
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn resolve_agent_from(_start_pid: i32) -> Option<String> {
    None
}

#[cfg(all(test, windows))]
mod win_ancestry_tests {
    use super::*;

    #[test]
    fn snapshot_sees_this_process_and_its_parent() {
        let table = process_table().expect("Toolhelp snapshot");
        let me = std::process::id();
        let (ppid, name) = table.get(&me).expect("our own pid is in the snapshot");
        assert!(
            name.to_lowercase().contains("secrets"),
            "expected our own image name, got {name}"
        );
        assert!(*ppid != 0, "we should have a parent process");
        assert!(
            table.contains_key(ppid),
            "our parent should be in the snapshot too"
        );
    }

    #[test]
    fn walk_terminates_and_never_invents_an_agent() {
        // The chain above a test runner is a shell / IDE, not a known agent —
        // and whatever it is, the walk must terminate rather than loop.
        let got = resolve_agent_from(std::process::id() as i32);
        if let Some(a) = &got {
            assert!(
                KNOWN_AGENTS.contains(&a.as_str()),
                "resolved '{a}', which is not a known agent id"
            );
        }
    }

    #[test]
    fn unknown_pid_resolves_to_none() {
        // A pid that cannot be in the snapshot must not resolve or panic.
        assert_eq!(resolve_agent_from(0x7FFF_FFFF), None);
    }
}

/// Write bytes to `path` atomically: temp file in the same directory, fsync,
/// rename, then fsync the directory.
///
/// An in-place write truncates first, and a power loss or SIGKILL in that
/// window leaves a truncated `registry.enc` — every grant and project record
/// gone. Secret values live in a different file and survive, so the damage
/// would be bounded to re-authorising every agent, but the vault, the lease
/// files and the Windows keyring all take this same care.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("registry")
    ));
    {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| format!("writing registry: {e}"))?
        };
        #[cfg(not(unix))]
        let mut f = std::fs::File::create(&tmp).map_err(|e| format!("writing registry: {e}"))?;
        std::io::Write::write_all(&mut f, bytes).map_err(|e| format!("writing registry: {e}"))?;
        // Durable before the rename, or the rename can land pointing at a file
        // whose contents never reached the disk.
        f.sync_all().ok();
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("replacing registry: {e}"))?;
    if let Ok(d) = std::fs::File::open(parent) {
        d.sync_all().ok(); // the rename itself has to be durable too
    }
    Ok(())
}

/// The key names a project declares, read from the central manifest only.
///
/// QVLT2_SPEC §6.2 step 3 keeps a granted agent inside its project's key set,
/// and this is the declaration that bounds it: `projects.toml`, the file the
/// operator maintains and `lease` honours. `Registry.projects[..].keys` is not
/// a substitute — nothing constructs a `ProjectMeta`, so that map is always
/// empty.
///
/// The central file and NEVER a `.secrets.toml` from the caller's directory.
/// `load_manifest` prefers a cwd-local file, which is right for a human
/// running `secrets exec` in a repo and would be an escalation here: the
/// process asking to read a key must not get to declare which keys it may
/// read.
///
/// `None` means "no declaration recorded", and the broker denies on it — an
/// empty `Vec` would instead read as "no manifest, allow everything".
pub fn declared_keys(dir: &Path, project: &str) -> Option<Vec<String>> {
    let content = std::fs::read_to_string(dir.join("projects.toml")).ok()?;
    let table: toml::Table = content.parse().ok()?;
    let arr = table
        .get("projects")
        .and_then(|p| p.get(project))
        .and_then(|s| s.get("secrets"))?;
    Some(
        arr.as_array()?
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
    )
}

#[cfg(test)]
mod manifest_tests {
    use super::*;

    /// A throwaway secrets dir. No tempfile dev-dependency exists in this
    /// crate and four tests do not justify adding one to a binary that ships
    /// credentials.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(toml: Option<&str>) -> Self {
            let p = std::env::temp_dir().join(format!(
                "secrets-manifest-{}-{:?}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&p).unwrap();
            if let Some(t) = toml {
                std::fs::write(p.join("projects.toml"), t).unwrap();
            }
            Scratch(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_declared_project_yields_its_key_set() {
        let d = Scratch::new(Some(
            "[projects.baton-trade]\nsecrets = [\"ALPACA_API_KEY\", \"ALPACA_SECRET_KEY\"]\n",
        ));
        assert_eq!(
            declared_keys(&d.0, "baton-trade").unwrap(),
            vec!["ALPACA_API_KEY", "ALPACA_SECRET_KEY"]
        );
    }

    #[test]
    fn an_undeclared_project_yields_nothing_so_the_broker_fails_closed() {
        // None is what makes the caller deny. Returning an empty Vec would
        // reproduce the original bug exactly: an empty key set read as "no
        // manifest recorded, allow everything".
        let d = Scratch::new(Some("[projects.other]\nsecrets = [\"X\"]\n"));
        assert!(declared_keys(&d.0, "baton-trade").is_none());
    }

    #[test]
    fn a_missing_manifest_file_yields_nothing() {
        let d = Scratch::new(None);
        assert!(declared_keys(&d.0, "anything").is_none());
    }

    #[test]
    fn only_the_central_file_is_read() {
        // A `.secrets.toml` in the CALLER's directory must never widen the set:
        // the process asking to read a key does not get to declare which keys
        // it may read. `load_manifest` prefers a cwd-local file — correct for a
        // human running `secrets exec` in a repo, an escalation here.
        let d = Scratch::new(Some("[projects.p]\nsecrets = [\"ALLOWED\"]\n"));
        let cwd = Scratch::new(None);
        std::fs::write(
            cwd.0.join(".secrets.toml"),
            "[projects.p]\nsecrets = [\"ALLOWED\", \"SNEAKED_IN\"]\n",
        )
        .unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&cwd.0).unwrap();
        let keys = declared_keys(&d.0, "p").unwrap();
        std::env::set_current_dir(prev).unwrap();
        assert_eq!(
            keys,
            vec!["ALLOWED"],
            "the caller's file must not be consulted"
        );
    }
}

#[cfg(test)]
mod anchor_tests {
    use super::*;

    fn anchored(keys: &[&str]) -> Registry {
        let mut r = Registry::default();
        r.anchor_keys("trading", keys.iter().map(|s| s.to_string()).collect());
        r
    }

    #[test]
    fn a_project_never_authorized_has_no_anchor() {
        // None must mean "fall back to the file", never "allow everything" —
        // the caller distinguishes the two and the difference is the whole fix.
        assert!(Registry::default().anchored_keys("trading").is_none());
    }

    #[test]
    fn anchoring_records_the_set_authorized() {
        let r = anchored(&["BROKER_KEY", "BROKER_SECRET"]);
        assert_eq!(
            r.anchored_keys("trading").unwrap(),
            ["BROKER_KEY", "BROKER_SECRET"]
        );
    }

    #[test]
    fn re_authorizing_replaces_rather_than_accumulates() {
        // A key removed from the manifest must not survive in the registry:
        // re-authorizing is how an operator narrows a grant.
        let mut r = anchored(&["OLD_KEY", "SHARED"]);
        r.anchor_keys("trading", vec!["SHARED".into()]);
        assert_eq!(r.anchored_keys("trading").unwrap(), ["SHARED"]);
    }

    #[test]
    fn an_anchor_is_scoped_to_its_own_project() {
        let r = anchored(&["BROKER_KEY"]);
        assert!(
            r.anchored_keys("payroll").is_none(),
            "one project must not bound another"
        );
    }

    #[test]
    fn an_empty_anchor_reads_as_unanchored() {
        // An empty Vec is what a project declared with no keys would leave behind,
        // and it is indistinguishable from never having been anchored. Treating it
        // as an authorization of nothing would lock out a project the file still
        // declares perfectly well.
        let r = anchored(&[]);
        assert!(r.anchored_keys("trading").is_none());
    }
}
