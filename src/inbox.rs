//! Write-only inbox — zero-interruption agent secret writes (AGENT_SECRET_LIFECYCLE.md).
//!
//! An agent seals a freshly-generated value to the inbox's public X25519 recipient
//! (no master key, no Touch ID) and appends it to `inbox.enc`. It can never read back
//! what it wrote: opening needs the identity, which lives in the biometric Keychain
//! and only surfaces after a tap at `inbox merge`.
//!
//! That asymmetry is the security property — `seal` needs only `inbox.pub`, `open`
//! needs the Keychain identity. Names are plaintext (the manifest lists them anyway)
//! and values are sealed, so `list` shows what is pending with no tap while the
//! values stay opaque until merge.

use std::fs;
// Unix-only at top level: the Windows arms import it locally where needed.
#[cfg(unix)]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use age::secrecy::ExposeSecret;
use age::x25519::{Identity, Recipient};
use serde::{Deserialize, Serialize};

/// One pending inbox entry (`inbox.enc`, JSON-lines). Name plaintext, value sealed.
/// New-vs-overwrite is not stored here — it's computed at merge against the real vault.
#[derive(Debug, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub sealed: String, // age ASCII-armored ciphertext of the value
    pub issued: u64,    // unix seconds
}

pub fn pub_path(dir: &Path) -> PathBuf {
    dir.join("inbox.pub")
}
pub fn enc_path(dir: &Path) -> PathBuf {
    dir.join("inbox.enc")
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ── Pure crypto (no Keychain — unit-testable) ──

/// Seal a value to a recipient, ASCII-armored. Needs only the public recipient.
pub fn seal(recipient: &Recipient, value: &str) -> Result<String, String> {
    age::encrypt_and_armor(recipient, value.as_bytes()).map_err(|e| format!("seal failed: {e}"))
}

/// Open a sealed value with the identity. Needs the secret identity (Keychain at merge).
pub fn open(identity: &Identity, sealed: &str) -> Result<String, String> {
    let bytes =
        age::decrypt(identity, sealed.as_bytes()).map_err(|e| format!("open failed: {e}"))?;
    String::from_utf8(bytes).map_err(|_| "decrypted value is not valid UTF-8".to_string())
}

// ── Keypair management (Keychain-backed) ──

/// Keychain account holding the authoritative recipient. A plain, no-ACL item in the
/// entitled access group: readable without a tap, writable only by a binary carrying
/// this code signature. `inbox.pub` is a convenience mirror of it for anything that
/// wants to `cat` the key; this item is what `seal` trusts.
pub const PIN_ACCOUNT: &str = "inbox-pub";

/// The verdict on a recipient read from `inbox.pub`, given what is pinned.
#[derive(Debug, PartialEq, Eq)]
pub enum Pinned<'a> {
    /// The pin and the file name the same recipient — seal to it.
    Agrees,
    /// Nothing is pinned, so the file cannot be checked against anything. Vaults whose
    /// identity predates the pin sit here until a tap-bearing command records one.
    Unpinned,
    /// They disagree. Refusing is the only safe answer: the file is the writable half,
    /// so adopting it is how the swap would succeed.
    Conflict { pinned: &'a str },
}

/// Compare the pinned recipient against the one on disk. Pure, so the decision can be
/// tested without a Keychain — the surrounding I/O is what makes `ensure_recipient`
/// awkward to exercise, not this.
pub fn reconcile<'a>(pinned: Option<&'a str>, from_file: &str) -> Pinned<'a> {
    match pinned {
        None => Pinned::Unpinned,
        Some(p) if p.trim() == from_file.trim() => Pinned::Agrees,
        Some(p) => Pinned::Conflict { pinned: p.trim() },
    }
}

/// Ensure the inbox keypair exists and return the recipient to seal to. Idempotent and
/// **tap-free**, which is the whole point of the inbox: an agent deposits a value
/// without interrupting anyone.
///
/// The recipient is taken from the pinned Keychain item, never from `inbox.pub` alone.
/// The file is world-readable and same-user writable, so trusting it lets any local
/// process redirect every future seal to a key it holds — and the operator's own seals
/// with them. The file is still read, and a disagreement with the pin refuses rather
/// than re-pinning: silently adopting the new value is the swap it is there to catch.
///
/// A vault whose identity predates the pin has no item to compare against. Deriving one
/// here would mean reading the identity, which trips its presence ACL — a tap, on the
/// one path that must never need one, raised on whatever headless agent happens to seal
/// first. So this path leaves the pin alone and warns; `inbox merge` and
/// `secrets inbox repair` already hold the identity behind a tap and pin it there.
pub fn ensure_recipient(dir: &Path) -> Result<Recipient, String> {
    let pubp = pub_path(dir);
    if pubp.exists() && crate::keychain::inbox_identity_exists() {
        let s =
            fs::read_to_string(&pubp).map_err(|e| format!("reading {}: {e}", pubp.display()))?;
        let from_file = s
            .trim()
            .parse::<Recipient>()
            .map_err(|e| format!("invalid inbox.pub: {e}"))?;

        let pinned = crate::keychain::read_plain(PIN_ACCOUNT)?;
        match reconcile(pinned.as_deref(), &from_file.to_string()) {
            Pinned::Agrees => Ok(from_file),
            Pinned::Conflict { pinned } => Err(format!(
                "inbox.pub does not match the pinned recipient — it was changed outside \
                 `secrets`, and sealing to it would send this value to whoever changed it.\n  \
                 pinned:    {pinned}\n  inbox.pub: {from_file}\nRun `secrets inbox repair` to \
                 restore the file from the Keychain identity (one tap)."
            )),
            Pinned::Unpinned => {
                eprintln!(
                    "warning: this inbox recipient is not pinned, so `secrets` cannot tell whether \
                     inbox.pub is the key it generated. Run `secrets inbox repair` (one tap) to \
                     pin it; `secrets inbox merge` pins it too."
                );
                Ok(from_file)
            }
        }
    } else {
        // Fresh pair. Storing needs no tap; only reading the identity does, so the pin
        // is written here from the identity already in hand and never derived again.
        let identity = Identity::generate();
        let recipient = identity.to_public();
        crate::keychain::store_inbox_identity(identity.to_string().expose_secret())?;
        crate::keychain::store_plain(PIN_ACCOUNT, &recipient.to_string())?;

        fs::create_dir_all(dir).ok();
        write_public(&pubp, &recipient.to_string())?;
        Ok(recipient)
    }
}

/// Pin the recipient derived from an identity the caller already holds, and bring
/// `inbox.pub` back into agreement with it. Callers reach here only after reading the
/// identity — which costs a tap — so this never adds one of its own.
///
/// Returns whether anything changed, so a caller can tell the operator that a swap was
/// found and undone rather than reporting a no-op repair.
pub fn pin_recipient(dir: &Path, identity: &Identity) -> Result<bool, String> {
    let recipient = identity.to_public().to_string();
    let was = crate::keychain::read_plain(PIN_ACCOUNT)?;
    let pubp = pub_path(dir);
    let file_was = fs::read_to_string(&pubp).ok().map(|s| s.trim().to_string());

    crate::keychain::store_plain(PIN_ACCOUNT, &recipient)?;
    fs::create_dir_all(dir).ok();
    write_public(&pubp, &recipient)?;

    Ok(was.as_deref() != Some(recipient.as_str())
        || file_was.as_deref() != Some(recipient.as_str()))
}

#[cfg(unix)]
fn write_public(path: &Path, recipient: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644) // public key — world-readable is fine and intentional
        .open(path)
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    f.write_all(recipient.as_bytes())
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_public(path: &Path, recipient: &str) -> Result<(), String> {
    fs::write(path, recipient.as_bytes()).map_err(|e| format!("writing {}: {e}", path.display()))
}

// ── Entry storage (`inbox.enc`, 0600, JSON-lines) ──

/// Seal `value` under `name` and append it. Tap-free. Returns the new pending count.
pub fn append(dir: &Path, name: &str, value: &str) -> Result<usize, String> {
    let recipient = ensure_recipient(dir)?;
    let sealed = seal(&recipient, value)?;
    let entry = Entry {
        name: name.to_string(),
        sealed,
        issued: now(),
    };
    let line = serde_json::to_string(&entry).map_err(|e| format!("encoding entry: {e}"))?;

    let path = enc_path(dir);
    fs::create_dir_all(dir).ok();
    append_line(&path, &line)?;
    Ok(read_entries(dir).map(|e| e.len()).unwrap_or(0))
}

#[cfg(unix)]
fn append_line(path: &Path, line: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    writeln!(f, "{line}").map_err(|e| format!("writing {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn append_line(path: &Path, line: &str) -> Result<(), String> {
    use std::io::Write as _;
    let mut f = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    writeln!(f, "{line}").map_err(|e| format!("writing {}: {e}", path.display()))
}

/// All pending entries (values still sealed). Tap-free. Skips malformed lines.
pub fn read_entries(dir: &Path) -> Result<Vec<Entry>, String> {
    let path = enc_path(dir);
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("reading {}: {e}", path.display())),
    };
    Ok(content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Entry>(l).ok())
        .collect())
}

/// Remove one pending entry by name (reject). Returns whether it was present.
/// Rewrites `inbox.enc` without the named entry, preserving order. Tap-free.
pub fn drop_entry(dir: &Path, name: &str) -> Result<bool, String> {
    let entries = read_entries(dir)?;
    let kept: Vec<&Entry> = entries.iter().filter(|e| e.name != name).collect();
    if kept.len() == entries.len() {
        return Ok(false);
    }
    rewrite(dir, &kept)?;
    Ok(true)
}

/// Replace the inbox file with `entries` (used by drop / partial merge). Tap-free.
pub fn rewrite(dir: &Path, entries: &[&Entry]) -> Result<(), String> {
    let path = enc_path(dir);
    if entries.is_empty() {
        let _ = fs::remove_file(&path);
        return Ok(());
    }
    let body: String = entries
        .iter()
        .filter_map(|e| serde_json::to_string(e).ok())
        .collect::<Vec<_>>()
        .join("\n");
    write_private(&path, &body)
}

#[cfg(unix)]
fn write_private(path: &Path, body: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    writeln!(f, "{body}").map_err(|e| format!("writing {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn write_private(path: &Path, body: &str) -> Result<(), String> {
    fs::write(path, body.as_bytes()).map_err(|e| format!("writing {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_round_trip() {
        // Pure crypto path — no Keychain. Proves the age armor API + asymmetry.
        let identity = Identity::generate();
        let recipient = identity.to_public();

        let sealed = seal(&recipient, "sk-cloudflare-secret-123").unwrap();
        assert!(sealed.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));

        let opened = open(&identity, &sealed).unwrap();
        assert_eq!(opened, "sk-cloudflare-secret-123");
    }

    #[test]
    fn wrong_identity_cannot_open() {
        let recipient = Identity::generate().to_public();
        let attacker = Identity::generate(); // a different identity (e.g. the agent's)
        let sealed = seal(&recipient, "secret").unwrap();
        assert!(
            open(&attacker, &sealed).is_err(),
            "write-only: only the inbox identity opens"
        );
    }

    #[test]
    fn entries_round_trip_json() {
        let e = Entry {
            name: "CLOUDFLARE_TOKEN".into(),
            sealed: "x".into(),
            issued: 1750000000,
        };
        let line = serde_json::to_string(&e).unwrap();
        let back: Entry = serde_json::from_str(&line).unwrap();
        assert_eq!(back.name, "CLOUDFLARE_TOKEN");
        assert_eq!(back.issued, 1750000000);
    }

    // The recipient is the only thing standing between a tap-free seal and an
    // attacker-chosen key, and `inbox.pub` is the writable half of the pair.

    #[test]
    fn pin_matching_the_file_seals() {
        let k = Identity::generate().to_public().to_string();
        assert_eq!(reconcile(Some(&k), &k), Pinned::Agrees);
    }

    #[test]
    fn a_swapped_file_is_refused_not_adopted() {
        let ours = Identity::generate().to_public().to_string();
        let theirs = Identity::generate().to_public().to_string();
        // The attacker overwrote inbox.pub; the pin still holds our key.
        match reconcile(Some(&ours), &theirs) {
            Pinned::Conflict { pinned } => assert_eq!(pinned, ours),
            other => panic!("a swapped inbox.pub must conflict, got {other:?}"),
        }
    }

    #[test]
    fn an_unpinned_vault_is_distinguishable_from_agreement() {
        // Vaults older than the pin must not be mistaken for verified ones: the
        // caller warns on Unpinned and stays silent on Agrees.
        let k = Identity::generate().to_public().to_string();
        assert_eq!(reconcile(None, &k), Pinned::Unpinned);
    }

    #[test]
    fn surrounding_whitespace_is_not_a_conflict() {
        // The file is newline-terminated on disk; a trailing byte is not an attack.
        let k = Identity::generate().to_public().to_string();
        assert_eq!(
            reconcile(Some(&format!("{k}\n")), &format!("  {k}  ")),
            Pinned::Agrees
        );
    }
}
