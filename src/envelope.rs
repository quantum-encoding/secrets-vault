//! Envelope encryption for the vault master key (VMK).
//!
//! The VMK is a random 32-byte key (no KDF anywhere — `MasterSecret::from_raw_key`).
//! It is wrapped by two independent recipients:
//!
//!   * a **Secure Enclave** P-256 key (macOS): the private key never leaves the
//!     enclave, its ACL demands user presence (or enrolled biometry only, in
//!     strict mode), and it is reachable only by binaries whose signature
//!     carries the team-prefixed `keychain-access-groups` entitlement. Wrapping
//!     uses the public key (no tap); unwrapping is an SE decrypt (Touch ID).
//!   * a **recovery key**: 256 random bits the operator keeps offline. The SE
//!     key does not survive hardware (wipe, logic-board swap, migration to a
//!     new Mac) and a strict (`BiometryCurrentSet`) key self-invalidates when
//!     the fingerprint set changes — recovery is a routine path, which is why
//!     enrollment round-trips the key before committing.
//!
//! ECIES algorithm: `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`
//! — the standard choice for SE keys (ephemeral ECDH → X9.63-SHA256 KDF → AES-GCM).

use aes_gcm::aead::{AeadInOut, Generate, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce, Tag};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

// ── Recovery key codec: Crockford base32 + check symbol ──
//
// 256 bits → 52 data symbols (4 leading zero pad bits) + 1 check symbol
// (value mod 37, Crockford's check alphabet), displayed in groups of 4.
// Crockford rather than hex: shorter, and 0/O and 1/l are unambiguous (decode
// normalizes them). The check symbol catches every single-symbol error at the
// moment the key is typed, rather than at disaster-time with an AEAD error.
// It is a typo net only — integrity of the recovery blob rests on its GCM tag.

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Check-symbol alphabet: the 32 data symbols + 5 more for mod-37 values 32-36.
const CROCKFORD_CHECK: &[u8; 37] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U";
const RECOVERY_SYMBOLS: usize = 52; // ceil(256/5)

/// The 256-bit value mod 37 (for the check symbol), big-endian byte fold.
fn mod37(key: &[u8; 32]) -> usize {
    key.iter()
        .fold(0usize, |acc, &b| (acc * 256 + b as usize) % 37)
}

/// Format a recovery key for one-time display: 13 hyphenated groups of 4
/// data symbols, then the check symbol (e.g. `XXXX-…-XXXX-C`).
pub fn encode_recovery_key(key: &[u8; 32]) -> Zeroizing<String> {
    // 260-bit big-endian bit string: 4 zero pad bits + the 256 key bits,
    // consumed 5 bits per symbol.
    let mut symbols = Zeroizing::new(Vec::with_capacity(RECOVERY_SYMBOLS + 1));
    let mut acc: u32 = 0; // bit accumulator, high bits first
    let mut bits: u32 = 4; // start with the 4 zero pad bits
    for &b in key.iter() {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            symbols.push(CROCKFORD[((acc >> bits) & 0x1f) as usize]);
            acc &= (1 << bits) - 1;
        }
    }
    debug_assert_eq!(symbols.len(), RECOVERY_SYMBOLS);
    symbols.push(CROCKFORD_CHECK[mod37(key)]);

    let mut out = String::with_capacity(symbols.len() + symbols.len() / 4);
    for (i, &s) in symbols.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(s as char);
    }
    Zeroizing::new(out)
}

/// Parse a typed/pasted recovery key. Normalizes case, separators (hyphens,
/// spaces), and the Crockford confusables O→0, I/L→1; verifies length and the
/// check symbol. `Err` is a human-facing message safe to print.
pub fn decode_recovery_key(input: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut values = Vec::with_capacity(RECOVERY_SYMBOLS + 1);
    for c in input.chars() {
        let c = c.to_ascii_uppercase();
        if c == '-' || c == ' ' {
            continue;
        }
        let c = match c {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        match CROCKFORD_CHECK.iter().position(|&a| a as char == c) {
            Some(v) => values.push(v),
            None => return Err(format!("invalid character {c:?} in recovery key")),
        }
    }
    if values.len() != RECOVERY_SYMBOLS + 1 {
        return Err(format!(
            "recovery key has {} symbols — expected {} plus the check symbol",
            values.len(),
            RECOVERY_SYMBOLS
        ));
    }
    let check = values.pop().expect("length checked above");
    if values.iter().any(|&v| v >= 32) {
        return Err("check-alphabet symbol (*, ~, $, = or U) in the data portion".into());
    }

    // 52 symbols carry 260 bits; the leading 4 are zero pad, so the first
    // symbol contributes only its lowest bit (it must be 0 or 1).
    if values[0] > 1 {
        return Err("recovery key does not decode to 256 bits (bad leading symbol)".into());
    }
    let mut key = Zeroizing::new([0u8; 32]);
    let mut acc: u32 = values[0] as u32;
    let mut bits: u32 = 1;
    let mut out = 0usize;
    for &v in &values[1..] {
        acc = (acc << 5) | v as u32;
        bits += 5;
        while bits >= 8 {
            if out == 32 {
                return Err("recovery key does not decode to 256 bits".into());
            }
            bits -= 8;
            key[out] = ((acc >> bits) & 0xff) as u8;
            acc &= (1 << bits) - 1;
            out += 1;
        }
    }
    if out != 32 || bits != 0 {
        return Err("recovery key does not decode to 256 bits".into());
    }
    if mod37(&key) != check {
        return Err("check symbol mismatch — one of the symbols is mistyped".into());
    }
    Ok(key)
}

/// Fresh random 256-bit key — the VMK and the recovery key are both just this.
pub fn random_key32() -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    getrandom::fill(k.as_mut()).expect("OS RNG failure");
    k
}

/// Lowercase hex of a 32-byte key (the Windows keystore and the broker pipe
/// carry the VMK as text; hex is UTF-8 so existing string plumbing holds it).
pub fn key_to_hex(key: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(key.iter().map(|b| format!("{b:02x}")).collect())
}

/// Parse a 64-hex-char key. `Err` is a human-facing message.
pub fn key_from_hex(hex: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "expected 64 hex characters (a 256-bit key), got {} characters",
            hex.len()
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).expect("ascii checked above");
        key[i] = u8::from_str_radix(s, 16).expect("hex checked above");
    }
    Ok(key)
}

// ── Recovery blob: master.recovery = AES-256-GCM(VMK) under the recovery key ──

const RECOVERY_MAGIC: &[u8; 5] = b"QREC1";
const RECOVERY_AAD: &[u8] = b"qvlt2:recovery";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Encrypt the VMK under the recovery key: magic + nonce + ct(32) + tag.
pub fn seal_recovery(vmk: &[u8; 32], recovery: &[u8; 32]) -> Result<Vec<u8>, String> {
    let key = Key::<Aes256Gcm>::try_from(&recovery[..]).expect("32-byte key");
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::generate();
    let mut buf = Zeroizing::new(*vmk);
    let tag = cipher
        .encrypt_inout_detached(&nonce, RECOVERY_AAD, buf.as_mut_slice().into())
        .map_err(|_| "recovery wrap failed".to_string())?;
    let mut out = Vec::with_capacity(RECOVERY_MAGIC.len() + NONCE_LEN + 32 + TAG_LEN);
    out.extend_from_slice(RECOVERY_MAGIC);
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(buf.as_slice());
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

/// Decrypt `master.recovery` with a recovery key. A wrong key (or a tampered
/// blob) fails the GCM tag; the error names no specifics.
pub fn open_recovery(blob: &[u8], recovery: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, String> {
    let expected = RECOVERY_MAGIC.len() + NONCE_LEN + 32 + TAG_LEN;
    if blob.len() != expected || &blob[..RECOVERY_MAGIC.len()] != RECOVERY_MAGIC {
        return Err("master.recovery is not a QREC1 recovery blob".into());
    }
    let nonce_off = RECOVERY_MAGIC.len();
    let ct_off = nonce_off + NONCE_LEN;
    let tag_off = ct_off + 32;
    let key = Key::<Aes256Gcm>::try_from(&recovery[..]).expect("32-byte key");
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::try_from(&blob[nonce_off..ct_off]).expect("12-byte nonce");
    let tag = Tag::try_from(&blob[tag_off..]).expect("16-byte tag");
    let mut buf = Zeroizing::new([0u8; 32]);
    buf.copy_from_slice(&blob[ct_off..tag_off]);
    cipher
        .decrypt_inout_detached(&nonce, RECOVERY_AAD, buf.as_mut_slice().into(), &tag)
        .map_err(|_| "wrong recovery key (or the blob is corrupt)".to_string())?;
    Ok(buf)
}

// ── Envelope files in SECRETS_DIR ──

const SE_MAGIC: &[u8; 4] = b"QSE1";

pub fn recovery_path(dir: &Path) -> PathBuf {
    dir.join("master.recovery")
}

pub fn se_path(dir: &Path) -> PathBuf {
    dir.join("master.se")
}

/// Atomic 0600 write (temp → fsync → rename → dir fsync): an interrupted write
/// must never leave a torn envelope file.
fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("envelope path has no parent")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("envelope")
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
                .map_err(|e| format!("writing {}: {e}", tmp.display()))?
        };
        #[cfg(not(unix))]
        let mut f =
            std::fs::File::create(&tmp).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
        let _ = f.sync_all();
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("writing {}: {e}", path.display()))?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(windows)]
    crate::winacl::restrict_to_owner_warn(path);
    Ok(())
}

/// Persist the recovery blob.
pub fn write_recovery(dir: &Path, blob: &[u8]) -> Result<(), String> {
    write_file_atomic(&recovery_path(dir), blob)
}

pub fn read_recovery(dir: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(recovery_path(dir)) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("reading master.recovery: {e}")),
    }
}

/// Remove the recovery blob (idempotent) — enrollment-failure cleanup: the
/// blob is written before the platform wrap, and a failed wrap must not leave
/// stale state for the next attempt to trip over.
pub fn remove_recovery(dir: &Path) -> Result<(), String> {
    match std::fs::remove_file(recovery_path(dir)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("removing master.recovery: {e}")),
    }
}

/// Persist the SE-wrapped VMK (magic-prefixed ECIES blob).
pub fn write_se(dir: &Path, ecies: &[u8]) -> Result<(), String> {
    let mut out = Vec::with_capacity(SE_MAGIC.len() + ecies.len());
    out.extend_from_slice(SE_MAGIC);
    out.extend_from_slice(ecies);
    write_file_atomic(&se_path(dir), &out)
}

/// The ECIES ciphertext from `master.se`, magic stripped. Ok(None) = no SE
/// enrollment on this machine.
pub fn read_se(dir: &Path) -> Result<Option<Vec<u8>>, String> {
    let bytes = match std::fs::read(se_path(dir)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("reading master.se: {e}")),
    };
    if bytes.len() <= SE_MAGIC.len() || &bytes[..SE_MAGIC.len()] != SE_MAGIC {
        return Err("master.se is not a QSE1 blob".into());
    }
    Ok(Some(bytes[SE_MAGIC.len()..].to_vec()))
}

pub fn remove_se(dir: &Path) -> Result<(), String> {
    match std::fs::remove_file(se_path(dir)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("removing master.se: {e}")),
    }
}

#[cfg(target_os = "macos")]
pub mod se {
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFString;
    use core_foundation_sys::base::CFTypeRef;
    use core_foundation_sys::data::CFDataRef;
    use core_foundation_sys::error::CFErrorRef;
    use core_foundation_sys::string::CFStringRef;
    use security_framework_sys::access_control::{
        SecAccessControlCreateWithFlags, kSecAccessControlBiometryCurrentSet,
        kSecAccessControlPrivateKeyUsage, kSecAccessControlUserPresence,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    };
    use security_framework_sys::base::{SecKeyRef, errSecItemNotFound, errSecSuccess};
    use security_framework_sys::item::{
        kSecAttrAccessControl, kSecAttrAccessGroup, kSecAttrIsPermanent, kSecAttrKeySizeInBits,
        kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom, kSecAttrTokenID,
        kSecAttrTokenIDSecureEnclave, kSecClass, kSecClassKey, kSecMatchLimit, kSecPrivateKeyAttrs,
        kSecReturnRef, kSecUseDataProtectionKeychain,
    };
    use security_framework_sys::key::{
        SecKeyCopyPublicKey, SecKeyCreateDecryptedData, SecKeyCreateEncryptedData,
        SecKeyCreateRandomKey, kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
    };
    use security_framework_sys::keychain_item::{SecItemCopyMatching, SecItemDelete};
    use std::ptr;
    use zeroize::Zeroizing;

    /// Throwaway tag for `__se-probe` — never collides with a real key.
    const PROBE_TAG: &[u8] = b"io.quantumencoding.secrets.vmk.probe";
    const ACCESS_GROUP: &str = "VLK8CVU5H3.io.quantumencoding.secrets";

    /// The SE key tag for one vault, derived per directory: keychain items are
    /// user-global, so a throwaway `SECRETS_DIR` vault enrolls its own key and
    /// can neither destroy nor shadow the real vault's. The dir is
    /// canonicalized so relative and absolute spellings agree.
    fn vmk_tag(dir: &std::path::Path) -> Vec<u8> {
        use sha2::Digest;
        let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let digest = sha2::Sha256::digest(canon.to_string_lossy().as_bytes());
        let mut tag = b"io.quantumencoding.secrets.vmk:".to_vec();
        for b in &digest[..8] {
            tag.extend_from_slice(format!("{b:02x}").as_bytes());
        }
        tag
    }

    // Not re-exported by security-framework-sys; stable Security.framework
    // CFString symbols (same pattern as keychain.rs's kSecUseOperationPrompt).
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecAttrApplicationTag: CFStringRef;
        static kSecUseOperationPrompt: CFStringRef;
    }

    /// Borrow an extern CFStringRef constant as a CFType (dictionary keys/values).
    unsafe fn cfs(raw: CFStringRef) -> CFType {
        unsafe { CFString::wrap_under_get_rule(raw).as_CFType() }
    }

    /// Render a `CFErrorRef` (create-rule, may be null) into a short message.
    fn describe_error(err: CFErrorRef, what: &str) -> String {
        if err.is_null() {
            return format!("{what} failed (no CFError)");
        }
        let e = unsafe { core_foundation::error::CFError::wrap_under_create_rule(err) };
        format!("{what}: {}", e.description())
    }

    /// Identifying attributes for the SE private key item.
    fn key_query(tag: &[u8]) -> Vec<(CFType, CFType)> {
        unsafe {
            vec![
                (cfs(kSecClass), cfs(kSecClassKey)),
                (cfs(kSecAttrKeyType), cfs(kSecAttrKeyTypeECSECPrimeRandom)),
                (
                    cfs(kSecAttrApplicationTag),
                    CFData::from_buffer(tag).as_CFType(),
                ),
                (
                    cfs(kSecAttrAccessGroup),
                    CFString::new(ACCESS_GROUP).as_CFType(),
                ),
                (
                    cfs(kSecUseDataProtectionKeychain),
                    CFBoolean::true_value().as_CFType(),
                ),
            ]
        }
    }

    /// Create a permanent Secure Enclave P-256 key under `tag`. `strict`
    /// selects the ACL: enrolled-biometry-only (self-invalidates when the
    /// fingerprint set changes) vs any user presence. Creation itself needs no
    /// tap; every future decrypt does.
    fn create_key(tag: &[u8], strict: bool) -> Result<(), String> {
        let flags = kSecAccessControlPrivateKeyUsage
            | if strict {
                kSecAccessControlBiometryCurrentSet
            } else {
                kSecAccessControlUserPresence
            };
        let ac = unsafe {
            let ac = SecAccessControlCreateWithFlags(
                ptr::null(),
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly as CFTypeRef,
                flags,
                ptr::null_mut(),
            );
            if ac.is_null() {
                return Err("SecAccessControlCreateWithFlags returned null".into());
            }
            CFType::wrap_under_create_rule(ac as CFTypeRef)
        };

        let priv_attrs = unsafe {
            CFDictionary::from_CFType_pairs(&[
                (
                    cfs(kSecAttrIsPermanent),
                    CFBoolean::true_value().as_CFType(),
                ),
                (
                    cfs(kSecAttrApplicationTag),
                    CFData::from_buffer(tag).as_CFType(),
                ),
                (cfs(kSecAttrAccessControl), ac),
            ])
        };
        let params = unsafe {
            CFDictionary::from_CFType_pairs(&[
                (cfs(kSecAttrKeyType), cfs(kSecAttrKeyTypeECSECPrimeRandom)),
                (
                    cfs(kSecAttrKeySizeInBits),
                    CFNumber::from(256i64).as_CFType(),
                ),
                (cfs(kSecAttrTokenID), cfs(kSecAttrTokenIDSecureEnclave)),
                (
                    cfs(kSecAttrAccessGroup),
                    CFString::new(ACCESS_GROUP).as_CFType(),
                ),
                (
                    cfs(kSecUseDataProtectionKeychain),
                    CFBoolean::true_value().as_CFType(),
                ),
                (cfs(kSecPrivateKeyAttrs), priv_attrs.as_CFType()),
            ])
        };

        let mut err: CFErrorRef = ptr::null_mut();
        let key = unsafe { SecKeyCreateRandomKey(params.as_concrete_TypeRef(), &mut err) };
        if key.is_null() {
            return Err(describe_error(
                err,
                "SecKeyCreateRandomKey (Secure Enclave)",
            ));
        }
        // Balance the create-rule +1; the permanent key lives in the keychain.
        unsafe { CFType::wrap_under_create_rule(key as CFTypeRef) };
        Ok(())
    }

    /// Fetch the SE private key ref. `auth` (an LAContext as CFType) and
    /// `prompt` shape the Touch ID sheet for the decrypt that follows.
    fn copy_key(
        tag: &[u8],
        auth: Option<&CFType>,
        prompt: Option<&str>,
    ) -> Result<Option<CFType>, String> {
        let mut pairs = key_query(tag);
        pairs.push((
            unsafe { cfs(kSecReturnRef) },
            CFBoolean::true_value().as_CFType(),
        ));
        pairs.push((
            unsafe { cfs(kSecMatchLimit) },
            CFNumber::from(1i64).as_CFType(),
        ));
        if let Some(ctx) = auth {
            pairs.push((
                unsafe { cfs(security_framework_sys::item::kSecUseAuthenticationContext) },
                ctx.clone(),
            ));
        }
        if let Some(p) = prompt.filter(|p| !p.is_empty()) {
            pairs.push((
                unsafe { cfs(kSecUseOperationPrompt) },
                CFString::new(p).as_CFType(),
            ));
        }
        let dict = CFDictionary::from_CFType_pairs(&pairs);
        let mut result: CFTypeRef = ptr::null();
        let status = unsafe { SecItemCopyMatching(dict.as_concrete_TypeRef(), &mut result) };
        if status == errSecItemNotFound {
            return Ok(None);
        }
        if status != errSecSuccess {
            return Err(format!(
                "SecItemCopyMatching (SE key) failed (OSStatus {status})"
            ));
        }
        if result.is_null() {
            return Ok(None);
        }
        Ok(Some(unsafe { CFType::wrap_under_create_rule(result) }))
    }

    /// ECIES-wrap `plaintext` to the SE key's public half. No tap.
    fn wrap(tag: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let Some(key) = copy_key(tag, None, None)? else {
            return Err("no Secure Enclave key found — run enrollment first".into());
        };
        let public = unsafe { SecKeyCopyPublicKey(key.as_CFTypeRef() as SecKeyRef) };
        if public.is_null() {
            return Err("SecKeyCopyPublicKey returned null".into());
        }
        let public = unsafe { CFType::wrap_under_create_rule(public as CFTypeRef) };
        let data = CFData::from_buffer(plaintext);
        let mut err: CFErrorRef = ptr::null_mut();
        let cipher = unsafe {
            SecKeyCreateEncryptedData(
                public.as_CFTypeRef() as SecKeyRef,
                kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
                data.as_concrete_TypeRef(),
                &mut err,
            )
        };
        if cipher.is_null() {
            return Err(describe_error(
                err,
                "SecKeyCreateEncryptedData (ECIES wrap)",
            ));
        }
        let cipher = unsafe { CFData::wrap_under_create_rule(cipher as CFDataRef) };
        Ok(cipher.bytes().to_vec())
    }

    /// SE-decrypt `ciphertext`. The Touch ID prompt fires here: the key's ACL
    /// demands user presence for private-key use.
    fn unwrap(
        tag: &[u8],
        ciphertext: &[u8],
        auth: Option<&CFType>,
        prompt: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let Some(key) = copy_key(tag, auth, Some(prompt))? else {
            return Err("no Secure Enclave key found — run enrollment first".into());
        };
        let data = CFData::from_buffer(ciphertext);
        let mut err: CFErrorRef = ptr::null_mut();
        let plain = unsafe {
            SecKeyCreateDecryptedData(
                key.as_CFTypeRef() as SecKeyRef,
                kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
                data.as_concrete_TypeRef(),
                &mut err,
            )
        };
        if plain.is_null() {
            return Err(describe_error(err, "SecKeyCreateDecryptedData (SE unwrap)"));
        }
        let plain = unsafe { CFData::wrap_under_create_rule(plain as CFDataRef) };
        Ok(Zeroizing::new(plain.bytes().to_vec()))
    }

    /// Delete the SE key under `tag` (idempotent).
    fn delete_key(tag: &[u8]) -> Result<(), String> {
        let dict = CFDictionary::from_CFType_pairs(&key_query(tag));
        let status = unsafe { SecItemDelete(dict.as_concrete_TypeRef()) };
        if status == errSecSuccess || status == errSecItemNotFound {
            Ok(())
        } else {
            Err(format!("SecItemDelete (SE key) failed (OSStatus {status})"))
        }
    }

    // ── The vault's SE key (per SECRETS_DIR — see vmk_tag) ──

    pub fn create_vmk_key(dir: &std::path::Path, strict: bool) -> Result<(), String> {
        create_key(&vmk_tag(dir), strict)
    }
    pub fn wrap_vmk(dir: &std::path::Path, vmk: &[u8; 32]) -> Result<Vec<u8>, String> {
        wrap(&vmk_tag(dir), vmk)
    }

    /// SE-decrypt the wrapped VMK (Touch ID fires here). `strict` sets the
    /// LAContext reuse window to zero so the read demands a fresh tap — the same
    /// read-side discipline as the keychain master item (`keychain::read`).
    pub fn unwrap_vmk(
        dir: &std::path::Path,
        ciphertext: &[u8],
        prompt: &str,
        strict: bool,
    ) -> Result<Zeroizing<[u8; 32]>, String> {
        // The sheet fires at SecKeyCreateDecryptedData (private-key use), not at the
        // key-ref fetch, and kSecUseOperationPrompt only labels a query that itself
        // authenticates — on this path it never reaches the sheet, and macOS
        // substitutes its own "secrets is trying to authenticate". The reason has to
        // ride an LAContext, so one is attached on every unwrap; strictness chooses
        // the reuse window, not whether the sheet says what it is unlocking.
        //
        // Strict mode additionally refuses to unwrap at all without that context. The
        // ACL still demands presence, so a fallback would not open the vault to a
        // stranger — but it would let the system's reuse grace answer for a tap the
        // operator never gave on this read, which is the single thing strict mode is
        // turned on to prevent.
        let _ctx; // must outlive the SecItemCopyMatching + decrypt below
        let auth = match crate::keychain::auth_context(
            if strict {
                0.0
            } else {
                crate::keychain::NONSTRICT_REUSE_SECS
            },
            Some(prompt),
        ) {
            Ok(c) => {
                _ctx = c;
                Some(&_ctx)
            }
            Err(why) if strict => return Err(crate::keychain::strict_context_error(why)),
            Err(_) => None,
        };
        let plain = unwrap(&vmk_tag(dir), ciphertext, auth, prompt)?;
        if plain.len() != 32 {
            return Err(format!(
                "SE unwrap returned {} bytes — expected 32",
                plain.len()
            ));
        }
        let mut vmk = Zeroizing::new([0u8; 32]);
        vmk.copy_from_slice(&plain);
        Ok(vmk)
    }
    pub fn delete_vmk_key(dir: &std::path::Path) -> Result<(), String> {
        delete_key(&vmk_tag(dir))
    }

    /// `__se-probe`: prove the SE path against the currently running signature
    /// — create under a throwaway tag with the UserPresence ACL, wrap 32 bytes,
    /// unwrap (one tap), compare, delete. Leaves nothing behind (best-effort
    /// delete on every exit path).
    pub fn probe() -> Result<(), String> {
        let _ = delete_key(PROBE_TAG); // stale key from an aborted earlier probe
        eprintln!("[1/4] SecKeyCreateRandomKey (Secure Enclave, UserPresence ACL)…");
        create_key(PROBE_TAG, false)?;
        let run = || -> Result<(), String> {
            let mut sample = [0u8; 32];
            getrandom::fill(&mut sample).map_err(|e| format!("OS RNG failure: {e}"))?;
            let sample = Zeroizing::new(sample);
            eprintln!("[2/4] ECIES wrap via the public key (no tap)…");
            let wrapped = wrap(PROBE_TAG, &*sample)?;
            eprintln!("      wrapped 32 → {} bytes", wrapped.len());
            eprintln!("[3/4] SE unwrap — WATCH FOR THE TOUCH ID PROMPT…");
            let unwrapped = unwrap(
                PROBE_TAG,
                &wrapped,
                None,
                "secrets __se-probe: prove the Secure Enclave envelope path",
            )?;
            if unwrapped.as_slice() != &sample[..] {
                return Err("round-trip mismatch: unwrapped bytes differ from the sample".into());
            }
            eprintln!("[4/4] round trip OK");
            Ok(())
        };
        let outcome = run();
        // The probe key must never outlive the probe, pass or fail.
        let cleanup = delete_key(PROBE_TAG);
        outcome?;
        cleanup
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key() -> [u8; 32] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5))
    }

    #[test]
    fn recovery_codec_round_trip() {
        let key = sample_key();
        let text = encode_recovery_key(&key);
        // 52 data symbols + check, hyphenated every 4.
        assert_eq!(text.chars().filter(|c| *c != '-').count(), 53);
        let back = decode_recovery_key(&text).unwrap();
        assert_eq!(&*back, &key);

        // All-zeros and all-ones round-trip too (pad-bit edges).
        for k in [[0u8; 32], [0xffu8; 32]] {
            assert_eq!(&*decode_recovery_key(&encode_recovery_key(&k)).unwrap(), &k);
        }
    }

    #[test]
    fn recovery_codec_normalizes_confusables() {
        let key = sample_key();
        let text = encode_recovery_key(&key);
        // Lowercase, spaces instead of hyphens, o/i/l for 0/1.
        let mangled: String = text
            .chars()
            .map(|c| match c {
                '-' => ' ',
                '0' => 'o',
                '1' => 'i',
                c => c.to_ascii_lowercase(),
            })
            .collect();
        assert_eq!(&*decode_recovery_key(&mangled).unwrap(), &key);
    }

    #[test]
    fn recovery_codec_check_symbol_catches_typos() {
        let key = sample_key();
        let text: String = encode_recovery_key(&key).to_string();
        let plain: Vec<char> = text.chars().filter(|c| *c != '-').collect();
        // Flip every data symbol to a different alphabet member: the check
        // symbol must catch each single-symbol error.
        for i in 0..plain.len() - 1 {
            let mut broken = plain.clone();
            let cur = broken[i];
            let replacement = CROCKFORD
                .iter()
                .map(|&b| b as char)
                .find(|&c| c != cur)
                .unwrap();
            broken[i] = replacement;
            let s: String = broken.iter().collect();
            assert!(
                decode_recovery_key(&s).is_err(),
                "single-symbol typo at {i} went undetected"
            );
        }
        // Wrong lengths are refused.
        assert!(decode_recovery_key(&text[..text.len() - 2]).is_err());
        assert!(decode_recovery_key(&format!("{text}0")).is_err());
        assert!(decode_recovery_key("").is_err());
        // 'U' is check-alphabet-only; in the data portion it is refused.
        let mut with_u = plain.clone();
        with_u[0] = 'U';
        let s: String = with_u.iter().collect();
        assert!(decode_recovery_key(&s).is_err());
    }

    #[test]
    fn recovery_blob_round_trip_and_wrong_key() {
        let vmk = sample_key();
        let recovery = *random_key32();
        let blob = seal_recovery(&vmk, &recovery).unwrap();
        assert_eq!(&blob[..5], b"QREC1");
        assert_eq!(&*open_recovery(&blob, &recovery).unwrap(), &vmk);

        // Wrong recovery key fails the tag; error names nothing specific.
        let mut wrong = recovery;
        wrong[0] ^= 1;
        assert!(open_recovery(&blob, &wrong).is_err());
        // Tampered blob fails.
        let mut t = blob.clone();
        let n = t.len();
        t[n - 1] ^= 1;
        assert!(open_recovery(&t, &recovery).is_err());
        // Truncated / wrong magic refused before any crypto.
        assert!(open_recovery(&blob[..blob.len() - 1], &recovery).is_err());
        let mut m = blob;
        m[0] ^= 1;
        assert!(open_recovery(&m, &recovery).is_err());
    }

    #[test]
    fn envelope_files_round_trip() {
        let dir = std::env::temp_dir().join(format!("qvlt-envelope-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(read_recovery(&dir).unwrap(), None);
        assert_eq!(read_se(&dir).unwrap(), None);

        write_recovery(&dir, b"QREC1-not-really-but-opaque-here").unwrap();
        assert_eq!(
            read_recovery(&dir).unwrap().as_deref(),
            Some(&b"QREC1-not-really-but-opaque-here"[..])
        );
        write_se(&dir, b"ecies-bytes").unwrap();
        assert_eq!(read_se(&dir).unwrap().as_deref(), Some(&b"ecies-bytes"[..]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [recovery_path(&dir), se_path(&dir)] {
                let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }

        // Cleanup helpers are idempotent.
        remove_recovery(&dir).unwrap();
        remove_recovery(&dir).unwrap();
        remove_se(&dir).unwrap();
        assert_eq!(read_recovery(&dir).unwrap(), None);
        assert_eq!(read_se(&dir).unwrap(), None);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
