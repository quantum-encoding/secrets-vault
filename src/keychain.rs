//! Biometric-gated Keychain storage for the vault master passphrase.
//!
//! The passphrase lives in a generic-password Keychain item in the team-prefixed
//! access group from `secrets.entitlements`, protected by a `SecAccessControl`
//! requiring biometry (`BiometryCurrentSet`). So it is reachable only by a
//! binary whose signature carries that access group, and only after a Touch ID
//! prompt — an unentitled process running `security find-generic-password` gets
//! nothing. Keeping the passphrase out of the environment keeps it out of every
//! child process that would otherwise inherit it.
//!
//! Platform routing for this interface:
//!   * macOS   — the Touch ID Keychain implementation below.
//!   * Windows — `keychain_win.rs`: DPAPI at rest, Windows Hello at the gate.
//!               Same functions, different trust boundary (the user account
//!               rather than the code signature) — read that module's header.
//!   * other   — no-ops that report unavailable, so the CLI falls back to
//!               passphrase prompts.

#[cfg(target_os = "macos")]
mod imp {
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFString;
    use core_foundation_sys::base::CFTypeRef;
    use core_foundation_sys::data::CFDataRef;
    use core_foundation_sys::string::CFStringRef;
    use security_framework_sys::access_control::{
        SecAccessControlCreateWithFlags, kSecAccessControlBiometryCurrentSet,
        kSecAccessControlUserPresence, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    };
    use security_framework_sys::base::{errSecItemNotFound, errSecSuccess};
    use security_framework_sys::item::{
        kSecAttrAccessControl, kSecAttrAccessGroup, kSecAttrAccount, kSecAttrService, kSecClass,
        kSecClassGenericPassword, kSecMatchLimit, kSecReturnAttributes, kSecReturnData,
        kSecUseAuthenticationContext, kSecUseDataProtectionKeychain, kSecValueData,
    };
    use security_framework_sys::keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete};
    use std::os::raw::{c_char, c_void};
    use std::ptr;

    const SERVICE: &str = "io.quantumencoding.secrets";
    /// Reuse window for a non-strict `LAContext`: back-to-back reads sharing that
    /// one context ride a single tap. Strict mode passes 0.0 instead.
    pub(crate) const NONSTRICT_REUSE_SECS: f64 = 15.0;
    const ACCOUNT: &str = "vault-master";
    /// The write-only inbox's age identity (AGENT_SECRET_LIFECYCLE.md). Same item
    /// family / access group as the master, distinct account → opened only at merge.
    const INBOX_ACCOUNT: &str = "inbox-identity";
    const ACCESS_GROUP: &str = "VLK8CVU5H3.io.quantumencoding.secrets";

    // Link LocalAuthentication so the LAContext class is registered at runtime
    // (used only by strict mode). The objc runtime symbols come from libobjc.
    #[link(name = "LocalAuthentication", kind = "framework")]
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
    }

    // `kSecUseOperationPrompt` sets the custom reason line the OS Touch ID sheet
    // shows for a keychain read. security-framework-sys doesn't re-export it, but
    // it's a stable Security.framework CFString symbol — declare it directly.
    // Apple deprecates it in favour of pre-evaluating an LAContext, but it is still
    // honored and needs no context, so a read with no context attached still gets the
    // enriched prompt; where a context is attached, `localizedReason` carries the
    // same text.
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecUseOperationPrompt: CFStringRef;
        // Item accessibility attribute key (no SecAccessControl) — used by the
        // plain lease-key items. security-framework-sys doesn't re-export it,
        // but it's a stable Security.framework CFString symbol.
        static kSecAttrAccessible: CFStringRef;
    }

    /// Build an `LAContext` with `touchIDAuthenticationAllowableReuseDuration = reuse`
    /// and `localizedReason = reason`.
    /// `0.0` forces a fresh Touch ID tap with no grace (strict reads). A non-zero
    /// value lets back-to-back reads under the same context share one tap — used by
    /// `read_accounts` so `inbox merge` opens the identity + the vault master with a
    /// single prompt. Handed to `SecItemCopyMatching` via `kSecUseAuthenticationContext`.
    ///
    /// `reason` is the line the OS sheet shows. It belongs on the context — not only
    /// in `kSecUseOperationPrompt` — because that key labels a query that itself
    /// authenticates, and it is ignored outright once a context is attached. A
    /// Secure Enclave key fetch authenticates later, at private-key use, so the
    /// context is the only channel that reaches its sheet.
    ///
    /// Raw objc runtime (no extra crate); `objc_msgSend` is transmuted to the exact
    /// typed signature per the documented calling convention.
    /// `pub(crate)`: envelope.rs attaches the same context shape to Secure
    /// Enclave key fetches (zero-reuse in strict mode).
    ///
    /// The two failures are reported apart because they mean different things to an
    /// operator: a missing class is a machine where strict mode can never work, a
    /// null instance is a runtime failure that may not recur. Collapsing both into
    /// `None` sends the reader after the wrong one.
    pub(crate) fn auth_context(reuse: f64, reason: Option<&str>) -> Result<CFType, &'static str> {
        unsafe {
            let cls = objc_getClass(b"LAContext\0".as_ptr() as *const c_char);
            if cls.is_null() {
                return Err(
                    "the LocalAuthentication framework is unavailable (no LAContext class)",
                );
            }
            let sel_new = sel_registerName(b"new\0".as_ptr() as *const c_char);
            let new_fn: extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const ());
            let obj = new_fn(cls, sel_new);
            if obj.is_null() {
                return Err("LAContext could not be created");
            }
            let sel_set = sel_registerName(
                b"setTouchIDAuthenticationAllowableReuseDuration:\0".as_ptr() as *const c_char,
            );
            let set_fn: extern "C" fn(*mut c_void, *mut c_void, f64) =
                std::mem::transmute(objc_msgSend as *const ());
            set_fn(obj, sel_set, reuse);
            // `localizedReason` is a `copy` property and CFString is toll-free
            // bridged to NSString, so the temporary can drop right after the set.
            if let Some(reason) = reason.filter(|r| !r.is_empty()) {
                let sel_reason =
                    sel_registerName(b"setLocalizedReason:\0".as_ptr() as *const c_char);
                let set_str: extern "C" fn(*mut c_void, *mut c_void, *const c_void) =
                    std::mem::transmute(objc_msgSend as *const ());
                let text = CFString::new(reason);
                set_str(obj, sel_reason, text.as_concrete_TypeRef() as *const c_void);
            }
            // `new` returned +1; wrap create-rule so CFType's Drop balances it.
            Ok(CFType::wrap_under_create_rule(obj as CFTypeRef))
        }
    }

    /// Borrow an extern CFStringRef constant as a CFType (for dictionary keys/values).
    unsafe fn cfs(raw: CFStringRef) -> CFType {
        unsafe { CFString::wrap_under_get_rule(raw).as_CFType() }
    }

    /// The tuple identifying our item. Biometric SecAccessControl requires the
    /// data-protection keychain plus a keychain-access-group entitlement: without
    /// the entitlement, SecItemAdd fails with errSecMissingEntitlement (-34018).
    /// The team-prefixed group is a profile-free entitlement, so Developer ID
    /// signing alone satisfies it — no provisioning profile needed.
    fn base_query(account: &str) -> Vec<(CFType, CFType)> {
        unsafe {
            vec![
                (cfs(kSecClass), cfs(kSecClassGenericPassword)),
                (cfs(kSecAttrService), CFString::new(SERVICE).as_CFType()),
                (cfs(kSecAttrAccount), CFString::new(account).as_CFType()),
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

    fn delete_account(account: &str) -> Result<(), String> {
        let dict = CFDictionary::from_CFType_pairs(&base_query(account));
        let status = unsafe { SecItemDelete(dict.as_concrete_TypeRef()) };
        if status == errSecSuccess || status == errSecItemNotFound {
            Ok(())
        } else {
            Err(format!("SecItemDelete failed (OSStatus {status})"))
        }
    }

    /// Store a secret string under `account`. `strict` selects the ACL:
    /// - false → `UserPresence`: biometry OR watch OR device passcode; honors the
    ///   system Touch ID reuse grace (convenient: tap once, a burst of reads flow).
    /// - true  → `BiometryCurrentSet`: enrolled biometry only (no watch/passcode
    ///   fallback) and self-invalidates if the fingerprint set changes.
    fn store_account(account: &str, secret: &str, strict: bool) -> Result<(), String> {
        let _ = delete_account(account); // replace any existing item

        let flags = if strict {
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

        let data = CFData::from_buffer(secret.as_bytes());
        let mut pairs = base_query(account);
        pairs.push((unsafe { cfs(kSecAttrAccessControl) }, ac));
        pairs.push((unsafe { cfs(kSecValueData) }, data.as_CFType()));

        let dict = CFDictionary::from_CFType_pairs(&pairs);
        let status = unsafe { SecItemAdd(dict.as_concrete_TypeRef(), ptr::null_mut()) };
        if status == errSecSuccess {
            Ok(())
        } else {
            Err(format!("SecItemAdd failed (OSStatus {status})"))
        }
    }

    /// Read one account's secret, attaching an optional shared auth context. The
    /// `_ctx` must outlive the call; pass it in so several reads can share one tap.
    fn read_account_with(
        account: &str,
        ctx: Option<&CFType>,
        prompt: Option<&str>,
    ) -> Result<Option<String>, String> {
        let mut pairs = base_query(account);
        pairs.push((
            unsafe { cfs(kSecReturnData) },
            CFBoolean::true_value().as_CFType(),
        ));
        // kSecMatchLimit accepts a count CFNumber (the crate doesn't export the
        // kSecMatchLimitOne string constant).
        pairs.push((
            unsafe { cfs(kSecMatchLimit) },
            CFNumber::from(1i64).as_CFType(),
        ));
        if let Some(ctx) = ctx {
            pairs.push((unsafe { cfs(kSecUseAuthenticationContext) }, ctx.clone()));
        }
        // Custom reason line on the OS Touch ID sheet — "read DATABASE_URL for
        // 'myapp' (agent claude)…" instead of the generic system default.
        if let Some(prompt) = prompt.filter(|p| !p.is_empty()) {
            pairs.push((
                unsafe { cfs(kSecUseOperationPrompt) },
                CFString::new(prompt).as_CFType(),
            ));
        }

        let dict = CFDictionary::from_CFType_pairs(&pairs);
        let mut result: CFTypeRef = ptr::null();
        let status = unsafe { SecItemCopyMatching(dict.as_concrete_TypeRef(), &mut result) };

        if status == errSecItemNotFound {
            return Ok(None);
        }
        if status != errSecSuccess {
            return Err(format!("SecItemCopyMatching failed (OSStatus {status})"));
        }
        if result.is_null() {
            return Ok(None);
        }
        let data = unsafe { CFData::wrap_under_create_rule(result as CFDataRef) };
        String::from_utf8(data.bytes().to_vec())
            .map(Some)
            .map_err(|_| "keychain value is not valid UTF-8".into())
    }

    pub fn delete() -> Result<(), String> {
        delete_account(ACCOUNT)
    }

    /// Store the vault master passphrase (account `vault-master`).
    pub fn store(passphrase: &str, strict: bool) -> Result<(), String> {
        store_account(ACCOUNT, passphrase, strict)
    }

    /// Read the master passphrase, triggering the Touch ID prompt. Ok(None) = not
    /// unlocked. When `strict`, attach a zero-reuse `LAContext` so this read forces a
    /// fresh tap (no grace-window reuse).
    ///
    /// A strict read that cannot build that context is an error, never a read without
    /// one: proceeding would serve the value under the system's default reuse grace —
    /// the exact behaviour strict mode exists to refuse — and would do it silently,
    /// since the sheet the operator would have recognised is what went missing.
    pub fn read(prompt: &str, strict: bool) -> Result<Option<String>, String> {
        let _ctx; // must outlive SecItemCopyMatching
        let ctx = if strict {
            match auth_context(0.0, Some(prompt)) {
                Ok(c) => {
                    _ctx = c;
                    Some(&_ctx)
                }
                Err(why) => return Err(strict_context_error(why)),
            }
        } else {
            None
        };
        read_account_with(ACCOUNT, ctx, Some(prompt))
    }

    /// The one message for every strict-mode context failure, so the three read paths
    /// cannot drift into describing the same condition differently.
    pub(crate) fn strict_context_error(why: &str) -> String {
        format!(
            "strict mode is on and no authentication context could be built ({why}), so this \
             read cannot be held to a fresh tap and is refused. Turn strict off with \
             `secrets unlock` to read under the system's reuse grace instead."
        )
    }

    // ── Plain (no-ACL) items: lease keys (LEASE_DESIGN.md §2d) ──
    //
    // Same data-protection keychain and access group as the vault master, but no
    // SecAccessControl: reads need no tap, and the entitlement is what bounds
    // access — only binaries whose signature carries the keychain-access-groups
    // entitlement can reach the item. The human's tap at `lease create` approves
    // that trade: one project's declared keys, tap-free until the TTL.

    /// Store a secret under `account` with no access control. Tap-free reads,
    /// entitled binaries only.
    pub fn store_plain(account: &str, secret: &str) -> Result<(), String> {
        let _ = delete_account(account); // replace any existing item
        let data = CFData::from_buffer(secret.as_bytes());
        let mut pairs = base_query(account);
        pairs.push((unsafe { cfs(kSecAttrAccessible) }, unsafe {
            cfs(kSecAttrAccessibleWhenUnlockedThisDeviceOnly as CFStringRef)
        }));
        pairs.push((unsafe { cfs(kSecValueData) }, data.as_CFType()));
        let dict = CFDictionary::from_CFType_pairs(&pairs);
        let status = unsafe { SecItemAdd(dict.as_concrete_TypeRef(), ptr::null_mut()) };
        if status == errSecSuccess {
            Ok(())
        } else {
            Err(format!("SecItemAdd failed (OSStatus {status})"))
        }
    }

    /// Read a plain item — no auth context, no prompt, no tap. Ok(None) = absent.
    pub fn read_plain(account: &str) -> Result<Option<String>, String> {
        read_account_with(account, None, None)
    }

    /// Delete a plain item (idempotent).
    pub fn delete_plain(account: &str) -> Result<(), String> {
        delete_account(account)
    }

    // ── Write-only inbox identity (AGENT_SECRET_LIFECYCLE.md) ──

    /// Store the inbox age identity (UserPresence — opened only at merge with a tap).
    /// Storing needs no tap; only reading does.
    pub fn store_inbox_identity(secret: &str) -> Result<(), String> {
        store_account(INBOX_ACCOUNT, secret, false)
    }

    /// Whether the inbox identity exists — without triggering a Touch ID prompt
    /// (returns attributes only, not the protected data). Lets `inbox init` /
    /// `ensure_recipient` be idempotent and tap-free.
    pub fn inbox_identity_exists() -> bool {
        let mut pairs = base_query(INBOX_ACCOUNT);
        pairs.push((
            unsafe { cfs(kSecReturnAttributes) },
            CFBoolean::true_value().as_CFType(),
        ));
        pairs.push((
            unsafe { cfs(kSecMatchLimit) },
            CFNumber::from(1i64).as_CFType(),
        ));
        let dict = CFDictionary::from_CFType_pairs(&pairs);
        let mut result: CFTypeRef = ptr::null();
        let status = unsafe { SecItemCopyMatching(dict.as_concrete_TypeRef(), &mut result) };
        if !result.is_null() {
            // Balance the +1 from a successful attributes return.
            unsafe { CFType::wrap_under_create_rule(result) };
        }
        status == errSecSuccess
    }

    /// Read several accounts under one auth context, so a non-strict merge opens the
    /// inbox identity + the vault master with a single Touch ID tap (the reuse window
    /// carries the first auth to the rest). In `strict` mode the context is zero-reuse,
    /// so each item still demands a fresh tap (by design). Returns one entry per
    /// account, in order; `None` = that account isn't present.
    pub fn read_accounts(
        accounts: &[&str],
        strict: bool,
        prompt: &str,
    ) -> Result<Vec<Option<String>>, String> {
        let _ctx; // must outlive every SecItemCopyMatching below
        let ctx = match auth_context(
            if strict { 0.0 } else { NONSTRICT_REUSE_SECS },
            Some(prompt),
        ) {
            Ok(c) => {
                _ctx = c;
                Some(&_ctx)
            }
            // Strict cannot fall back: without the zero-reuse context these reads
            // would share one tap, which is the batching strict mode refuses.
            // Non-strict loses only the shared tap and the sheet's reason line.
            Err(why) if strict => return Err(strict_context_error(why)),
            Err(_) => None,
        };
        let mut out = Vec::with_capacity(accounts.len());
        for account in accounts {
            out.push(read_account_with(account, ctx, Some(prompt))?);
        }
        Ok(out)
    }
}

/// Windows: DPAPI at rest + Windows Hello at the gate. Same interface, real
/// implementation — see `keychain_win.rs` for which of the macOS guarantees it
/// matches and which it does not.
#[cfg(windows)]
mod imp {
    pub use crate::keychain_win::{
        delete, delete_plain, inbox_identity_exists, read, read_accounts, read_plain, store,
        store_inbox_identity, store_plain,
    };
}

#[cfg(not(any(target_os = "macos", windows)))]
mod imp {
    pub fn store(_passphrase: &str, _strict: bool) -> Result<(), String> {
        Err("biometric Keychain is macOS-only".into())
    }
    pub fn read(_prompt: &str, _strict: bool) -> Result<Option<String>, String> {
        Ok(None)
    }
    pub fn delete() -> Result<(), String> {
        Ok(())
    }
    pub fn store_inbox_identity(_secret: &str) -> Result<(), String> {
        Err("biometric Keychain is macOS-only".into())
    }
    pub fn inbox_identity_exists() -> bool {
        false
    }
    pub fn read_accounts(
        _accounts: &[&str],
        _strict: bool,
        _prompt: &str,
    ) -> Result<Vec<Option<String>>, String> {
        Ok(Vec::new())
    }
    pub fn store_plain(_account: &str, _secret: &str) -> Result<(), String> {
        Err("Keychain lease keystore is macOS-only (set SECRETS_LEASE_KEYSTORE=file)".into())
    }
    pub fn read_plain(_account: &str) -> Result<Option<String>, String> {
        Ok(None)
    }
    pub fn delete_plain(_account: &str) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
pub(crate) use imp::{NONSTRICT_REUSE_SECS, auth_context, strict_context_error};
pub use imp::{
    delete, delete_plain, inbox_identity_exists, read, read_accounts, read_plain, store,
    store_inbox_identity, store_plain,
};
