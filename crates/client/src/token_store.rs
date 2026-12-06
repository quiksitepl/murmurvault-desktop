//! Where the device token lives between launches (plan Q13): the macOS
//! data-protection keychain (this device only, app access group) or the
//! Windows Credential Manager (DPAPI-protected, local machine, this user).
//!
//! The token is the only account credential the app stores. Vault keys are
//! never in here.

use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::error::{ApiError, ErrorCode};

pub trait TokenStore: Send + Sync {
    fn load(&self) -> Result<Option<Zeroizing<String>>, ApiError>;
    fn save(&self, token: &str) -> Result<(), ApiError>;
    /// Succeeds when there was nothing to delete.
    fn delete(&self) -> Result<(), ApiError>;
    /// Which store is in use, for diagnostics.
    fn backend(&self) -> &'static str {
        "memory"
    }
}

fn store_error() -> ApiError {
    ApiError::new(ErrorCode::TokenStore)
}

/// Process memory only (tests, and a last resort that never persists).
#[derive(Default)]
pub struct MemoryStore(Mutex<Option<Zeroizing<String>>>);

impl TokenStore for MemoryStore {
    fn load(&self) -> Result<Option<Zeroizing<String>>, ApiError> {
        Ok(self.0.lock().map_err(|_| store_error())?.clone())
    }

    fn save(&self, token: &str) -> Result<(), ApiError> {
        *self.0.lock().map_err(|_| store_error())? = Some(Zeroizing::new(token.to_string()));
        Ok(())
    }

    fn delete(&self) -> Result<(), ApiError> {
        *self.0.lock().map_err(|_| store_error())? = None;
        Ok(())
    }
}

/// The OS store for this bundle and server. The account name includes the
/// server host, so a staging token is never offered to production.
pub fn os_store(identifier: &str, server_slot: &str) -> Box<dyn TokenStore> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::KeychainStore::new(identifier, server_slot))
    }
    #[cfg(windows)]
    {
        Box::new(win::CredentialStore::new(identifier, server_slot))
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (identifier, server_slot);
        Box::new(MemoryStore::default())
    }
}

fn account_name(server_slot: &str) -> String {
    format!("device-token@{server_slot}")
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ptr;
    use std::sync::Mutex;

    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::CFString;
    use core_foundation_sys::base::{CFTypeRef, OSStatus};
    use core_foundation_sys::string::CFStringRef;
    use security_framework_sys::access_control::kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    use security_framework_sys::item::{
        kSecAttrAccessGroup, kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
        kSecClassGenericPassword, kSecMatchLimit, kSecReturnData, kSecUseDataProtectionKeychain, kSecValueData,
    };
    use security_framework_sys::keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate};
    use zeroize::{Zeroize, Zeroizing};

    use super::{account_name, store_error, TokenStore};
    use crate::error::ApiError;

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        // Not bound by security-framework-sys.
        static kSecAttrAccessible: CFStringRef;
        static kSecMatchLimitOne: CFStringRef;
    }

    const TEAM_ID: &str = "M7HMFQSD57";
    const ERR_SEC_SUCCESS: OSStatus = 0;
    const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;
    const ERR_SEC_DUPLICATE_ITEM: OSStatus = -25299;
    const ERR_SEC_MISSING_ENTITLEMENT: OSStatus = -34018;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Mode {
        /// Data-protection keychain, app access group (signed builds).
        DataProtection,
        /// Debug builds without the keychain-access-groups entitlement
        /// (`npm run dev`, unsigned CI bundles): the legacy login keychain.
        Legacy,
    }

    pub struct KeychainStore {
        service: String,
        account: String,
        access_group: String,
        mode: Mutex<Mode>,
    }

    fn key(k: CFStringRef) -> CFString {
        // SAFETY: Security framework constants are valid static CFStrings.
        unsafe { CFString::wrap_under_get_rule(k) }
    }

    impl KeychainStore {
        pub fn new(identifier: &str, server_slot: &str) -> Self {
            let store = Self {
                service: identifier.to_string(),
                account: account_name(server_slot),
                access_group: format!("{TEAM_ID}.{identifier}"),
                mode: Mutex::new(Mode::DataProtection),
            };
            // Debug builds: settle the backend now, not at first use, so
            // `backend()` can name per-backend device files (wipe marker,
            // cache) before anything is read. A signed and an unsigned
            // debug build then never clear each other's pending wipe.
            if cfg!(debug_assertions) {
                let probe = CFDictionary::from_CFType_pairs(&store.base(Mode::DataProtection));
                // SAFETY: valid dictionary; no result requested.
                let status = unsafe { SecItemCopyMatching(probe.as_concrete_TypeRef(), ptr::null_mut()) };
                if status == ERR_SEC_MISSING_ENTITLEMENT {
                    if let Ok(mut m) = store.mode.lock() {
                        *m = Mode::Legacy;
                    }
                }
            }
            store
        }

        fn mode(&self) -> Mode {
            self.mode.lock().map(|m| *m).unwrap_or(Mode::DataProtection)
        }

        fn base(&self, mode: Mode) -> Vec<(CFString, CFType)> {
            let mut q = vec![
                (
                    key(unsafe { kSecClass }),
                    key(unsafe { kSecClassGenericPassword }).as_CFType(),
                ),
                (
                    key(unsafe { kSecAttrService }),
                    CFString::new(&self.service).as_CFType(),
                ),
                (
                    key(unsafe { kSecAttrAccount }),
                    CFString::new(&self.account).as_CFType(),
                ),
            ];
            if mode == Mode::DataProtection {
                q.push((
                    key(unsafe { kSecUseDataProtectionKeychain }),
                    CFBoolean::true_value().as_CFType(),
                ));
                q.push((
                    key(unsafe { kSecAttrAccessGroup }),
                    CFString::new(&self.access_group).as_CFType(),
                ));
            }
            q
        }

        /// Runs `op` in the current mode; a debug build that lacks the
        /// entitlement switches to the legacy keychain once and retries.
        fn with_mode<T>(&self, op: impl Fn(Mode) -> Result<T, OSStatus>) -> Result<T, ApiError> {
            let mode = self.mode();
            match op(mode) {
                Ok(v) => Ok(v),
                Err(ERR_SEC_MISSING_ENTITLEMENT) if cfg!(debug_assertions) && mode == Mode::DataProtection => {
                    if let Ok(mut m) = self.mode.lock() {
                        *m = Mode::Legacy;
                    }
                    op(Mode::Legacy).map_err(|_| store_error())
                }
                Err(_) => Err(store_error()),
            }
        }
    }

    impl TokenStore for KeychainStore {
        fn load(&self) -> Result<Option<Zeroizing<String>>, ApiError> {
            self.with_mode(|mode| {
                let mut q = self.base(mode);
                q.push((key(unsafe { kSecReturnData }), CFBoolean::true_value().as_CFType()));
                q.push((
                    key(unsafe { kSecMatchLimit }),
                    key(unsafe { kSecMatchLimitOne }).as_CFType(),
                ));
                let query = CFDictionary::from_CFType_pairs(&q);
                let mut out: CFTypeRef = ptr::null();
                // SAFETY: valid dictionary; `out` receives a +1 CFData on success.
                let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut out) };
                match status {
                    ERR_SEC_SUCCESS if !out.is_null() => {
                        // SAFETY: kSecReturnData + MatchLimitOne returns one CFData (create rule).
                        let data = unsafe { CFData::wrap_under_create_rule(out.cast()) };
                        let mut bytes = data.bytes().to_vec();
                        let text = String::from_utf8(bytes.clone()).ok();
                        bytes.zeroize();
                        Ok(text.map(Zeroizing::new))
                    }
                    ERR_SEC_ITEM_NOT_FOUND => Ok(None),
                    ERR_SEC_SUCCESS => Ok(None),
                    other => Err(other),
                }
            })
        }

        fn save(&self, token: &str) -> Result<(), ApiError> {
            self.with_mode(|mode| {
                let data = CFData::from_buffer(token.as_bytes());
                let query = CFDictionary::from_CFType_pairs(&self.base(mode));
                let update = CFDictionary::from_CFType_pairs(&[(key(unsafe { kSecValueData }), data.as_CFType())]);
                let mut attrs = self.base(mode);
                attrs.push((key(unsafe { kSecValueData }), data.as_CFType()));
                attrs.push((
                    key(unsafe { kSecAttrAccessible }),
                    key(unsafe { kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly }).as_CFType(),
                ));
                attrs.push((
                    key(unsafe { kSecAttrSynchronizable }),
                    CFBoolean::false_value().as_CFType(),
                ));
                let attrs = CFDictionary::from_CFType_pairs(&attrs);
                // Update, else add; an add that loses a race to another
                // writer (duplicate) goes back to update. Success only once
                // our value was actually written.
                for _ in 0..3 {
                    // SAFETY: valid dictionaries.
                    match unsafe { SecItemUpdate(query.as_concrete_TypeRef(), update.as_concrete_TypeRef()) } {
                        ERR_SEC_SUCCESS => return Ok(()),
                        ERR_SEC_ITEM_NOT_FOUND => {}
                        other => return Err(other),
                    }
                    // SAFETY: valid dictionary; no result requested.
                    match unsafe { SecItemAdd(attrs.as_concrete_TypeRef(), ptr::null_mut()) } {
                        ERR_SEC_SUCCESS => return Ok(()),
                        ERR_SEC_DUPLICATE_ITEM => continue,
                        other => return Err(other),
                    }
                }
                Err(ERR_SEC_DUPLICATE_ITEM)
            })
        }

        fn backend(&self) -> &'static str {
            match self.mode() {
                Mode::DataProtection => "data-protection-keychain",
                Mode::Legacy => "legacy-keychain",
            }
        }

        fn delete(&self) -> Result<(), ApiError> {
            self.with_mode(|mode| {
                let query = CFDictionary::from_CFType_pairs(&self.base(mode));
                // SAFETY: valid dictionary.
                match unsafe { SecItemDelete(query.as_concrete_TypeRef()) } {
                    ERR_SEC_SUCCESS | ERR_SEC_ITEM_NOT_FOUND => Ok(()),
                    other => Err(other),
                }
            })
        }
    }
}

#[cfg(windows)]
mod win {
    use windows::core::{HSTRING, PWSTR};
    use windows::Win32::Foundation::ERROR_NOT_FOUND;
    use windows::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_FLAGS, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    };
    use zeroize::{Zeroize, Zeroizing};

    use super::{account_name, store_error, TokenStore};
    use crate::error::ApiError;

    pub struct CredentialStore {
        target: HSTRING,
        user: HSTRING,
    }

    impl CredentialStore {
        pub fn new(identifier: &str, server_slot: &str) -> Self {
            let account = account_name(server_slot);
            Self {
                target: HSTRING::from(format!("{identifier}/{account}")),
                user: HSTRING::from(account),
            }
        }
    }

    fn not_found(e: &windows::core::Error) -> bool {
        e.code() == ERROR_NOT_FOUND.to_hresult()
    }

    impl TokenStore for CredentialStore {
        fn load(&self) -> Result<Option<Zeroizing<String>>, ApiError> {
            let mut cred: *mut CREDENTIALW = std::ptr::null_mut();
            // SAFETY: valid target string; `cred` receives an allocation we free.
            match unsafe { CredReadW(&self.target, CRED_TYPE_GENERIC, None, &mut cred) } {
                Ok(()) => {}
                Err(e) if not_found(&e) => return Ok(None),
                Err(_) => return Err(store_error()),
            }
            // SAFETY: CredReadW succeeded, so `cred` points at a CREDENTIALW
            // whose blob has CredentialBlobSize bytes (or is null when 0).
            let result = unsafe {
                let c = &*cred;
                let size = c.CredentialBlobSize as usize;
                let text = if c.CredentialBlob.is_null() || size == 0 {
                    None
                } else {
                    let blob = std::slice::from_raw_parts_mut(c.CredentialBlob, size);
                    let mut bytes = blob.to_vec();
                    // Wipe the system's copy before handing it back.
                    blob.zeroize();
                    let text = String::from_utf8(bytes.clone()).ok();
                    bytes.zeroize();
                    text
                };
                CredFree(cred.cast());
                text
            };
            Ok(result.map(Zeroizing::new))
        }

        fn save(&self, token: &str) -> Result<(), ApiError> {
            let mut blob = Zeroizing::new(token.as_bytes().to_vec());
            let cred = CREDENTIALW {
                Flags: CRED_FLAGS(0),
                Type: CRED_TYPE_GENERIC,
                TargetName: PWSTR(self.target.as_ptr() as *mut u16),
                CredentialBlobSize: u32::try_from(blob.len()).map_err(|_| store_error())?,
                CredentialBlob: blob.as_mut_ptr(),
                // This machine and this Windows user only; never roams.
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                UserName: PWSTR(self.user.as_ptr() as *mut u16),
                ..Default::default()
            };
            // SAFETY: every pointer in `cred` outlives the call.
            unsafe { CredWriteW(&cred, 0) }.map_err(|_| store_error())
        }

        fn backend(&self) -> &'static str {
            "credential-manager"
        }

        fn delete(&self) -> Result<(), ApiError> {
            // SAFETY: valid target string.
            match unsafe { CredDeleteW(&self.target, CRED_TYPE_GENERIC, None) } {
                Ok(()) => Ok(()),
                Err(e) if not_found(&e) => Ok(()),
                Err(_) => Err(store_error()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_round_trip() {
        let s = MemoryStore::default();
        assert!(s.load().unwrap().is_none());
        s.save("mvt_1").unwrap();
        assert_eq!(s.load().unwrap().unwrap().as_str(), "mvt_1");
        s.delete().unwrap();
        s.delete().unwrap();
        assert!(s.load().unwrap().is_none());
    }

    /// Touches the real OS store; run by hand:
    /// `cargo test -p murmurvault-client -- --ignored os_store_round_trip`.
    #[test]
    #[ignore]
    fn os_store_round_trip() {
        let s = os_store("com.murmurvault.desktop.test", "example.invalid");
        s.delete().unwrap();
        assert!(s.load().unwrap().is_none());
        s.save("mvt_test").unwrap();
        s.save("mvt_test2").unwrap();
        assert_eq!(s.load().unwrap().unwrap().as_str(), "mvt_test2");
        s.delete().unwrap();
        assert!(s.load().unwrap().is_none());
    }
}
