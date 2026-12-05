//! macOS native-key probes (M0, plan Q6 + Q14). Results carry SHA-256
//! prefixes only, never key material.
//!
//! * Passkey PRF: `ASAuthorizationPlatformPublicKeyCredentialProvider`
//!   assertion with the PRF extension (macOS 15+). Needs the
//!   `webcredentials:` associated domain for the rpId and the AASA file on
//!   that domain. The output is compared with the browser snippet in
//!   docs/m0-windows-checklist.md §6a (same fingerprint function).
//! * Secure Enclave quick unlock: a P-256 key in the Secure Enclave, stored
//!   in the data-protection keychain under the app's access group, usable
//!   only after Touch ID with the current enrolment (`biometryCurrentSet`).
//!   ECDH with a fixed peer public key gives a deterministic secret, which
//!   `murmurvault_core::quick_unlock` turns into a wrap key.

use std::cell::RefCell;
use std::ptr;
use std::sync::mpsc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::error::CFError;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::base::{kCFAllocatorDefault, CFTypeRef, OSStatus};
use core_foundation_sys::error::CFErrorRef;
use murmurvault_core::kdf::{derive_kek_from_prf, PrfPurpose};
use murmurvault_core::quick_unlock::{self, Source};
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{define_class, AllocAnyThread, DefinedClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::NSWindow;
use objc2_authentication_services::{
    ASAuthorization, ASAuthorizationController, ASAuthorizationControllerDelegate,
    ASAuthorizationControllerPresentationContextProviding, ASAuthorizationPlatformPublicKeyCredentialAssertion,
    ASAuthorizationPlatformPublicKeyCredentialDescriptor, ASAuthorizationPlatformPublicKeyCredentialProvider,
    ASAuthorizationPublicKeyCredentialAssertionRequest, ASAuthorizationPublicKeyCredentialPRFAssertionInput,
    ASAuthorizationPublicKeyCredentialPRFAssertionInputValues,
    ASAuthorizationPublicKeyCredentialUserVerificationPreferenceRequired, ASAuthorizationRequest,
    ASPublicKeyCredential,
};
use objc2_foundation::{NSArray, NSData, NSError, NSObject, NSObjectProtocol, NSString};
use rand_core::RngCore;
use security_framework_sys::access_control::{
    kSecAccessControlBiometryCurrentSet, kSecAccessControlPrivateKeyUsage,
    kSecAttrAccessibleWhenUnlockedThisDeviceOnly, SecAccessControlCreateWithFlags,
};
use security_framework_sys::item::{
    kSecAttrAccessControl, kSecAttrAccessGroup, kSecAttrIsPermanent, kSecAttrKeyClass, kSecAttrKeyClassPrivate,
    kSecAttrKeyClassPublic, kSecAttrKeySizeInBits, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom, kSecAttrTokenID,
    kSecAttrTokenIDSecureEnclave, kSecClass, kSecClassKey, kSecPrivateKeyAttrs, kSecReturnRef,
    kSecUseDataProtectionKeychain,
};
use security_framework_sys::key::{
    kSecKeyAlgorithmECDHKeyExchangeStandard, SecKeyCopyAttributes, SecKeyCopyExternalRepresentation,
    SecKeyCopyKeyExchangeResult, SecKeyCopyPublicKey, SecKeyCreateRandomKey, SecKeyCreateWithData,
};
use security_framework_sys::keychain_item::{SecItemCopyMatching, SecItemDelete};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Runtime, WebviewWindow};
use zeroize::Zeroize;

const TEAM_ID: &str = "M7HMFQSD57";

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    // Not bound by security-framework-sys.
    static kSecAttrApplicationTag: core_foundation_sys::string::CFStringRef;
}
const ERR_SEC_SUCCESS: OSStatus = 0;
const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;

fn fingerprint(bytes: &[u8]) -> String {
    Sha256::digest(bytes)[..8].iter().map(|b| format!("{b:02x}")).collect()
}

// --- passkey PRF ----------------------------------------------------------------

struct PasskeyIvars {
    window: Retained<NSWindow>,
    reply: RefCell<Option<mpsc::Sender<Value>>>,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements; no Drop impl.
    #[unsafe(super = NSObject)]
    #[thread_kind = MainThreadOnly]
    #[ivars = PasskeyIvars]
    struct PasskeyDelegate;

    unsafe impl NSObjectProtocol for PasskeyDelegate {}

    unsafe impl ASAuthorizationControllerDelegate for PasskeyDelegate {
        #[unsafe(method(authorizationController:didCompleteWithAuthorization:))]
        fn did_complete(&self, _controller: &ASAuthorizationController, authorization: &ASAuthorization) {
            self.finish(assertion_result(authorization));
        }

        #[unsafe(method(authorizationController:didCompleteWithError:))]
        fn did_fail(&self, _controller: &ASAuthorizationController, error: &NSError) {
            self.finish(json!({
                "ok": false,
                "error": "E_ASSERTION",
                "domain": error.domain().to_string(),
                "code": error.code(),
                "message": error.localizedDescription().to_string(),
            }));
        }
    }

    unsafe impl ASAuthorizationControllerPresentationContextProviding for PasskeyDelegate {
        #[unsafe(method_id(presentationAnchorForAuthorizationController:))]
        fn anchor(&self, _controller: &ASAuthorizationController) -> Retained<NSWindow> {
            self.ivars().window.clone()
        }
    }
);

impl PasskeyDelegate {
    fn new(mtm: MainThreadMarker, window: Retained<NSWindow>, reply: mpsc::Sender<Value>) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(PasskeyIvars {
            window,
            reply: RefCell::new(Some(reply)),
        });
        // SAFETY: NSObject's init.
        unsafe { objc2::msg_send![super(this), init] }
    }

    fn finish(&self, value: Value) {
        if let Some(tx) = self.ivars().reply.borrow_mut().take() {
            let _ = tx.send(value);
        }
        ACTIVE.with(|a| a.borrow_mut().take());
    }
}

thread_local! {
    /// Keeps the controller and its (weakly referenced) delegate alive until
    /// the ceremony ends. Main thread only.
    static ACTIVE: RefCell<Option<(Retained<ASAuthorizationController>, Retained<PasskeyDelegate>)>> =
        const { RefCell::new(None) };
}

fn assertion_result(authorization: &ASAuthorization) -> Value {
    // SAFETY: plain property read.
    let credential = unsafe { authorization.credential() };
    let any: &objc2::runtime::AnyObject = credential.as_ref();
    let Some(assertion) = any.downcast_ref::<ASAuthorizationPlatformPublicKeyCredentialAssertion>() else {
        return json!({ "ok": false, "error": "E_UNEXPECTED_CREDENTIAL", "class": any.class().name().to_string_lossy() });
    };
    // SAFETY: plain property reads on a completed assertion.
    let (cred_id, prf) = unsafe { (assertion.credentialID().to_vec(), assertion.prf()) };
    // SAFETY: plain property read.
    let mut first = prf.map(|p| unsafe { p.first() }.to_vec());
    let out = json!({
        "ok": true,
        "credential_id": URL_SAFE_NO_PAD.encode(&cred_id),
        "prf_returned": first.is_some(),
        "prf_len": first.as_ref().map(Vec::len),
        // Same function as the browser snippet: SHA-256 prefix of the PRF output.
        "prf_fingerprint": first.as_deref().map(fingerprint),
        "mk_kek_fingerprint": first.as_deref().and_then(|p| {
            derive_kek_from_prf(p, PrfPurpose::MasterKey).ok().map(|k| fingerprint(k.expose()))
        }),
    });
    if let Some(p) = first.as_mut() {
        p.zeroize();
    }
    out
}

/// Runs one platform-passkey assertion with PRF `eval.first = prf_salt`.
pub fn passkey_prf_probe<R: Runtime>(
    window: &WebviewWindow<R>,
    rp_id: &str,
    prf_salt_b64: &str,
    credential_ids: &[String],
) -> Value {
    let Ok(salt) = URL_SAFE_NO_PAD.decode(prf_salt_b64.trim()) else {
        return json!({ "ok": false, "error": "E_SALT_ENCODING" });
    };
    let Ok(ids) = credential_ids
        .iter()
        .map(|c| URL_SAFE_NO_PAD.decode(c.trim()))
        .collect::<Result<Vec<_>, _>>()
    else {
        return json!({ "ok": false, "error": "E_CREDENTIAL_ID_ENCODING" });
    };
    let mut challenge = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut challenge);
    let rp_id_echo = rp_id.to_string();
    let salt_fingerprint = fingerprint(&salt);
    let allowed = ids.len();
    let rp_id = rp_id.to_string();
    let (tx, rx) = mpsc::channel();
    let w = window.clone();
    let started = window.run_on_main_thread(move || {
        let Some(mtm) = MainThreadMarker::new() else {
            let _ = tx.send(json!({ "ok": false, "error": "E_MAIN_THREAD" }));
            return;
        };
        let Ok(ptr) = w.ns_window() else {
            let _ = tx.send(json!({ "ok": false, "error": "E_WINDOW" }));
            return;
        };
        // SAFETY: Tauri hands out the live NSWindow; we are on the main thread
        // and retain it for the ceremony.
        let Some(ns_window) = (unsafe { Retained::retain(ptr.cast::<NSWindow>()) }) else {
            let _ = tx.send(json!({ "ok": false, "error": "E_WINDOW" }));
            return;
        };
        // SAFETY: AuthenticationServices calls with valid arguments, on the
        // main thread as the controller requires.
        unsafe {
            let provider = ASAuthorizationPlatformPublicKeyCredentialProvider::initWithRelyingPartyIdentifier(
                ASAuthorizationPlatformPublicKeyCredentialProvider::alloc(),
                &NSString::from_str(&rp_id),
            );
            let request = provider.createCredentialAssertionRequestWithChallenge(&NSData::with_bytes(&challenge));
            if let Some(required) = ASAuthorizationPublicKeyCredentialUserVerificationPreferenceRequired {
                request.setUserVerificationPreference(required);
            }
            if !ids.is_empty() {
                let descriptors: Vec<Retained<ASAuthorizationPlatformPublicKeyCredentialDescriptor>> = ids
                    .iter()
                    .map(|id| {
                        ASAuthorizationPlatformPublicKeyCredentialDescriptor::initWithCredentialID(
                            ASAuthorizationPlatformPublicKeyCredentialDescriptor::alloc(),
                            &NSData::with_bytes(id),
                        )
                    })
                    .collect();
                request.setAllowedCredentials(&NSArray::from_retained_slice(&descriptors));
            }
            let values = ASAuthorizationPublicKeyCredentialPRFAssertionInputValues::initWithSaltInput1_saltInput2(
                ASAuthorizationPublicKeyCredentialPRFAssertionInputValues::alloc(),
                &NSData::with_bytes(&salt),
                None,
            );
            let prf = ASAuthorizationPublicKeyCredentialPRFAssertionInput::initWithInputValues_perCredentialInputValues(
                ASAuthorizationPublicKeyCredentialPRFAssertionInput::alloc(),
                Some(&values),
                None,
            );
            request.setPrf(Some(&prf));
            let request: Retained<ASAuthorizationRequest> = Retained::into_super(request);
            let controller = ASAuthorizationController::initWithAuthorizationRequests(
                ASAuthorizationController::alloc(),
                &NSArray::from_retained_slice(&[request]),
            );
            let delegate = PasskeyDelegate::new(mtm, ns_window, tx);
            controller.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
            controller.setPresentationContextProvider(Some(ProtocolObject::from_ref(&*delegate)));
            controller.performRequests();
            ACTIVE.with(|a| *a.borrow_mut() = Some((controller, delegate)));
        }
    });
    if started.is_err() {
        return json!({ "ok": false, "error": "E_MAIN_THREAD" });
    }
    let result = rx
        .recv_timeout(Duration::from_secs(180))
        .unwrap_or_else(|_| json!({ "ok": false, "error": "E_TIMEOUT" }));
    json!({
        "ok": result["ok"].as_bool().unwrap_or(false),
        "rp_id": rp_id_echo,
        "allowed_credentials": allowed,
        "prf_salt_fingerprint": salt_fingerprint,
        "result": result,
        "expect": "result.prf_fingerprint == browser snippet prf_fingerprint for the same credential + salt",
    })
}

// --- Secure Enclave quick unlock -----------------------------------------------

/// Fixed peer public key (uncompressed X9.63 P-256) for the probe's ECDH. Its
/// private half was discarded. Real quick unlock stores a fresh peer public
/// key per vault next to the wrapped key.
const PROBE_PEER_PUBLIC_KEY: &str = "042eaf1c89b61c734f2ee676cda032666f44f00548a9441b1b3488cc5cda01ac3cf47adab4b03e9e964eb52aa0d9e667528e09ebb012554f7173151370865d6049";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn access_group<R: Runtime>(app: &AppHandle<R>) -> String {
    format!("{TEAM_ID}.{}", app.config().identifier)
}

fn tag(name: &str) -> CFData {
    CFData::from_buffer(format!("com.murmurvault.quick-unlock.{name}").as_bytes())
}

fn cf_error(err: CFErrorRef) -> String {
    if err.is_null() {
        return "unknown".into();
    }
    // SAFETY: Create rule: the error is ours.
    let e = unsafe { CFError::wrap_under_create_rule(err) };
    format!("{} {}: {}", e.domain(), e.code(), e.description())
}

fn key_query(group: &str, name: &str, return_ref: bool) -> CFDictionary<CFString, CFType> {
    // SAFETY: framework constants.
    unsafe {
        let mut pairs = vec![
            (
                CFString::wrap_under_get_rule(kSecClass),
                CFString::wrap_under_get_rule(kSecClassKey).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrKeyClass),
                CFString::wrap_under_get_rule(kSecAttrKeyClassPrivate).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrApplicationTag),
                tag(name).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrAccessGroup),
                CFString::new(group).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain),
                CFBoolean::true_value().as_CFType(),
            ),
        ];
        if return_ref {
            pairs.push((
                CFString::wrap_under_get_rule(kSecReturnRef),
                CFBoolean::true_value().as_CFType(),
            ));
        }
        CFDictionary::from_CFType_pairs(&pairs)
    }
}

/// Finds the key; `Ok(None)` when it does not exist.
fn find_key(group: &str, name: &str) -> Result<Option<CFType>, String> {
    let query = key_query(group, name, true);
    let mut out: CFTypeRef = ptr::null();
    // SAFETY: valid query; out receives a +1 reference on success.
    let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut out) };
    match status {
        ERR_SEC_SUCCESS if !out.is_null() => Ok(Some(unsafe { CFType::wrap_under_create_rule(out) })),
        ERR_SEC_ITEM_NOT_FOUND => Ok(None),
        s => Err(format!("E_KEYCHAIN_FIND {s}")),
    }
}

fn create_key(group: &str, name: &str) -> Result<CFType, String> {
    let mut err: CFErrorRef = ptr::null_mut();
    // SAFETY: framework constants; Create rule on the result.
    let access = unsafe {
        SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly.cast(),
            kSecAccessControlPrivateKeyUsage | kSecAccessControlBiometryCurrentSet,
            &mut err,
        )
    };
    if access.is_null() {
        return Err(format!("E_ACCESS_CONTROL {}", cf_error(err)));
    }
    // SAFETY: +1 reference we own.
    let access = unsafe { CFType::wrap_under_create_rule(access.cast()) };
    // SAFETY: framework constants.
    let params = unsafe {
        let private_attrs = CFDictionary::from_CFType_pairs(&[
            (
                CFString::wrap_under_get_rule(kSecAttrIsPermanent),
                CFBoolean::true_value().as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrApplicationTag),
                tag(name).as_CFType(),
            ),
            (CFString::wrap_under_get_rule(kSecAttrAccessControl), access),
        ]);
        CFDictionary::from_CFType_pairs(&[
            (
                CFString::wrap_under_get_rule(kSecAttrKeyType),
                CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrKeySizeInBits),
                CFNumber::from(256i32).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrTokenID),
                CFString::wrap_under_get_rule(kSecAttrTokenIDSecureEnclave).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrAccessGroup),
                CFString::new(group).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain),
                CFBoolean::true_value().as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecPrivateKeyAttrs),
                private_attrs.as_CFType(),
            ),
        ])
    };
    let mut err: CFErrorRef = ptr::null_mut();
    // SAFETY: valid parameters; Create rule on the result.
    let key = unsafe { SecKeyCreateRandomKey(params.as_concrete_TypeRef(), &mut err) };
    if key.is_null() {
        return Err(format!("E_SE_CREATE {}", cf_error(err)));
    }
    // SAFETY: +1 reference we own.
    Ok(unsafe { CFType::wrap_under_create_rule(key.cast()) })
}

fn peer_public_key() -> Result<CFType, String> {
    let bytes = CFData::from_buffer(&unhex(PROBE_PEER_PUBLIC_KEY));
    // SAFETY: framework constants.
    let attrs = unsafe {
        CFDictionary::from_CFType_pairs(&[
            (
                CFString::wrap_under_get_rule(kSecAttrKeyType),
                CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrKeyClass),
                CFString::wrap_under_get_rule(kSecAttrKeyClassPublic).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrKeySizeInBits),
                CFNumber::from(256i32).as_CFType(),
            ),
        ])
    };
    let mut err: CFErrorRef = ptr::null_mut();
    // SAFETY: valid data and attributes; Create rule.
    let key = unsafe { SecKeyCreateWithData(bytes.as_concrete_TypeRef(), attrs.as_concrete_TypeRef(), &mut err) };
    if key.is_null() {
        return Err(format!("E_PEER_KEY {}", cf_error(err)));
    }
    // SAFETY: +1 reference we own.
    Ok(unsafe { CFType::wrap_under_create_rule(key.cast()) })
}

fn public_key_bytes(private: &CFType) -> Result<Vec<u8>, String> {
    // SAFETY: private is a SecKey; Create rule on both results.
    unsafe {
        let public = SecKeyCopyPublicKey(private.as_CFTypeRef() as _);
        if public.is_null() {
            return Err("E_SE_PUBLIC".into());
        }
        let public = CFType::wrap_under_create_rule(public.cast());
        let mut err: CFErrorRef = ptr::null_mut();
        let data = SecKeyCopyExternalRepresentation(public.as_CFTypeRef() as _, &mut err);
        if data.is_null() {
            return Err(format!("E_SE_PUBLIC {}", cf_error(err)));
        }
        Ok(CFData::wrap_under_create_rule(data).bytes().to_vec())
    }
}

/// Token and access-control constraints of the key, for the report
/// (descriptions only; no key material).
fn key_attributes(private: &CFType) -> Value {
    // SAFETY: private is a SecKey; Create rule on the dictionary.
    let attrs = unsafe { SecKeyCopyAttributes(private.as_CFTypeRef() as _) };
    if attrs.is_null() {
        return json!(null);
    }
    // SAFETY: +1 dictionary we own.
    let attrs: CFDictionary<CFString, CFType> = unsafe { CFDictionary::wrap_under_create_rule(attrs) };
    let describe = |key: CFStringRefStatic| {
        // SAFETY: framework constant.
        let k = unsafe { CFString::wrap_under_get_rule(key) };
        attrs.find(&k).map(|v| format!("{v:?}"))
    };
    json!({
        // SAFETY: framework constants.
        "token_id": describe(unsafe { kSecAttrTokenID }),
        "access_control": describe(unsafe { kSecAttrAccessControl }),
    })
}

type CFStringRefStatic = core_foundation_sys::string::CFStringRef;

/// Touch ID prompt happens here (private key use).
fn ecdh(private: &CFType, peer: &CFType) -> Result<Vec<u8>, String> {
    let params: CFDictionary<CFString, CFType> = CFDictionary::from_CFType_pairs(&[]);
    let mut err: CFErrorRef = ptr::null_mut();
    // SAFETY: SecKeys of matching type; Create rule on the result.
    let data = unsafe {
        SecKeyCopyKeyExchangeResult(
            private.as_CFTypeRef() as _,
            kSecKeyAlgorithmECDHKeyExchangeStandard,
            peer.as_CFTypeRef() as _,
            params.as_concrete_TypeRef(),
            &mut err,
        )
    };
    if data.is_null() {
        return Err(format!("E_SE_ECDH {}", cf_error(err)));
    }
    // SAFETY: +1 CFData we own.
    let data = unsafe { CFData::wrap_under_create_rule(data) };
    Ok(data.bytes().to_vec())
}

/// Creates the probe key if missing, runs ECDH (Touch ID) and derives the
/// quick-unlock key. Same key + same peer must give the same fingerprints
/// after an app restart.
pub fn secure_enclave_probe<R: Runtime>(app: &AppHandle<R>, key_name: &str) -> Value {
    let group = access_group(app);
    let run = || -> Result<Value, String> {
        let (key, created) = match find_key(&group, key_name)? {
            Some(k) => (k, false),
            None => (create_key(&group, key_name)?, true),
        };
        let public = public_key_bytes(&key)?;
        let peer = peer_public_key()?;
        let started = std::time::Instant::now();
        let mut secret = ecdh(&key, &peer)?;
        let ecdh_ms = started.elapsed().as_millis();
        let wrap = quick_unlock::derive_key(&secret, Source::MacSecureEnclaveEcdh, "m0", key_name)
            .map_err(|e| e.code().to_string());
        let out = json!({
            "access_group": group,
            "key_name": key_name,
            "created_now": created,
            "se_public_key_fingerprint": fingerprint(&public),
            "key_attributes": key_attributes(&key),
            "ecdh_secret_len": secret.len(),
            // Includes the Touch ID prompt: a human touch takes >= ~500 ms.
            "ecdh_ms": ecdh_ms,
            "ecdh_secret_fingerprint": fingerprint(&secret),
            "quick_unlock_key_fingerprint": fingerprint(wrap?.expose()),
        });
        secret.zeroize();
        Ok(out)
    };
    match run() {
        Ok(v) => json!({ "ok": true, "result": v }),
        Err(e) => json!({ "ok": false, "error": e, "access_group": group }),
    }
}

pub fn secure_enclave_delete<R: Runtime>(app: &AppHandle<R>, key_name: &str) -> Value {
    let group = access_group(app);
    let query = key_query(&group, key_name, false);
    // SAFETY: valid query.
    let status = unsafe { SecItemDelete(query.as_concrete_TypeRef()) };
    json!({ "ok": status == ERR_SEC_SUCCESS || status == ERR_SEC_ITEM_NOT_FOUND, "status": status })
}
