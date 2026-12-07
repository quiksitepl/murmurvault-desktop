//! macOS: passkey PRF through AuthenticationServices
//! (`ASAuthorizationPlatformPublicKeyCredentialProvider`, macOS 15+) and the
//! Secure Enclave quick-unlock secret (M0: byte-identical PRF to the
//! browser, stable ECDH across restarts and rebuilds).
//!
//! Passkeys need the `webcredentials:` associated domain for the rpId and
//! the AASA file on that domain. The Secure Enclave keys live in the
//! data-protection keychain under the app's access group, usable only after
//! Touch ID with the current enrolment (`biometryCurrentSet`), this device
//! only. ECDH is deterministic (SE ECDSA signatures are not), so ECDH with
//! a stored peer public key gives the same secret every time.

use std::cell::RefCell;
use std::ptr;
use std::sync::mpsc;
use std::time::Duration;

use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::error::CFError;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::base::{kCFAllocatorDefault, CFTypeRef, OSStatus};
use core_foundation_sys::error::CFErrorRef;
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
use objc2_local_authentication::{LAContext, LAPolicy};
use rand_core::RngCore;
use security_framework_sys::access_control::{
    kSecAccessControlBiometryCurrentSet, kSecAccessControlPrivateKeyUsage,
    kSecAttrAccessibleWhenUnlockedThisDeviceOnly, SecAccessControlCreateWithFlags,
};
use security_framework_sys::item::{
    kSecAttrAccessControl, kSecAttrAccessGroup, kSecAttrIsPermanent, kSecAttrKeyClass, kSecAttrKeyClassPrivate,
    kSecAttrKeyClassPublic, kSecAttrKeySizeInBits, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom, kSecAttrLabel,
    kSecAttrTokenID, kSecAttrTokenIDSecureEnclave, kSecClass, kSecClassKey, kSecPrivateKeyAttrs, kSecReturnRef,
    kSecUseAuthenticationContext, kSecUseDataProtectionKeychain,
};
use security_framework_sys::key::{
    kSecKeyAlgorithmECDHKeyExchangeStandard, SecKeyCopyExternalRepresentation, SecKeyCopyKeyExchangeResult,
    SecKeyCopyPublicKey, SecKeyCreateRandomKey, SecKeyCreateWithData,
};
use security_framework_sys::keychain_item::{SecItemCopyMatching, SecItemDelete};
use tauri::{AppHandle, Runtime, WebviewWindow};
use zeroize::Zeroizing;

use super::{AuthError, Enrolled, PrfAssertion, PRF_LEN};

const TEAM_ID: &str = "M7HMFQSD57";

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    // Not bound by security-framework-sys.
    static kSecAttrApplicationTag: core_foundation_sys::string::CFStringRef;
}
const ERR_SEC_SUCCESS: OSStatus = 0;
const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;
const ERR_SEC_USER_CANCELED: isize = -128;
const ERR_SEC_AUTH_FAILED: isize = -25293;
const ERR_SEC_MISSING_ENTITLEMENT: OSStatus = -34018;

/// How long a passkey prompt may stay open.
const PASSKEY_TIMEOUT: Duration = Duration::from_secs(5 * 60);

// --- passkey PRF -------------------------------------------------------------

type Reply = mpsc::Sender<Result<PrfAssertion, AuthError>>;

struct PasskeyIvars {
    window: Retained<NSWindow>,
    reply: RefCell<Option<Reply>>,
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
            self.finish(read_assertion(authorization));
        }

        #[unsafe(method(authorizationController:didCompleteWithError:))]
        fn did_fail(&self, _controller: &ASAuthorizationController, error: &NSError) {
            self.finish(Err(passkey_error(error)));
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
    fn new(mtm: MainThreadMarker, window: Retained<NSWindow>, reply: Reply) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(PasskeyIvars {
            window,
            reply: RefCell::new(Some(reply)),
        });
        // SAFETY: NSObject's init.
        unsafe { objc2::msg_send![super(this), init] }
    }

    fn finish(&self, result: Result<PrfAssertion, AuthError>) {
        if let Some(tx) = self.ivars().reply.borrow_mut().take() {
            let _ = tx.send(result);
        }
        ACTIVE.with(|a| a.borrow_mut().take());
    }
}

thread_local! {
    /// Keeps the controller and its (weakly referenced) delegate alive until
    /// the ceremony ends. Main thread only; one ceremony at a time.
    static ACTIVE: RefCell<Option<(Retained<ASAuthorizationController>, Retained<PasskeyDelegate>)>> =
        const { RefCell::new(None) };
}

/// `ASAuthorizationError` codes (AuthenticationServices).
fn passkey_error(error: &NSError) -> AuthError {
    match error.code() {
        // canceled: the person closed the sheet (also the "no passkey" one).
        1001 => AuthError::Cancelled,
        // unknown, invalidResponse, notHandled, failed, notInteractive…
        _ => AuthError::Failed,
    }
}

fn read_assertion(authorization: &ASAuthorization) -> Result<PrfAssertion, AuthError> {
    // SAFETY: plain property read.
    let credential = unsafe { authorization.credential() };
    let any: &objc2::runtime::AnyObject = credential.as_ref();
    let assertion = any
        .downcast_ref::<ASAuthorizationPlatformPublicKeyCredentialAssertion>()
        .ok_or(AuthError::Failed)?;
    // SAFETY: plain property reads on a completed assertion.
    let (credential_id, prf) = unsafe { (assertion.credentialID().to_vec(), assertion.prf()) };
    // SAFETY: plain property read.
    let first = prf.map(|p| unsafe { p.first() }).ok_or(AuthError::PrfUnsupported)?;
    // Copied straight into a zeroizing buffer; the NSData is released.
    let mut out = Zeroizing::new(vec![0u8; first.length()]);
    if out.len() != PRF_LEN {
        return Err(AuthError::PrfUnsupported);
    }
    // SAFETY: `out` has exactly `first.length()` bytes.
    unsafe { first.getBytes_length(std::ptr::NonNull::new_unchecked(out.as_mut_ptr().cast()), out.len()) };
    if credential_id.is_empty() {
        return Err(AuthError::Failed);
    }
    Ok(PrfAssertion {
        credential_id,
        prf: out,
    })
}

/// One platform-passkey assertion with PRF `eval.first = salt`, presented
/// over `window`. Blocks the calling thread (never the main thread) until
/// answered or [`PASSKEY_TIMEOUT`].
pub fn passkey_assert<R: Runtime>(
    window: &WebviewWindow<R>,
    rp_id: &str,
    salt: &[u8],
    ids: &[Vec<u8>],
) -> Result<PrfAssertion, AuthError> {
    if MainThreadMarker::new().is_some() {
        // Waiting here would block the ceremony it waits for.
        return Err(AuthError::Failed);
    }
    let mut challenge = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut challenge);
    let (rp_id, salt, ids) = (rp_id.to_string(), Zeroizing::new(salt.to_vec()), ids.to_vec());
    let (tx, rx) = mpsc::channel();
    let w = window.clone();
    let started = window.run_on_main_thread(move || {
        let Some(mtm) = MainThreadMarker::new() else {
            let _ = tx.send(Err(AuthError::Failed));
            return;
        };
        if ACTIVE.with(|a| a.borrow().is_some()) {
            let _ = tx.send(Err(AuthError::Failed));
            return;
        }
        let Ok(ptr) = w.ns_window() else {
            let _ = tx.send(Err(AuthError::Failed));
            return;
        };
        // SAFETY: Tauri hands out the live NSWindow; we are on the main
        // thread and retain it for the ceremony.
        let Some(ns_window) = (unsafe { Retained::retain(ptr.cast::<NSWindow>()) }) else {
            let _ = tx.send(Err(AuthError::Failed));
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
            ACTIVE.with(|a| *a.borrow_mut() = Some((controller.clone(), delegate)));
            controller.performRequests();
        }
    });
    if started.is_err() {
        return Err(AuthError::Failed);
    }
    match rx.recv_timeout(PASSKEY_TIMEOUT) {
        Ok(result) => result,
        Err(_) => {
            // Close the sheet; its delegate answers into a dropped channel.
            let _ = window.run_on_main_thread(|| {
                if let Some((controller, _)) = ACTIVE.with(|a| a.borrow_mut().take()) {
                    // SAFETY: main thread, live controller.
                    unsafe { controller.cancel() };
                }
            });
            Err(AuthError::Cancelled)
        }
    }
}

// --- Secure Enclave quick unlock --------------------------------------------

/// Label of every quick-unlock key, so a sign-out removes them all.
const LABEL: &str = "MurmurVault quick unlock";

fn access_group<R: Runtime>(app: &AppHandle<R>) -> String {
    format!("{TEAM_ID}.{}", app.config().identifier)
}

/// The keychain tag of quick-unlock key `name`.
pub fn tag_of(name: &str) -> String {
    format!("com.murmurvault.quick-unlock.v1.{name}")
}

fn cf_error(err: CFErrorRef) -> Option<CFError> {
    // SAFETY: Create rule: the error is ours.
    (!err.is_null()).then(|| unsafe { CFError::wrap_under_create_rule(err) })
}

/// An LAError / Security error code from a failed key operation.
fn key_error(err: Option<CFError>) -> AuthError {
    let Some(e) = err else { return AuthError::Failed };
    match e.code() {
        // errSecUserCanceled; LAError userCancel, systemCancel, appCancel,
        // notInteractive.
        ERR_SEC_USER_CANCELED | -2 | -4 | -9 | -1004 => AuthError::Cancelled,
        // LAError biometryLockout.
        -8 => AuthError::Lockout,
        // LAError biometryNotAvailable, biometryNotEnrolled, passcodeNotSet.
        -7..=-5 => AuthError::Unsupported,
        -25300 => AuthError::Invalidated,
        ERR_SEC_AUTH_FAILED | -1 => AuthError::Failed,
        _ => AuthError::Failed,
    }
}

fn base_query(group: &str) -> Vec<(CFString, CFType)> {
    // SAFETY: framework constants.
    unsafe {
        vec![
            (
                CFString::wrap_under_get_rule(kSecClass),
                CFString::wrap_under_get_rule(kSecClassKey).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrAccessGroup),
                CFString::new(group).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain),
                CFBoolean::true_value().as_CFType(),
            ),
        ]
    }
}

fn private_key_query(group: &str, tag: &str) -> Vec<(CFString, CFType)> {
    let mut pairs = base_query(group);
    // SAFETY: framework constants.
    unsafe {
        pairs.push((
            CFString::wrap_under_get_rule(kSecAttrKeyClass),
            CFString::wrap_under_get_rule(kSecAttrKeyClassPrivate).as_CFType(),
        ));
        pairs.push((
            CFString::wrap_under_get_rule(kSecAttrApplicationTag),
            CFData::from_buffer(tag.as_bytes()).as_CFType(),
        ));
    }
    pairs
}

/// The private key tagged `tag`, with `context` (its prompt text) for
/// later use; `Ok(None)` when it doesn't exist (never made, or invalidated
/// by a change of enrolled fingerprints).
pub fn find_key(group: &str, tag: &str, context: Option<&LAContext>) -> Result<Option<CFType>, AuthError> {
    let mut pairs = private_key_query(group, tag);
    // SAFETY: framework constants; the LAContext is a live object, retained
    // by the dictionary while the query runs.
    unsafe {
        pairs.push((
            CFString::wrap_under_get_rule(kSecReturnRef),
            CFBoolean::true_value().as_CFType(),
        ));
        if let Some(ctx) = context {
            let raw: *const LAContext = ctx;
            pairs.push((
                CFString::wrap_under_get_rule(kSecUseAuthenticationContext),
                CFType::wrap_under_get_rule(raw.cast()),
            ));
        }
    }
    let query = CFDictionary::from_CFType_pairs(&pairs);
    let mut out: CFTypeRef = ptr::null();
    // SAFETY: valid query; out receives a +1 reference on success.
    let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut out) };
    match status {
        // SAFETY: +1 reference we own.
        ERR_SEC_SUCCESS if !out.is_null() => Ok(Some(unsafe { CFType::wrap_under_create_rule(out) })),
        ERR_SEC_ITEM_NOT_FOUND => Ok(None),
        ERR_SEC_MISSING_ENTITLEMENT => Err(AuthError::Unsupported),
        _ => Err(AuthError::Failed),
    }
}

/// A new permanent Secure Enclave P-256 key tagged `tag`, usable after
/// Touch ID with the fingerprints enrolled now, on this device only.
pub fn create_key(group: &str, tag: &str, label: Option<&str>) -> Result<CFType, AuthError> {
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
        return Err(key_error(cf_error(err)));
    }
    // SAFETY: +1 reference we own.
    let access = unsafe { CFType::wrap_under_create_rule(access.cast()) };
    // SAFETY: framework constants.
    let params = unsafe {
        let mut private_attrs = vec![
            (
                CFString::wrap_under_get_rule(kSecAttrIsPermanent),
                CFBoolean::true_value().as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrApplicationTag),
                CFData::from_buffer(tag.as_bytes()).as_CFType(),
            ),
            (CFString::wrap_under_get_rule(kSecAttrAccessControl), access),
        ];
        if let Some(label) = label {
            private_attrs.push((
                CFString::wrap_under_get_rule(kSecAttrLabel),
                CFString::new(label).as_CFType(),
            ));
        }
        let private_attrs = CFDictionary::from_CFType_pairs(&private_attrs);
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
        let e = cf_error(err);
        if e.as_ref()
            .is_some_and(|e| e.code() == ERR_SEC_MISSING_ENTITLEMENT as isize)
        {
            return Err(AuthError::Unsupported);
        }
        return Err(key_error(e));
    }
    // SAFETY: +1 reference we own.
    Ok(unsafe { CFType::wrap_under_create_rule(key.cast()) })
}

/// A throwaway software P-256 key pair: its public half is the peer of the
/// Secure Enclave key; the private half is dropped (never stored).
fn ephemeral_public_key() -> Result<Vec<u8>, AuthError> {
    // SAFETY: framework constants.
    let params = unsafe {
        CFDictionary::from_CFType_pairs(&[
            (
                CFString::wrap_under_get_rule(kSecAttrKeyType),
                CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom).as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrKeySizeInBits),
                CFNumber::from(256i32).as_CFType(),
            ),
        ])
    };
    let mut err: CFErrorRef = ptr::null_mut();
    // SAFETY: valid parameters; Create rule on the result.
    let key = unsafe { SecKeyCreateRandomKey(params.as_concrete_TypeRef(), &mut err) };
    if key.is_null() {
        return Err(key_error(cf_error(err)));
    }
    // SAFETY: +1 reference we own.
    let key = unsafe { CFType::wrap_under_create_rule(key.cast()) };
    public_key_bytes(&key)
}

/// A P-256 public key from its X9.63 bytes.
pub fn peer_key(bytes: &[u8]) -> Result<CFType, AuthError> {
    let data = CFData::from_buffer(bytes);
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
    let key = unsafe { SecKeyCreateWithData(data.as_concrete_TypeRef(), attrs.as_concrete_TypeRef(), &mut err) };
    if key.is_null() {
        drop(cf_error(err));
        return Err(AuthError::Failed);
    }
    // SAFETY: +1 reference we own.
    Ok(unsafe { CFType::wrap_under_create_rule(key.cast()) })
}

/// The X9.63 public key of `key` (a private or public SecKey).
pub fn public_key_bytes(key: &CFType) -> Result<Vec<u8>, AuthError> {
    // SAFETY: key is a SecKey; Create rule on both results.
    unsafe {
        let public = SecKeyCopyPublicKey(key.as_CFTypeRef() as _);
        if public.is_null() {
            return Err(AuthError::Failed);
        }
        let public = CFType::wrap_under_create_rule(public.cast());
        let mut err: CFErrorRef = ptr::null_mut();
        let data = SecKeyCopyExternalRepresentation(public.as_CFTypeRef() as _, &mut err);
        if data.is_null() {
            drop(cf_error(err));
            return Err(AuthError::Failed);
        }
        Ok(CFData::wrap_under_create_rule(data).bytes().to_vec())
    }
}

/// Token and access-control constraints of the key, described (no key
/// material). For the probe report.
#[cfg(feature = "probe")]
pub fn key_attributes(key: &CFType) -> (Option<String>, Option<String>) {
    // SAFETY: key is a SecKey; Create rule on the dictionary.
    let attrs = unsafe { security_framework_sys::key::SecKeyCopyAttributes(key.as_CFTypeRef() as _) };
    if attrs.is_null() {
        return (None, None);
    }
    // SAFETY: +1 dictionary we own.
    let attrs: CFDictionary<CFString, CFType> = unsafe { CFDictionary::wrap_under_create_rule(attrs) };
    // SAFETY: framework constants.
    let describe = |k| {
        attrs
            .find(&unsafe { CFString::wrap_under_get_rule(k) })
            .map(|v| format!("{v:?}"))
    };
    // SAFETY: framework constants.
    unsafe { (describe(kSecAttrTokenID), describe(kSecAttrAccessControl)) }
}

/// ECDH of the Secure Enclave `private` key with `peer`. Touch ID prompts
/// here. The shared secret is copied into a zeroizing buffer.
pub fn ecdh(private: &CFType, peer: &CFType) -> Result<Zeroizing<Vec<u8>>, AuthError> {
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
        return Err(key_error(cf_error(err)));
    }
    // SAFETY: +1 CFData we own.
    let data = unsafe { CFData::wrap_under_create_rule(data) };
    Ok(Zeroizing::new(data.bytes().to_vec()))
}

/// Delete the private key tagged `tag`. True when it is gone.
pub fn delete_key(group: &str, tag: &str) -> bool {
    let query = CFDictionary::from_CFType_pairs(&private_key_query(group, tag));
    // SAFETY: valid query.
    let status = unsafe { SecItemDelete(query.as_concrete_TypeRef()) };
    // Without the keychain entitlement (unsigned build) this build can't
    // have made or reach a key: done. A signed build's key it can't see is
    // left to that build's label sweep at sign-out.
    status == ERR_SEC_SUCCESS || status == ERR_SEC_ITEM_NOT_FOUND || status == ERR_SEC_MISSING_ENTITLEMENT
}

fn context(reason: &str) -> Retained<LAContext> {
    // SAFETY: a fresh context; plain setter.
    unsafe {
        let ctx = LAContext::new();
        if !reason.is_empty() {
            ctx.setLocalizedReason(&NSString::from_str(reason));
        }
        ctx
    }
}

/// Touch ID is set up and the keychain group is ours (a signed build with
/// the access-group entitlement).
pub fn quick_available<R: Runtime>(app: &AppHandle<R>) -> bool {
    // SAFETY: a fresh context; a plain query, no prompt.
    let biometry = unsafe {
        LAContext::new()
            .canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
            .is_ok()
    };
    biometry && find_key(&access_group(app), &tag_of("availability-check"), None).is_ok()
}

/// Make the Secure Enclave key for `name` (replacing an old one) and a
/// peer key for it, and run the first ECDH (Touch ID) to get the secret.
pub fn quick_enrol<R: Runtime>(app: &AppHandle<R>, name: &str, reason: &str) -> Result<Enrolled, AuthError> {
    let group = access_group(app);
    let tag = tag_of(name);
    delete_key(&group, &tag);
    create_key(&group, &tag, Some(LABEL))?;
    let run = || -> Result<Enrolled, AuthError> {
        let material = ephemeral_public_key()?;
        let ctx = context(reason);
        // Fetched again with the prompt's context.
        let key = find_key(&group, &tag, Some(&ctx))?.ok_or(AuthError::Failed)?;
        let secret = ecdh(&key, &peer_key(&material)?)?;
        Ok(Enrolled { secret, material })
    };
    run().inspect_err(|_| {
        delete_key(&group, &tag);
    })
}

/// ECDH of `name`'s Secure Enclave key with the stored peer key (Touch ID).
pub fn quick_secret<R: Runtime>(
    app: &AppHandle<R>,
    name: &str,
    material: &[u8],
    reason: &str,
) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    let ctx = context(reason);
    let key = find_key(&access_group(app), &tag_of(name), Some(&ctx))?.ok_or(AuthError::Invalidated)?;
    ecdh(&key, &peer_key(material)?)
}

/// Delete `names`' keys, and with `all` every quick-unlock key of this app.
pub fn quick_delete<R: Runtime>(app: &AppHandle<R>, names: &[String], all: bool) -> bool {
    let group = access_group(app);
    // Every one is tried, whatever the others did.
    let mut ok = names.iter().filter(|n| !delete_key(&group, &tag_of(n))).count() == 0;
    if all {
        let mut pairs = base_query(&group);
        // SAFETY: framework constant.
        pairs.push((
            unsafe { CFString::wrap_under_get_rule(kSecAttrLabel) },
            CFString::new(LABEL).as_CFType(),
        ));
        let query = CFDictionary::from_CFType_pairs(&pairs);
        // SAFETY: valid query.
        let status = unsafe { SecItemDelete(query.as_concrete_TypeRef()) };
        ok &= status == ERR_SEC_SUCCESS || status == ERR_SEC_ITEM_NOT_FOUND || status == ERR_SEC_MISSING_ENTITLEMENT;
    }
    ok
}
