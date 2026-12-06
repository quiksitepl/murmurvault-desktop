//! Small OS helpers used outside the probes: open a URL in the default
//! browser, and the computer's name for the device token.

use url::Url;

/// Open `url` in the default browser. Only `https` URLs (plus `http` on
/// loopback, which the app never opens itself) get through: everything the
/// app opens is a page of its own server or an entry's website (plan Q18).
pub fn open_url(url: &Url) -> Result<(), ()> {
    let plain = url.username().is_empty() && url.password().is_none() && url.host_str().is_some();
    if !plain || url.scheme() != "https" {
        return Err(());
    }
    open_validated(url.as_str())
}

#[cfg(target_os = "macos")]
fn open_validated(url: &str) -> Result<(), ()> {
    use objc2_app_kit::NSWorkspace;
    use objc2_foundation::{NSString, NSURL};
    let ns = NSURL::URLWithString(&NSString::from_str(url)).ok_or(())?;
    if NSWorkspace::sharedWorkspace().openURL(&ns) {
        Ok(())
    } else {
        Err(())
    }
}

#[cfg(windows)]
fn open_validated(url: &str) -> Result<(), ()> {
    // ShellExecuteW may hand the URL to a COM-based handler, which needs a
    // single-threaded apartment with OLE1 DDE off (ShellExecuteW remarks).
    // The caller is a Tokio worker with no apartment of its own, so the
    // launch runs on a short-lived thread that sets one up.
    let url = url.to_string();
    std::thread::Builder::new()
        .name("open-url".into())
        .spawn(move || shell_open(&url))
        .map_err(|_| ())?
        .join()
        .map_err(|_| ())?
}

#[cfg(windows)]
fn shell_open(url: &str) -> Result<(), ()> {
    use windows::core::{w, HSTRING, PCWSTR};
    use windows::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    // SAFETY: first COM call on this fresh thread; balanced below when it
    // succeeded.
    let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    let target = HSTRING::from(url);
    // SAFETY: valid strings; ShellExecuteW returns a value > 32 on success.
    let r = unsafe { ShellExecuteW(None, w!("open"), &target, PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL) };
    if com.is_ok() {
        // SAFETY: pairs the successful CoInitializeEx on this thread.
        unsafe { CoUninitialize() };
    }
    if r.0 as isize > 32 {
        Ok(())
    } else {
        Err(())
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
fn open_validated(_url: &str) -> Result<(), ()> {
    Err(())
}

/// "Patryk's MacBook Pro" / "DESKTOP-FKEETK2", cleaned for the server.
pub fn device_name() -> String {
    #[cfg(target_os = "macos")]
    let raw = macos_computer_name().unwrap_or_default();
    #[cfg(windows)]
    let raw = std::env::var("COMPUTERNAME").unwrap_or_default();
    #[cfg(not(any(target_os = "macos", windows)))]
    let raw = String::new();
    let fallback = if cfg!(target_os = "macos") { "Mac" } else { "Windows PC" };
    murmurvault_client::device_name::sanitize(&raw, fallback)
}

/// System Settings → General → Sharing → Computer name.
#[cfg(target_os = "macos")]
fn macos_computer_name() -> Option<String> {
    use core_foundation::base::TCFType;
    use core_foundation::string::{CFString, CFStringRef};

    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCDynamicStoreCopyComputerName(store: *const std::ffi::c_void, encoding: *mut u32) -> CFStringRef;
    }
    // SAFETY: a null store means "the default"; the result follows the
    // create rule (or is null).
    let name = unsafe { SCDynamicStoreCopyComputerName(std::ptr::null(), std::ptr::null_mut()) };
    if name.is_null() {
        return None;
    }
    // SAFETY: non-null CFString returned with +1 retain.
    Some(unsafe { CFString::wrap_under_create_rule(name) }.to_string())
}

/// Windows: true when this process has no package identity (not running
/// from the MSIX). Always false on macOS.
pub fn runs_unpackaged() -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::APPMODEL_ERROR_NO_PACKAGE;
        use windows::Win32::Storage::Packaging::Appx::GetCurrentPackageFullName;
        let mut len = 0u32;
        // SAFETY: length query only (no buffer); the call reports
        // APPMODEL_ERROR_NO_PACKAGE for a process without package identity.
        let status = unsafe { GetCurrentPackageFullName(&mut len, None) };
        status == APPMODEL_ERROR_NO_PACKAGE
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_non_https() {
        for bad in [
            "http://example.com/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://user:pw@example.com/",
            "smb://host/share",
        ] {
            let url = Url::parse(bad).unwrap();
            assert!(open_url(&url).is_err(), "{bad}");
        }
    }

    #[test]
    fn device_name_is_never_empty() {
        assert!(!device_name().is_empty());
    }
}
