use super::{AutoTypeError, Status, Step, TargetInfo};

pub struct Target;

pub fn status() -> Status {
    Status {
        os: std::env::consts::OS,
        permitted: false,
        secure_input_pid: None,
        secure_input: false,
        integrity_level: None,
    }
}
pub fn request_permission() -> bool {
    false
}
pub fn capture_target() -> Result<(Target, TargetInfo), AutoTypeError> {
    Err(AutoTypeError::Unsupported)
}
pub fn modifiers_held() -> bool {
    false
}
pub fn preflight(_: &Target) -> Result<(), AutoTypeError> {
    Err(AutoTypeError::Unsupported)
}
pub fn is_still_foreground(_: &Target) -> bool {
    false
}
pub fn type_char(_: char) -> Result<(), ()> {
    Err(())
}
pub fn press_key(_: Step<'_>) -> Result<(), ()> {
    Err(())
}
