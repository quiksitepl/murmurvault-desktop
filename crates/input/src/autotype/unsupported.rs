use super::{AbortReason, AutoTypeError, Event, Focus, Platform, Status};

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

pub struct Captured {
    pub focus: Focus<(), ()>,
}

pub fn capture() -> Result<Captured, AutoTypeError> {
    Err(AutoTypeError::Unsupported)
}

pub struct Os;

impl Platform for Os {
    type Window = ();
    type Element = ();
    fn focus(&self) -> Option<Focus<(), ()>> {
        None
    }
    fn modifiers_held(&self) -> bool {
        false
    }
    fn hazard(&self) -> Option<AbortReason> {
        None
    }
    fn post(&self, _: &Focus<(), ()>, _: Event) -> Result<(), ()> {
        Err(())
    }
}
