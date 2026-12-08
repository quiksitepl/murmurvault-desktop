use super::{AbortReason, AutoTypeError, Event, Focus, Page, Platform, Status};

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

pub fn window_title(_: &()) -> Option<String> {
    None
}

pub fn page(_: &Captured) -> Page {
    Page::default()
}

pub fn capture() -> Result<Captured, AutoTypeError> {
    Err(AutoTypeError::Unsupported)
}

pub struct Os;

impl Platform for Os {
    type Window = ();
    type Element = ();
    type Keys = ();
    fn focus(&self) -> Option<Focus<(), ()>> {
        None
    }
    fn modifiers_held(&self) -> bool {
        false
    }
    fn hazard(&self) -> Option<AbortReason> {
        None
    }

    fn secure_input_holder(&self) -> Option<i32> {
        None
    }

    fn fields_are_elements(&self) -> bool {
        false
    }

    fn takes_text(&self, _: &Self::Element) -> bool {
        // Fields drawn inside one window (Chromium, XAML) have no handle of
        // their own to ask; the focus checks still apply.
        true
    }
    fn prepare(&self, _: Event) -> Result<(), ()> {
        Err(())
    }
    fn post(&self, _: &Focus<(), ()>, _: ()) -> Result<(), ()> {
        Err(())
    }
}
