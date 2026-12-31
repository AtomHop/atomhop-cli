//! Exit statuses form part of the CLI interface. Only display redacted
//! application errors, never Debug chains containing YAML or request headers.
use anyhow::Error;
use std::fmt;

pub const GENERAL: u8 = 1;
pub const INVALID: u8 = 2;
pub const UNSUPPORTED: u8 = 3;
pub const PERMISSION: u8 = 4;
pub const UNAVAILABLE: u8 = 5;
pub const INSTANCE: u8 = 6;

#[derive(Debug)]
struct Report {
    code: u8,
    description: String,
}
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.description)
    }
}
impl std::error::Error for Report {}

pub fn message(code: u8, description: impl Into<String>) -> Error {
    Error::new(Report {
        code,
        description: description.into(),
    })
}
pub fn classify(error: &Error) -> u8 {
    if let Some(r) = error.downcast_ref::<Report>() {
        return r.code;
    }
    if let Some(io) = error.downcast_ref::<std::io::Error>() {
        use std::io::ErrorKind::*;
        match io.kind() {
            PermissionDenied => return PERMISSION,
            AddrInUse | WouldBlock => return INSTANCE,
            Unsupported => return UNSUPPORTED,
            NotConnected | TimedOut | NetworkUnreachable | HostUnreachable | ConnectionRefused => {
                return UNAVAILABLE;
            }
            _ => {}
        }
    }
    GENERAL
}
pub fn or(code: u8) -> impl FnOnce(Error) -> Error {
    move |e| {
        let class = classify(&e);
        message(if class == GENERAL { code } else { class }, e.to_string())
    }
}
