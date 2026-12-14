//! Zero-dependency error layer: carries a context string + optional OS error code for structured upper-layer decisions.

use std::fmt;

/// Stable error codes: for structured upper-layer decisions, avoiding reliance on message text.
///
/// Every variant has a stable `token()`, kept consistent across versions, usable as a discriminator
/// across process/language boundaries. Message text is for humans only, never for program branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Unrecognized image / filesystem type.
    Unrecognized,
    /// Input length mismatch (too short, out of bounds, over the limit).
    Length,
    /// magic / structure marker mismatch.
    BadMagic,
    /// CRC / checksum mismatch.
    Crc,
    /// Unsupported operation / codec.
    Unsupported,
    /// Invalid parameter.
    Invalid,
    /// IO error (including OS error code).
    Io,
}

impl ErrorKind {
    /// Stable token (snake_case, unchanged across versions).
    pub fn token(self) -> &'static str {
        match self {
            Self::Unrecognized => "unrecognized",
            Self::Length => "length",
            Self::BadMagic => "bad_magic",
            Self::Crc => "crc",
            Self::Unsupported => "unsupported",
            Self::Invalid => "invalid",
            Self::Io => "io",
        }
    }

    /// Reverse lookup by token (for bytes-boundary callers).
    pub fn from_token(s: &str) -> Option<Self> {
        Some(match s {
            "unrecognized" => Self::Unrecognized,
            "length" => Self::Length,
            "bad_magic" => Self::BadMagic,
            "crc" => Self::Crc,
            "unsupported" => Self::Unsupported,
            "invalid" => Self::Invalid,
            "io" => Self::Io,
            _ => return None,
        })
    }
}

/// Unified error type. Zero third-party dependencies, replacing anyhow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    msg: String,
    kind: ErrorKind,
    os_code: Option<u32>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Construct from a message (default kind = Invalid).
    pub fn msg(s: impl Into<String>) -> Self {
        Error {
            msg: s.into(),
            kind: ErrorKind::Invalid,
            os_code: None,
        }
    }

    /// Construct with a stable error code.
    pub fn kind(s: impl Into<String>, kind: ErrorKind) -> Self {
        Error {
            msg: s.into(),
            kind,
            os_code: None,
        }
    }

    /// Construct from a message + OS error code (structured, avoiding string matching).
    pub fn os(s: impl Into<String>, code: u32) -> Self {
        Error {
            msg: s.into(),
            kind: ErrorKind::Io,
            os_code: Some(code),
        }
    }

    /// Get the stable error code.
    pub fn error_kind(&self) -> ErrorKind {
        self.kind
    }

    /// Get the OS error code.
    pub fn os_code(&self) -> Option<u32> {
        self.os_code
    }

    /// Get the message text.
    pub fn message(&self) -> &str {
        &self.msg
    }

    /// Prepend a context prefix (preserving kind).
    pub fn context(mut self, ctx: impl AsRef<str>) -> Self {
        self.msg = format!("{}: {}", ctx.as_ref(), self.msg);
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.os_code {
            Some(c) => write!(f, "{} (os error {c})", self.msg),
            None => write!(f, "{}", self.msg),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        let code = e.raw_os_error().map(|c| c as u32);
        Error {
            msg: e.to_string(),
            kind: ErrorKind::Io,
            os_code: code,
        }
    }
}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Error::msg(s)
    }
}

impl From<&str> for Error {
    fn from(s: &str) -> Self {
        Error::msg(s)
    }
}

impl From<std::str::Utf8Error> for Error {
    fn from(e: std::str::Utf8Error) -> Self {
        Error::msg(format!("UTF-8 decode failed: {e}"))
    }
}

impl From<std::string::FromUtf8Error> for Error {
    fn from(e: std::string::FromUtf8Error) -> Self {
        Error::msg(format!("UTF-8 conversion failed: {e}"))
    }
}

impl From<std::num::ParseIntError> for Error {
    fn from(e: std::num::ParseIntError) -> Self {
        Error::msg(format!("integer parse failed: {e}"))
    }
}

/// Equivalent to anyhow!: format a message.
#[macro_export]
macro_rules! err {
    ($($arg:tt)*) => {
        $crate::error::Error::msg(format!($($arg)*))
    };
}

/// Equivalent to bail!: return a formatted error.
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::err!($($arg)*))
    };
}

/// Unwrap a Result, attaching context with a formatted message on failure.
#[macro_export]
macro_rules! ctx {
    ($e:expr, $($arg:tt)*) => {
        $e.map_err(|e| $crate::error::Error::msg(format!("{}: {}", format!($($arg)*), e)))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_kind_token_roundtrip() {
        for k in [
            ErrorKind::Unrecognized,
            ErrorKind::Length,
            ErrorKind::BadMagic,
            ErrorKind::Crc,
            ErrorKind::Unsupported,
            ErrorKind::Invalid,
            ErrorKind::Io,
        ] {
            assert_eq!(ErrorKind::from_token(k.token()), Some(k));
        }
        assert_eq!(ErrorKind::from_token("nope"), None);
    }

    #[test]
    fn error_kind_survives_context() {
        let e = Error::kind("short", ErrorKind::Length).context("parse");
        assert_eq!(e.error_kind(), ErrorKind::Length);
        assert_eq!(e.message(), "parse: short");
    }

    #[test]
    fn io_error_maps_to_io_kind() {
        let e = Error::from(std::io::Error::new(std::io::ErrorKind::NotFound, "gone"));
        assert_eq!(e.error_kind(), ErrorKind::Io);
    }
}
