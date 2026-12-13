//! 零依赖错误层：携带上下文字符串 + 可选 OS 错误码，供上层做结构化判断。

use std::fmt;

/// 稳定错误码：供上层做结构化判断，避免依赖消息文本。
///
/// 每个变体都有稳定的 `token()`，跨版本保持一致，可作为跨进程/跨语言边界的
/// 判别值。消息文本仅供人类阅读，不得用于程序分支。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// 无法识别的镜像 / 文件系统类型。
    Unrecognized,
    /// 输入长度不符（过短、越界、超过上限）。
    Length,
    /// magic / 结构标记不符。
    BadMagic,
    /// CRC / 校验和不符。
    Crc,
    /// 不支持的操作 / 编解码器。
    Unsupported,
    /// 参数非法。
    Invalid,
    /// IO 错误（含 OS 错误码）。
    Io,
}

impl ErrorKind {
    /// 稳定 token（蛇形，跨版本不变）。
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

    /// 由 token 反查（供 bytes 边界调用方使用）。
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

/// 统一错误类型。零第三方依赖，替代 anyhow。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    msg: String,
    kind: ErrorKind,
    os_code: Option<u32>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// 由消息构造（默认 kind = Invalid）。
    pub fn msg(s: impl Into<String>) -> Self {
        Error {
            msg: s.into(),
            kind: ErrorKind::Invalid,
            os_code: None,
        }
    }

    /// 带稳定错误码构造。
    pub fn kind(s: impl Into<String>, kind: ErrorKind) -> Self {
        Error {
            msg: s.into(),
            kind,
            os_code: None,
        }
    }

    /// 由消息 + OS 错误码构造（结构化，避免字符串匹配）。
    pub fn os(s: impl Into<String>, code: u32) -> Self {
        Error {
            msg: s.into(),
            kind: ErrorKind::Io,
            os_code: Some(code),
        }
    }

    /// 取稳定错误码。
    pub fn error_kind(&self) -> ErrorKind {
        self.kind
    }

    /// 取 OS 错误码。
    pub fn os_code(&self) -> Option<u32> {
        self.os_code
    }

    /// 取消息文本。
    pub fn message(&self) -> &str {
        &self.msg
    }

    /// 附加上下文前缀（保留 kind）。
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

/// 等价于 anyhow!：格式化一条消息。
#[macro_export]
macro_rules! err {
    ($($arg:tt)*) => {
        $crate::error::Error::msg(format!($($arg)*))
    };
}

/// 等价于 bail!：返回一条格式化错误。
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::err!($($arg)*))
    };
}

/// 把 Result 解包，失败时用格式化消息附加上下文。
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
