//! Stable error codes. The UI maps codes to text; codes are what may be
//! logged or reported. Server messages are kept for display only and never
//! appear in `Debug` or `Display`.

use serde::Serialize;

/// Every failure the client reports, as a stable code (mirrors the mobile
/// app's `ErrorCode` where both have the case).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ErrorCode {
    // Transport
    #[serde(rename = "E_NETWORK")]
    Network,
    #[serde(rename = "E_TIMEOUT")]
    Timeout,
    #[serde(rename = "E_TLS")]
    Tls,
    #[serde(rename = "E_BAD_RESPONSE")]
    BadResponse,
    // HTTP status
    #[serde(rename = "E_UNAUTHENTICATED")]
    Unauthenticated,
    #[serde(rename = "E_FORBIDDEN")]
    Forbidden,
    #[serde(rename = "E_NOT_FOUND")]
    NotFound,
    #[serde(rename = "E_CONFLICT")]
    Conflict,
    #[serde(rename = "E_VALIDATION")]
    Validation,
    #[serde(rename = "E_UPGRADE_REQUIRED")]
    UpgradeRequired,
    #[serde(rename = "E_ACCOUNT_PENDING_DELETION")]
    AccountPendingDeletion,
    #[serde(rename = "E_RATE_LIMITED")]
    RateLimited,
    #[serde(rename = "E_SERVER")]
    Server,
    #[serde(rename = "E_UNKNOWN")]
    Unknown,
    // Server `error` codes
    #[serde(rename = "E_AUTH_INVALID_GRANT")]
    AuthInvalidGrant,
    #[serde(rename = "E_REVEAL_WINDOW_CLOSED")]
    RevealWindowClosed,
    #[serde(rename = "E_REVEAL_CODE_INCORRECT")]
    RevealCodeIncorrect,
    #[serde(rename = "E_REVEAL_CODE_EXPIRED")]
    RevealCodeExpired,
    #[serde(rename = "E_REVEAL_CODE_ATTEMPTS")]
    RevealCodeAttempts,
    #[serde(rename = "E_REVEAL_IN_PROGRESS")]
    RevealInProgress,
    // Sign-in
    #[serde(rename = "E_AUTH_DENIED")]
    AuthDenied,
    #[serde(rename = "E_AUTH_BROWSER")]
    AuthBrowser,
    #[serde(rename = "E_AUTH_TIMEOUT")]
    AuthTimeout,
    #[serde(rename = "E_AUTH_CANCELLED")]
    AuthCancelled,
    #[serde(rename = "E_AUTH_IN_PROGRESS")]
    AuthInProgress,
    #[serde(rename = "E_AUTH_LISTENER")]
    AuthListener,
    // Local state
    #[serde(rename = "E_TOKEN_STORE")]
    TokenStore,
    #[serde(rename = "E_SIGNED_OUT")]
    SignedOut,
    #[serde(rename = "E_WIPE")]
    Wipe,
}

impl ErrorCode {
    /// The wire string (`E_…`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Network => "E_NETWORK",
            Self::Timeout => "E_TIMEOUT",
            Self::Tls => "E_TLS",
            Self::BadResponse => "E_BAD_RESPONSE",
            Self::Unauthenticated => "E_UNAUTHENTICATED",
            Self::Forbidden => "E_FORBIDDEN",
            Self::NotFound => "E_NOT_FOUND",
            Self::Conflict => "E_CONFLICT",
            Self::Validation => "E_VALIDATION",
            Self::UpgradeRequired => "E_UPGRADE_REQUIRED",
            Self::AccountPendingDeletion => "E_ACCOUNT_PENDING_DELETION",
            Self::RateLimited => "E_RATE_LIMITED",
            Self::Server => "E_SERVER",
            Self::Unknown => "E_UNKNOWN",
            Self::AuthInvalidGrant => "E_AUTH_INVALID_GRANT",
            Self::RevealWindowClosed => "E_REVEAL_WINDOW_CLOSED",
            Self::RevealCodeIncorrect => "E_REVEAL_CODE_INCORRECT",
            Self::RevealCodeExpired => "E_REVEAL_CODE_EXPIRED",
            Self::RevealCodeAttempts => "E_REVEAL_CODE_ATTEMPTS",
            Self::RevealInProgress => "E_REVEAL_IN_PROGRESS",
            Self::AuthDenied => "E_AUTH_DENIED",
            Self::AuthBrowser => "E_AUTH_BROWSER",
            Self::AuthTimeout => "E_AUTH_TIMEOUT",
            Self::AuthCancelled => "E_AUTH_CANCELLED",
            Self::AuthInProgress => "E_AUTH_IN_PROGRESS",
            Self::AuthListener => "E_AUTH_LISTENER",
            Self::TokenStore => "E_TOKEN_STORE",
            Self::SignedOut => "E_SIGNED_OUT",
            Self::Wipe => "E_WIPE",
        }
    }

    /// Server `error` field → code (M1 API conventions). Unknown values fall
    /// back to the status mapping.
    pub fn from_server(error: &str) -> Option<Self> {
        Some(match error {
            "invalid_grant" => Self::AuthInvalidGrant,
            "upgrade_required" => Self::UpgradeRequired,
            "account_pending_deletion" => Self::AccountPendingDeletion,
            "reveal_window_closed" => Self::RevealWindowClosed,
            "reveal_code_incorrect" => Self::RevealCodeIncorrect,
            "reveal_code_expired" => Self::RevealCodeExpired,
            "reveal_code_attempts_exceeded" => Self::RevealCodeAttempts,
            "reveal_in_progress" => Self::RevealInProgress,
            _ => return None,
        })
    }

    pub fn from_status(status: u16) -> Self {
        match status {
            401 => Self::Unauthenticated,
            403 => Self::Forbidden,
            404 => Self::NotFound,
            409 => Self::Conflict,
            422 => Self::Validation,
            423 => Self::AccountPendingDeletion,
            426 => Self::UpgradeRequired,
            429 => Self::RateLimited,
            500..=599 => Self::Server,
            _ => Self::Unknown,
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A failed call. `status` is 0 for transport and local failures.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiError {
    pub code: ErrorCode,
    pub status: u16,
    server_message: Option<String>,
    deletion_scheduled_at: Option<String>,
}

impl ApiError {
    pub fn new(code: ErrorCode) -> Self {
        Self {
            code,
            status: 0,
            server_message: None,
            deletion_scheduled_at: None,
        }
    }

    pub(crate) fn with_status(code: ErrorCode, status: u16) -> Self {
        Self {
            status,
            ..Self::new(code)
        }
    }

    pub(crate) fn from_response(status: u16, body: Option<ErrorBody>) -> Self {
        let body = body.unwrap_or_default();
        let code = body
            .error
            .as_deref()
            .and_then(ErrorCode::from_server)
            .unwrap_or_else(|| ErrorCode::from_status(status));
        let first_field_error = body
            .errors
            .as_ref()
            .and_then(|e| e.values().next())
            .and_then(|v| v.first())
            .cloned();
        Self {
            code,
            status,
            server_message: first_field_error.or(body.message),
            deletion_scheduled_at: body.deletion_scheduled_at,
        }
    }

    /// The server's localized message. Display only; never log it.
    pub fn server_message(&self) -> Option<&str> {
        self.server_message.as_deref()
    }

    /// 423 `account_pending_deletion`: when the account will be deleted.
    pub fn deletion_scheduled_at(&self) -> Option<&str> {
        self.deletion_scheduled_at.as_deref()
    }
}

impl From<ErrorCode> for ApiError {
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

impl std::fmt::Debug for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiError")
            .field("code", &self.code)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.status == 0 {
            write!(f, "{}", self.code)
        } else {
            write!(f, "{} (HTTP {})", self.code, self.status)
        }
    }
}

impl std::error::Error for ApiError {}

/// Laravel's error body (only the fields the client reads).
#[derive(Debug, Default, serde::Deserialize)]
pub(crate) struct ErrorBody {
    message: Option<String>,
    error: Option<String>,
    errors: Option<std::collections::BTreeMap<String, Vec<String>>>,
    deletion_scheduled_at: Option<String>,
}

pub type Result<T> = std::result::Result<T, ApiError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_codes_win_over_status() {
        let body = ErrorBody {
            error: Some("upgrade_required".into()),
            ..Default::default()
        };
        assert_eq!(
            ApiError::from_response(426, Some(body)).code,
            ErrorCode::UpgradeRequired
        );
        let body = ErrorBody {
            error: Some("something_new".into()),
            ..Default::default()
        };
        assert_eq!(ApiError::from_response(409, Some(body)).code, ErrorCode::Conflict);
        assert_eq!(ApiError::from_response(503, None).code, ErrorCode::Server);
        assert_eq!(ApiError::from_response(418, None).code, ErrorCode::Unknown);
    }

    #[test]
    fn debug_and_display_hide_server_text() {
        let body = ErrorBody {
            message: Some("secret-ish detail".into()),
            ..Default::default()
        };
        let e = ApiError::from_response(422, Some(body));
        assert_eq!(e.server_message(), Some("secret-ish detail"));
        assert!(!format!("{e:?}").contains("detail"));
        assert!(!format!("{e}").contains("detail"));
        assert_eq!(format!("{e}"), "E_VALIDATION (HTTP 422)");
    }

    #[test]
    fn as_str_matches_serde() {
        for code in [ErrorCode::Network, ErrorCode::AuthInvalidGrant, ErrorCode::Wipe] {
            assert_eq!(serde_json::to_value(code).unwrap(), code.as_str());
        }
    }
}
