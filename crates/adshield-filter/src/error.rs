//! Error types for the filter rule parser, engine, and exporters.

use thiserror::Error;

/// Errors returned while compiling rules or exporting filter artifacts.
#[derive(Debug, Error)]
pub enum FilterError {
    /// A regular expression rule failed to compile or exceeded safe size limits.
    #[error("invalid regex rule `{pattern}`: {message}")]
    InvalidRegex {
        /// The raw regular expression pattern.
        pattern: String,
        /// The underlying compiler error message.
        message: String,
    },

    /// Serializing an exported format (such as Safari Content Blocker JSON) failed.
    #[error("failed to serialize exported rules: {0}")]
    Serialization(#[from] serde_json::Error),
}
