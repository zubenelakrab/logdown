use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub mod formatters;
pub mod turbo;
pub mod correlation;
pub mod streaming;
pub mod mining;
pub mod distributed;
pub mod privacy;
pub mod performance;
pub mod security;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: Option<DateTime<Utc>>,
    pub level: Option<LogLevel>,
    pub message: String,
    pub source: Option<String>,
    pub metadata: HashMap<String, String>,
    pub raw_line: String,
    // Correlation fields
    pub request_id: Option<String>,
    pub trace_id: Option<String>,
    pub session_id: Option<String>,
    pub user_id: Option<String>,
    pub correlation_ids: HashMap<String, String>, // Custom correlation fields
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
    Unknown(String),
}

impl LogLevel {
    pub fn from_str(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            "TRACE" | "VERBOSE" => LogLevel::Trace,
            "DEBUG" | "DBG" => LogLevel::Debug,
            "INFO" | "INFORMATION" => LogLevel::Info,
            "WARN" | "WARNING" => LogLevel::Warn,
            "ERROR" | "ERR" => LogLevel::Error,
            "FATAL" | "CRITICAL" | "CRIT" => LogLevel::Fatal,
            _ => LogLevel::Unknown(s.to_string()),
        }
    }

    pub fn emoji(&self) -> &'static str {
        match self {
            LogLevel::Trace => "🔍",
            LogLevel::Debug => "🐛",
            LogLevel::Info => "ℹ️",
            LogLevel::Warn => "⚠️",
            LogLevel::Error => "❌",
            LogLevel::Fatal => "💀",
            LogLevel::Unknown(_) => "❓",
        }
    }

    pub fn color(&self) -> &'static str {
        match self {
            LogLevel::Trace => "gray",
            LogLevel::Debug => "blue",
            LogLevel::Info => "green",
            LogLevel::Warn => "yellow",
            LogLevel::Error => "red",
            LogLevel::Fatal => "purple",
            LogLevel::Unknown(_) => "white",
        }
    }
}

#[derive(Debug, Clone)]
pub enum LogFormat {
    Apache,
    Nginx,
    Syslog,
    Json,
    Windows,
    CommonLog,
    Combined,
    CustomRegex(String),
    Auto,
}

pub trait LogParser: Send + Sync {
    fn parse_line(&self, line: &str) -> Option<LogEntry>;
    fn format_name(&self) -> &'static str;
}

pub trait MarkdownFormatter {
    fn format_entries(&self, entries: Vec<LogEntry>) -> String;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_log_level_from_str() {
        assert_eq!(LogLevel::from_str("INFO"), LogLevel::Info);
        assert_eq!(LogLevel::from_str("error"), LogLevel::Error);
        assert_eq!(LogLevel::from_str("WARN"), LogLevel::Warn);
        assert_eq!(LogLevel::from_str("unknown"), LogLevel::Unknown("unknown".to_string()));
    }

    #[test]
    fn test_log_level_emoji() {
        assert_eq!(LogLevel::Info.emoji(), "ℹ️");
        assert_eq!(LogLevel::Error.emoji(), "❌");
        assert_eq!(LogLevel::Warn.emoji(), "⚠️");
    }
}