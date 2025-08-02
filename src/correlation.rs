use crate::{LogEntry, LogLevel};
use chrono::{DateTime, Utc, Duration};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use regex::Regex;

/// 🧵 Smart Log Correlation & Threading System
/// 
/// Correlates log entries across time and services to trace complete request flows.
/// Supports request IDs, trace IDs, session IDs, and custom correlation patterns.

#[derive(Debug, Clone)]
pub struct CorrelationEngine {
    /// ID extraction patterns
    patterns: CorrelationPatterns,
    /// Correlation configuration
    config: CorrelationConfig,
    /// Cached compiled regexes (not serializable)
    compiled_patterns: HashMap<String, Regex>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelationPatterns {
    /// Request ID patterns (req-123, request_id=abc, etc.)
    pub request_patterns: Vec<String>,
    /// Trace ID patterns (trace-abc, traceId=xyz, etc.)
    pub trace_patterns: Vec<String>,
    /// Session ID patterns (session=123, sid=abc, etc.)
    pub session_patterns: Vec<String>,
    /// User ID patterns (user=123, userId=abc, etc.)
    pub user_patterns: Vec<String>,
    /// Custom correlation patterns
    pub custom_patterns: HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelationConfig {
    /// Maximum time gap between correlated entries
    pub max_time_gap: Duration,
    /// Minimum entries required for a correlation thread
    pub min_thread_size: usize,
    /// Maximum thread duration before auto-completion
    pub max_thread_duration: Duration,
    /// Enable cross-service correlation
    pub cross_service: bool,
    /// Enable performance tracking
    pub track_performance: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelationThread {
    /// Thread identifier (request_id, trace_id, etc.)
    pub thread_id: String,
    /// Thread type (request, trace, session, custom)
    pub thread_type: ThreadType,
    /// All entries in this thread, ordered by timestamp
    pub entries: Vec<LogEntry>,
    /// Thread metadata
    pub metadata: ThreadMetadata,
    /// Performance metrics for this thread
    pub performance: Option<PerformanceMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ThreadType {
    Request,
    Trace,
    Session,
    User,
    Custom(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadMetadata {
    /// First entry timestamp
    pub start_time: DateTime<Utc>,
    /// Last entry timestamp
    pub end_time: DateTime<Utc>,
    /// Total thread duration
    pub duration: Duration,
    /// Services involved in this thread
    pub services: Vec<String>,
    /// Log levels present
    pub levels: Vec<LogLevel>,
    /// Error count in thread
    pub error_count: usize,
    /// Warning count in thread
    pub warning_count: usize,
    /// Thread status
    pub status: ThreadStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ThreadStatus {
    Active,        // Still receiving entries
    Completed,     // Naturally completed
    TimedOut,      // Exceeded max duration
    Failed,        // Contains errors
    Abandoned,     // No recent activity
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceMetrics {
    /// Key performance indicators extracted from logs
    pub response_times: Vec<f64>,
    /// Database query times
    pub db_times: Vec<f64>,
    /// External API call times
    pub api_times: Vec<f64>,
    /// Memory usage samples
    pub memory_usage: Vec<f64>,
    /// CPU usage samples
    pub cpu_usage: Vec<f64>,
    /// Custom metrics
    pub custom_metrics: HashMap<String, Vec<f64>>,
}

impl Default for CorrelationPatterns {
    fn default() -> Self {
        Self {
            request_patterns: vec![
                r"req-([a-zA-Z0-9-]+)".to_string(),
                r"request[_-]?id[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
                r"\[([a-zA-Z0-9-]{8,})\]".to_string(), // [req-12345678]
                r"RequestId[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
            ],
            trace_patterns: vec![
                r"trace[_-]?id[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
                r"traceId[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
                r"trace[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
                r"x-trace-id[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
            ],
            session_patterns: vec![
                r"session[_-]?id[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
                r"sessionId[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
                r"sid[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
                r"JSESSIONID[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
            ],
            user_patterns: vec![
                r"user[_-]?id[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
                r"userId[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
                r"username[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
                r"user[=:]?\s*([a-zA-Z0-9-]+)".to_string(),
            ],
            custom_patterns: HashMap::new(),
        }
    }
}

impl Default for CorrelationConfig {
    fn default() -> Self {
        Self {
            max_time_gap: Duration::minutes(5),
            min_thread_size: 2,
            max_thread_duration: Duration::hours(1),
            cross_service: true,
            track_performance: true,
        }
    }
}

impl CorrelationEngine {
    /// Create a new correlation engine with default patterns
    pub fn new() -> Self {
        Self::with_config(CorrelationPatterns::default(), CorrelationConfig::default())
    }

    /// Create correlation engine with custom configuration
    pub fn with_config(patterns: CorrelationPatterns, config: CorrelationConfig) -> Self {
        let mut engine = Self {
            patterns,
            config,
            compiled_patterns: HashMap::new(),
        };
        engine.compile_patterns();
        engine
    }

    /// Compile all regex patterns for performance
    fn compile_patterns(&mut self) {
        // Compile request patterns
        for (i, pattern) in self.patterns.request_patterns.iter().enumerate() {
            if let Ok(regex) = Regex::new(pattern) {
                self.compiled_patterns.insert(format!("request_{}", i), regex);
            }
        }

        // Compile trace patterns
        for (i, pattern) in self.patterns.trace_patterns.iter().enumerate() {
            if let Ok(regex) = Regex::new(pattern) {
                self.compiled_patterns.insert(format!("trace_{}", i), regex);
            }
        }

        // Compile session patterns
        for (i, pattern) in self.patterns.session_patterns.iter().enumerate() {
            if let Ok(regex) = Regex::new(pattern) {
                self.compiled_patterns.insert(format!("session_{}", i), regex);
            }
        }

        // Compile user patterns
        for (i, pattern) in self.patterns.user_patterns.iter().enumerate() {
            if let Ok(regex) = Regex::new(pattern) {
                self.compiled_patterns.insert(format!("user_{}", i), regex);
            }
        }

        // Compile custom patterns
        for (name, patterns) in &self.patterns.custom_patterns {
            for (i, pattern) in patterns.iter().enumerate() {
                if let Ok(regex) = Regex::new(pattern) {
                    self.compiled_patterns.insert(format!("{}_{}", name, i), regex);
                }
            }
        }
    }

    /// Extract correlation IDs from a log entry
    pub fn extract_correlation_ids(&self, entry: &LogEntry) -> HashMap<String, String> {
        let mut ids = HashMap::new();
        let search_text = format!("{} {}", entry.message, entry.raw_line);

        // Extract request IDs
        for (key, regex) in &self.compiled_patterns {
            if key.starts_with("request_") {
                if let Some(captures) = regex.captures(&search_text) {
                    if let Some(id) = captures.get(1) {
                        ids.insert("request_id".to_string(), id.as_str().to_string());
                        break;
                    }
                }
            }
        }

        // Extract trace IDs
        for (key, regex) in &self.compiled_patterns {
            if key.starts_with("trace_") {
                if let Some(captures) = regex.captures(&search_text) {
                    if let Some(id) = captures.get(1) {
                        ids.insert("trace_id".to_string(), id.as_str().to_string());
                        break;
                    }
                }
            }
        }

        // Extract session IDs
        for (key, regex) in &self.compiled_patterns {
            if key.starts_with("session_") {
                if let Some(captures) = regex.captures(&search_text) {
                    if let Some(id) = captures.get(1) {
                        ids.insert("session_id".to_string(), id.as_str().to_string());
                        break;
                    }
                }
            }
        }

        // Extract user IDs
        for (key, regex) in &self.compiled_patterns {
            if key.starts_with("user_") {
                if let Some(captures) = regex.captures(&search_text) {
                    if let Some(id) = captures.get(1) {
                        ids.insert("user_id".to_string(), id.as_str().to_string());
                        break;
                    }
                }
            }
        }

        // Extract custom correlation IDs
        for (name, _) in &self.patterns.custom_patterns {
            for (key, regex) in &self.compiled_patterns {
                if key.starts_with(&format!("{}_", name)) {
                    if let Some(captures) = regex.captures(&search_text) {
                        if let Some(id) = captures.get(1) {
                            ids.insert(name.clone(), id.as_str().to_string());
                            break;
                        }
                    }
                }
            }
        }

        ids
    }

    /// Correlate log entries into threads
    pub fn correlate_entries(&self, entries: Vec<LogEntry>) -> Vec<CorrelationThread> {
        let mut thread_map: HashMap<String, Vec<LogEntry>> = HashMap::new();

        // First pass: extract correlation IDs and group entries
        for mut entry in entries {
            let correlation_ids = self.extract_correlation_ids(&entry);
            
            // Update entry with extracted IDs
            entry.request_id = correlation_ids.get("request_id").cloned();
            entry.trace_id = correlation_ids.get("trace_id").cloned();
            entry.session_id = correlation_ids.get("session_id").cloned();
            entry.user_id = correlation_ids.get("user_id").cloned();
            entry.correlation_ids = correlation_ids.clone();

            // Group by correlation IDs (prioritize request_id, then trace_id, etc.)
            let thread_key = if let Some(req_id) = &entry.request_id {
                format!("request:{}", req_id)
            } else if let Some(trace_id) = &entry.trace_id {
                format!("trace:{}", trace_id)
            } else if let Some(session_id) = &entry.session_id {
                format!("session:{}", session_id)
            } else if let Some(user_id) = &entry.user_id {
                format!("user:{}", user_id)
            } else {
                // Check custom correlation IDs
                if let Some((name, id)) = correlation_ids.iter().next() {
                    format!("{}:{}", name, id)
                } else {
                    continue; // No correlation ID found, skip entry
                }
            };

            thread_map.entry(thread_key).or_insert_with(Vec::new).push(entry);
        }

        // Second pass: build correlation threads
        let mut threads = Vec::new();
        for (thread_key, mut entries) in thread_map {
            if entries.len() < self.config.min_thread_size {
                continue; // Skip threads that are too small
            }

            // Sort entries by timestamp
            entries.sort_by(|a, b| {
                a.timestamp.unwrap_or_else(Utc::now)
                    .cmp(&b.timestamp.unwrap_or_else(Utc::now))
            });

            let (thread_type, thread_id) = self.parse_thread_key(&thread_key);
            let metadata = self.build_thread_metadata(&entries);
            let performance = if self.config.track_performance {
                Some(self.extract_performance_metrics(&entries))
            } else {
                None
            };

            threads.push(CorrelationThread {
                thread_id,
                thread_type,
                entries,
                metadata,
                performance,
            });
        }

        // Sort threads by start time
        threads.sort_by(|a, b| a.metadata.start_time.cmp(&b.metadata.start_time));

        threads
    }

    /// Parse thread key to extract type and ID
    fn parse_thread_key(&self, key: &str) -> (ThreadType, String) {
        let parts: Vec<&str> = key.split(':').collect();
        if parts.len() != 2 {
            return (ThreadType::Custom("unknown".to_string()), key.to_string());
        }

        let thread_type = match parts[0] {
            "request" => ThreadType::Request,
            "trace" => ThreadType::Trace,
            "session" => ThreadType::Session,
            "user" => ThreadType::User,
            name => ThreadType::Custom(name.to_string()),
        };

        (thread_type, parts[1].to_string())
    }

    /// Build metadata for a thread
    fn build_thread_metadata(&self, entries: &[LogEntry]) -> ThreadMetadata {
        let start_time = entries.first()
            .and_then(|e| e.timestamp)
            .unwrap_or_else(Utc::now);
        
        let end_time = entries.last()
            .and_then(|e| e.timestamp)
            .unwrap_or_else(Utc::now);

        let duration = end_time - start_time;

        let services: Vec<String> = entries.iter()
            .filter_map(|e| e.source.clone())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();

        let levels: Vec<LogLevel> = entries.iter()
            .filter_map(|e| e.level.clone())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();

        let error_count = entries.iter()
            .filter(|e| matches!(e.level, Some(LogLevel::Error) | Some(LogLevel::Fatal)))
            .count();

        let warning_count = entries.iter()
            .filter(|e| matches!(e.level, Some(LogLevel::Warn)))
            .count();

        let status = if error_count > 0 {
            ThreadStatus::Failed
        } else if duration > self.config.max_thread_duration {
            ThreadStatus::TimedOut
        } else {
            ThreadStatus::Completed
        };

        ThreadMetadata {
            start_time,
            end_time,
            duration,
            services,
            levels,
            error_count,
            warning_count,
            status,
        }
    }

    /// Extract performance metrics from log entries
    fn extract_performance_metrics(&self, entries: &[LogEntry]) -> PerformanceMetrics {
        let mut response_times = Vec::new();
        let mut db_times = Vec::new();
        let mut api_times = Vec::new();
        let mut memory_usage = Vec::new();
        let mut cpu_usage = Vec::new();

        // Performance extraction patterns
        let response_time_regex = Regex::new(r"(?i)response.*?time[:\s]*([0-9.]+)\s*ms").unwrap();
        let db_time_regex = Regex::new(r"(?i)db|database|query.*?time[:\s]*([0-9.]+)\s*ms").unwrap();
        let api_time_regex = Regex::new(r"(?i)api.*?time[:\s]*([0-9.]+)\s*ms").unwrap();
        let memory_regex = Regex::new(r"(?i)memory.*?([0-9.]+)\s*mb").unwrap();
        let cpu_regex = Regex::new(r"(?i)cpu.*?([0-9.]+)%").unwrap();

        for entry in entries {
            let search_text = format!("{} {}", entry.message, entry.raw_line);

            // Extract response times
            if let Some(captures) = response_time_regex.captures(&search_text) {
                if let Some(time_str) = captures.get(1) {
                    if let Ok(time) = time_str.as_str().parse::<f64>() {
                        response_times.push(time);
                    }
                }
            }

            // Extract database times
            if let Some(captures) = db_time_regex.captures(&search_text) {
                if let Some(time_str) = captures.get(1) {
                    if let Ok(time) = time_str.as_str().parse::<f64>() {
                        db_times.push(time);
                    }
                }
            }

            // Extract API times
            if let Some(captures) = api_time_regex.captures(&search_text) {
                if let Some(time_str) = captures.get(1) {
                    if let Ok(time) = time_str.as_str().parse::<f64>() {
                        api_times.push(time);
                    }
                }
            }

            // Extract memory usage
            if let Some(captures) = memory_regex.captures(&search_text) {
                if let Some(mem_str) = captures.get(1) {
                    if let Ok(mem) = mem_str.as_str().parse::<f64>() {
                        memory_usage.push(mem);
                    }
                }
            }

            // Extract CPU usage
            if let Some(captures) = cpu_regex.captures(&search_text) {
                if let Some(cpu_str) = captures.get(1) {
                    if let Ok(cpu) = cpu_str.as_str().parse::<f64>() {
                        cpu_usage.push(cpu);
                    }
                }
            }
        }

        PerformanceMetrics {
            response_times,
            db_times,
            api_times,
            memory_usage,
            cpu_usage,
            custom_metrics: HashMap::new(),
        }
    }
}

impl Default for CorrelationEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// 📊 Thread Analysis & Insights
impl CorrelationThread {
    /// Get thread summary statistics
    pub fn summary(&self) -> ThreadSummary {
        ThreadSummary {
            thread_id: self.thread_id.clone(),
            thread_type: self.thread_type.clone(),
            total_entries: self.entries.len(),
            duration: self.metadata.duration,
            services: self.metadata.services.clone(),
            status: self.metadata.status.clone(),
            error_rate: if self.entries.is_empty() {
                0.0
            } else {
                self.metadata.error_count as f64 / self.entries.len() as f64
            },
            avg_response_time: self.performance.as_ref()
                .map(|p| {
                    if p.response_times.is_empty() {
                        None
                    } else {
                        Some(p.response_times.iter().sum::<f64>() / p.response_times.len() as f64)
                    }
                })
                .flatten(),
        }
    }

    /// Check if thread has performance issues
    pub fn has_performance_issues(&self) -> bool {
        if let Some(perf) = &self.performance {
            // Check for slow response times (>1000ms)
            if perf.response_times.iter().any(|&t| t > 1000.0) {
                return true;
            }
            
            // Check for slow database queries (>500ms)
            if perf.db_times.iter().any(|&t| t > 500.0) {
                return true;
            }
            
            // Check for high memory usage (>1GB)
            if perf.memory_usage.iter().any(|&m| m > 1024.0) {
                return true;
            }
            
            // Check for high CPU usage (>80%)
            if perf.cpu_usage.iter().any(|&c| c > 80.0) {
                return true;
            }
        }

        false
    }

    /// Get bottleneck analysis
    pub fn analyze_bottlenecks(&self) -> Vec<Bottleneck> {
        let mut bottlenecks = Vec::new();

        if let Some(perf) = &self.performance {
            // Analyze response time bottlenecks
            if let Some(max_response) = perf.response_times.iter().max_by(|a, b| a.partial_cmp(b).unwrap()) {
                if *max_response > 1000.0 {
                    bottlenecks.push(Bottleneck {
                        component: "Response Time".to_string(),
                        metric: *max_response,
                        threshold: 1000.0,
                        severity: if *max_response > 5000.0 { "Critical" } else { "Warning" }.to_string(),
                    });
                }
            }

            // Analyze database bottlenecks
            if let Some(max_db) = perf.db_times.iter().max_by(|a, b| a.partial_cmp(b).unwrap()) {
                if *max_db > 500.0 {
                    bottlenecks.push(Bottleneck {
                        component: "Database".to_string(),
                        metric: *max_db,
                        threshold: 500.0,
                        severity: if *max_db > 2000.0 { "Critical" } else { "Warning" }.to_string(),
                    });
                }
            }
        }

        bottlenecks
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadSummary {
    pub thread_id: String,
    pub thread_type: ThreadType,
    pub total_entries: usize,
    pub duration: Duration,
    pub services: Vec<String>,
    pub status: ThreadStatus,
    pub error_rate: f64,
    pub avg_response_time: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bottleneck {
    pub component: String,
    pub metric: f64,
    pub threshold: f64,
    pub severity: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn test_correlation_id_extraction() {
        let engine = CorrelationEngine::new();
        let mut entry = LogEntry {
            timestamp: Some(Utc::now()),
            level: Some(LogLevel::Info),
            message: "Processing request req-12345 for user 67890".to_string(),
            source: Some("api".to_string()),
            metadata: HashMap::new(),
            raw_line: "INFO Processing request req-12345".to_string(),
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: HashMap::new(),
        };

        let ids = engine.extract_correlation_ids(&entry);
        assert!(ids.contains_key("request_id"));
        assert_eq!(ids.get("request_id"), Some(&"12345".to_string()));
    }

    #[test]
    fn test_thread_correlation() {
        let engine = CorrelationEngine::new();
        let entries = vec![
            LogEntry {
                timestamp: Some(Utc::now()),
                level: Some(LogLevel::Info),
                message: "Starting request req-123".to_string(),
                source: Some("api".to_string()),
                metadata: HashMap::new(),
                raw_line: "".to_string(),
                request_id: None,
                trace_id: None,
                session_id: None,
                user_id: None,
                correlation_ids: HashMap::new(),
            },
            LogEntry {
                timestamp: Some(Utc::now()),
                level: Some(LogLevel::Info),
                message: "Database query for req-123".to_string(),
                source: Some("db".to_string()),
                metadata: HashMap::new(),
                raw_line: "".to_string(),
                request_id: None,
                trace_id: None,
                session_id: None,
                user_id: None,
                correlation_ids: HashMap::new(),
            },
        ];

        let threads = engine.correlate_entries(entries);
        assert_eq!(threads.len(), 1);
        assert_eq!(threads[0].entries.len(), 2);
        assert_eq!(threads[0].thread_id, "123");
    }
}