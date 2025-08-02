use crate::{LogEntry, LogLevel, correlation::CorrelationEngine};
use anyhow::{Result, Context};
use chrono::{DateTime, Utc, Duration};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use regex::Regex;
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, BufReader, AsyncSeekExt, SeekFrom};
use tokio::time::{interval, sleep, Instant};

/// 📊⚡ Real-time Log Streaming & Alerting System
/// 
/// Monitors log files for changes, processes entries in real-time,
/// detects patterns, correlates events, and sends instant alerts.

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamingConfig {
    /// Files to monitor (supports glob patterns)
    pub files: Vec<PathBuf>,
    /// Alert rules to apply
    pub alert_rules: Vec<AlertRule>,
    /// Notification channels
    pub channels: Vec<NotificationChannel>,
    /// Streaming settings
    pub settings: StreamingSettings,
    /// Real-time correlation settings
    pub correlation_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamingSettings {
    /// Poll interval for file changes (milliseconds)
    pub poll_interval_ms: u64,
    /// Buffer size for batching entries
    pub buffer_size: usize,
    /// Maximum time to buffer entries before processing (seconds)
    pub buffer_timeout_secs: u64,
    /// Enable performance metrics tracking
    pub track_metrics: bool,
    /// Keep metrics history duration (minutes)
    pub metrics_history_minutes: u64,
    /// Enable auto-recovery from file rotation
    pub auto_recovery: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRule {
    /// Rule identifier
    pub id: String,
    /// Human-readable name
    pub name: String,
    /// Pattern to match (regex)
    pub pattern: String,
    /// Log level filter (optional)
    pub level_filter: Option<LogLevel>,
    /// Source filter (optional)
    pub source_filter: Option<String>,
    /// Alert severity
    pub severity: AlertSeverity,
    /// Rate limiting settings
    pub rate_limit: RateLimit,
    /// Notification channels for this rule
    pub channels: Vec<String>,
    /// Custom metadata to include in alerts
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
    Emergency,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimit {
    /// Maximum alerts per time window
    pub max_alerts: u32,
    /// Time window in seconds
    pub window_seconds: u64,
    /// Cooldown after hitting rate limit (seconds)
    pub cooldown_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NotificationChannel {
    Slack {
        webhook_url: String,
        channel: String,
        username: String,
    },
    Discord {
        webhook_url: String,
        username: String,
    },
    Webhook {
        url: String,
        method: String,
        headers: HashMap<String, String>,
    },
    Email {
        smtp_server: String,
        from: String,
        to: Vec<String>,
    },
    Console,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    /// Alert ID
    pub id: String,
    /// Rule that triggered this alert
    pub rule_id: String,
    /// Alert timestamp
    pub timestamp: DateTime<Utc>,
    /// Severity level
    pub severity: AlertSeverity,
    /// Alert message
    pub message: String,
    /// Log entry that triggered the alert
    pub log_entry: LogEntry,
    /// Additional context
    pub context: AlertContext,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertContext {
    /// File that generated the alert
    pub file_path: String,
    /// Recent related entries (context window)
    pub context_entries: Vec<LogEntry>,
    /// Correlation thread info (if available)
    pub correlation_thread: Option<String>,
    /// Performance metrics at time of alert
    pub metrics: Option<RealTimeMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealTimeMetrics {
    /// Entries per second rate
    pub entries_per_second: f64,
    /// Error rate (percentage)
    pub error_rate: f64,
    /// Warning rate (percentage)  
    pub warning_rate: f64,
    /// Average response time (ms)
    pub avg_response_time: Option<f64>,
    /// Active correlation threads
    pub active_threads: usize,
    /// Failed threads in last minute
    pub failed_threads: usize,
}

#[derive(Debug)]
pub struct LogStreamer {
    /// Configuration
    config: StreamingConfig,
    /// File watchers
    watchers: HashMap<PathBuf, FileWatcher>,
    /// Alert engine
    alert_engine: AlertEngine,
    /// Notification sender
    notifier: NotificationSender,
    /// Real-time metrics
    metrics: Arc<Mutex<MetricsCollector>>,
    /// Correlation engine (optional)
    correlation_engine: Option<CorrelationEngine>,
    /// HTTP client for webhooks
    _http_client: reqwest::Client,
}

#[derive(Debug)]
struct FileWatcher {
    _file_path: PathBuf,
    last_position: u64,
    last_modified: SystemTime,
    buffer: VecDeque<LogEntry>,
    buffer_timestamp: Instant,
}

#[derive(Debug)]
struct AlertEngine {
    rules: Vec<AlertRule>,
    compiled_patterns: HashMap<String, Regex>,
    rate_limiters: HashMap<String, RateLimiter>,
}

#[derive(Debug)]
struct RateLimiter {
    alerts: VecDeque<DateTime<Utc>>,
    max_alerts: u32,
    window_seconds: u64,
    last_cooldown: Option<DateTime<Utc>>,
    cooldown_seconds: u64,
}

#[derive(Debug)]
struct NotificationSender {
    channels: Vec<NotificationChannel>,
    http_client: reqwest::Client,
}

#[derive(Debug)]
struct MetricsCollector {
    entry_timestamps: VecDeque<DateTime<Utc>>,
    error_timestamps: VecDeque<DateTime<Utc>>,
    warning_timestamps: VecDeque<DateTime<Utc>>,
    response_times: VecDeque<(DateTime<Utc>, f64)>,
    active_threads: HashMap<String, DateTime<Utc>>,
    failed_threads: VecDeque<DateTime<Utc>>,
    history_duration: Duration,
}

impl Default for StreamingSettings {
    fn default() -> Self {
        Self {
            poll_interval_ms: 100,  // 100ms polling
            buffer_size: 100,
            buffer_timeout_secs: 1,
            track_metrics: true,
            metrics_history_minutes: 60,
            auto_recovery: true,
        }
    }
}

impl Default for RateLimit {
    fn default() -> Self {
        Self {
            max_alerts: 10,
            window_seconds: 60,
            cooldown_seconds: 300, // 5 minutes
        }
    }
}

impl LogStreamer {
    /// Create a new log streamer with configuration
    pub fn new(config: StreamingConfig) -> Result<Self> {
        let correlation_engine = if config.correlation_enabled {
            Some(CorrelationEngine::new())
        } else {
            None
        };

        let alert_engine = AlertEngine::new(config.alert_rules.clone())?;
        let notifier = NotificationSender::new(config.channels.clone());
        
        let metrics = Arc::new(Mutex::new(MetricsCollector::new(
            Duration::minutes(config.settings.metrics_history_minutes as i64)
        )));

        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()?;

        Ok(Self {
            config,
            watchers: HashMap::new(),
            alert_engine,
            notifier,
            metrics,
            correlation_engine,
            _http_client: http_client,
        })
    }

    /// Start streaming and monitoring log files
    pub async fn start(&mut self) -> Result<()> {
        println!("📊 Starting real-time log streaming...");
        
        // Initialize file watchers
        for file_path in &self.config.files.clone() {
            self.add_file_watcher(file_path).await?;
        }

        // Start the main streaming loop
        self.stream_loop().await
    }

    /// Add a file watcher for the given path
    async fn add_file_watcher(&mut self, file_path: &Path) -> Result<()> {
        let metadata = tokio::fs::metadata(file_path).await
            .context(format!("Failed to read metadata for {}", file_path.display()))?;
        
        let watcher = FileWatcher {
            _file_path: file_path.to_path_buf(),
            last_position: metadata.len(),
            last_modified: metadata.modified().unwrap_or(UNIX_EPOCH),
            buffer: VecDeque::new(),
            buffer_timestamp: Instant::now(),
        };

        self.watchers.insert(file_path.to_path_buf(), watcher);
        println!("👁️  Watching file: {}", file_path.display());
        
        Ok(())
    }

    /// Main streaming loop
    async fn stream_loop(&mut self) -> Result<()> {
        let mut interval = interval(std::time::Duration::from_millis(
            self.config.settings.poll_interval_ms
        ));

        println!("🔥 Log streaming started! Press Ctrl+C to stop.");

        loop {
            interval.tick().await;

            // Check all watched files for changes
            let file_paths: Vec<PathBuf> = self.watchers.keys().cloned().collect();
            
            for file_path in file_paths {
                if let Err(e) = self.check_file_changes(&file_path).await {
                    eprintln!("❌ Error checking file {}: {}", file_path.display(), e);
                    
                    if self.config.settings.auto_recovery {
                        eprintln!("🔄 Attempting to recover file watcher...");
                        if let Err(recovery_error) = self.recover_file_watcher(&file_path).await {
                            eprintln!("💥 Recovery failed: {}", recovery_error);
                        }
                    }
                }
            }

            // Process buffered entries if timeout reached
            self.process_buffers_if_timeout().await?;

            // Update real-time metrics
            self.update_metrics().await;
        }
    }

    /// Check a single file for changes and process new entries
    async fn check_file_changes(&mut self, file_path: &Path) -> Result<()> {
        // Get current file metadata
        let metadata = tokio::fs::metadata(file_path).await?;
        let current_size = metadata.len();
        let current_modified = metadata.modified().unwrap_or(UNIX_EPOCH);

        // Check watcher state
        let last_position = {
            let watcher = self.watchers.get_mut(file_path)
                .ok_or_else(|| anyhow::anyhow!("File watcher not found"))?;

            // If file size decreased, it might have been rotated
            if current_size < watcher.last_position {
                if self.config.settings.auto_recovery {
                    println!("🔄 File rotation detected: {}", file_path.display());
                    watcher.last_position = 0;
                }
            }

            // If file hasn't grown, nothing to do
            if current_size <= watcher.last_position {
                return Ok(());
            }

            watcher.last_position
        };

        // Read new content
        let mut file = File::open(file_path).await?;
        file.seek(SeekFrom::Start(last_position)).await?;
        
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let mut new_entries = Vec::new();

        while reader.read_line(&mut line).await? > 0 {
            // Parse the line using TURBO parser
            if let Some(entry) = self.parse_log_line(&line, file_path) {
                new_entries.push(entry);
            }
            line.clear();
        }

        // Update watcher with new entries
        {
            let watcher = self.watchers.get_mut(file_path).unwrap();
            for entry in new_entries {
                watcher.buffer.push_back(entry);
            }
            
            // Check if buffer should be processed
            let should_process = watcher.buffer.len() >= self.config.settings.buffer_size;
            
            // Update watcher state
            watcher.last_position = current_size;
            watcher.last_modified = current_modified;
            
            if should_process {
                // Process buffer after releasing the borrow
            } else {
                return Ok(());
            }
        }
        
        // Process buffer outside the borrow scope
        self.process_buffer(file_path).await?;

        Ok(())
    }

    /// Parse a single log line using the TURBO parser
    fn parse_log_line(&self, line: &str, _file_path: &Path) -> Option<LogEntry> {
        // Use TURBO parser for high-performance parsing
        let parser = crate::turbo::TurboParser::new();
        parser.parse_line_turbo(line.as_bytes())
    }

    /// Process buffered entries for a file
    async fn process_buffer(&mut self, file_path: &Path) -> Result<()> {
        let watcher = self.watchers.get_mut(file_path)
            .ok_or_else(|| anyhow::anyhow!("File watcher not found"))?;

        if watcher.buffer.is_empty() {
            return Ok(());
        }

        let entries: Vec<LogEntry> = watcher.buffer.drain(..).collect();
        watcher.buffer_timestamp = Instant::now();

        // Process entries through correlation engine if enabled
        let correlation_threads = if let Some(ref engine) = self.correlation_engine {
            Some(engine.correlate_entries(entries.clone()))
        } else {
            None
        };

        // Check each entry against alert rules
        for entry in &entries {
            if let Some(alert) = self.alert_engine.check_entry(entry, file_path, &correlation_threads).await? {
                self.send_alert(alert).await?;
            }
        }

        // Update metrics
        self.update_metrics_with_entries(&entries, &correlation_threads).await;

        Ok(())
    }

    /// Process all buffers that have timed out
    async fn process_buffers_if_timeout(&mut self) -> Result<()> {
        let timeout_duration = std::time::Duration::from_secs(self.config.settings.buffer_timeout_secs);
        let file_paths: Vec<PathBuf> = self.watchers.keys().cloned().collect();

        for file_path in file_paths {
            let should_process = {
                let watcher = self.watchers.get(&file_path).unwrap();
                !watcher.buffer.is_empty() && 
                watcher.buffer_timestamp.elapsed() >= timeout_duration
            };

            if should_process {
                self.process_buffer(&file_path).await?;
            }
        }

        Ok(())
    }

    /// Recover a file watcher after an error
    async fn recover_file_watcher(&mut self, file_path: &Path) -> Result<()> {
        self.watchers.remove(file_path);
        sleep(std::time::Duration::from_millis(100)).await;
        self.add_file_watcher(file_path).await
    }

    /// Send an alert through configured notification channels
    async fn send_alert(&self, alert: Alert) -> Result<()> {
        println!("🚨 ALERT: [{}] {} - {}", 
            format!("{:?}", alert.severity).to_uppercase(),
            alert.rule_id,
            alert.message
        );

        self.notifier.send_alert(&alert).await
    }

    /// Update real-time metrics
    async fn update_metrics(&self) {
        if let Ok(mut metrics) = self.metrics.lock() {
            metrics.cleanup_old_data();
        }
    }

    /// Update metrics with new entries
    async fn update_metrics_with_entries(
        &self, 
        entries: &[LogEntry],
        _correlation_threads: &Option<Vec<crate::correlation::CorrelationThread>>
    ) {
        if !self.config.settings.track_metrics {
            return;
        }

        if let Ok(mut metrics) = self.metrics.lock() {
            let now = Utc::now();
            
            for entry in entries {
                metrics.entry_timestamps.push_back(now);
                
                match entry.level {
                    Some(LogLevel::Error) | Some(LogLevel::Fatal) => {
                        metrics.error_timestamps.push_back(now);
                    },
                    Some(LogLevel::Warn) => {
                        metrics.warning_timestamps.push_back(now);
                    },
                    _ => {}
                }

                // Extract response times from log messages
                if let Some(response_time) = extract_response_time(&entry.message) {
                    metrics.response_times.push_back((now, response_time));
                }
            }
        }
    }

    /// Get current real-time metrics
    pub async fn get_metrics(&self) -> RealTimeMetrics {
        if let Ok(metrics) = self.metrics.lock() {
            metrics.calculate_current_metrics()
        } else {
            RealTimeMetrics::default()
        }
    }
}

impl AlertEngine {
    fn new(rules: Vec<AlertRule>) -> Result<Self> {
        let mut compiled_patterns = HashMap::new();
        let mut rate_limiters = HashMap::new();

        for rule in &rules {
            let regex = Regex::new(&rule.pattern)
                .context(format!("Invalid regex pattern in rule '{}': {}", rule.id, rule.pattern))?;
            compiled_patterns.insert(rule.id.clone(), regex);
            
            rate_limiters.insert(rule.id.clone(), RateLimiter::new(
                rule.rate_limit.max_alerts,
                rule.rate_limit.window_seconds,
                rule.rate_limit.cooldown_seconds,
            ));
        }

        Ok(Self {
            rules,
            compiled_patterns,
            rate_limiters,
        })
    }

    async fn check_entry(
        &mut self,
        entry: &LogEntry,
        file_path: &Path,
        _correlation_threads: &Option<Vec<crate::correlation::CorrelationThread>>,
    ) -> Result<Option<Alert>> {
        for rule in &self.rules {
            // Check level filter
            if let Some(ref level_filter) = rule.level_filter {
                if entry.level.as_ref() != Some(level_filter) {
                    continue;
                }
            }

            // Check source filter
            if let Some(ref source_filter) = rule.source_filter {
                if entry.source.as_ref() != Some(source_filter) {
                    continue;
                }
            }

            // Check pattern match
            let pattern = self.compiled_patterns.get(&rule.id).unwrap();
            let search_text = format!("{} {}", entry.message, entry.raw_line);
            
            if pattern.is_match(&search_text) {
                // Check rate limiting
                let rate_limiter = self.rate_limiters.get_mut(&rule.id).unwrap();
                if !rate_limiter.should_alert() {
                    continue;
                }

                // Create alert
                let alert = Alert {
                    id: format!("{}_{}", rule.id, Utc::now().timestamp()),
                    rule_id: rule.id.clone(),
                    timestamp: Utc::now(),
                    severity: rule.severity.clone(),
                    message: format!("{}: {}", rule.name, entry.message),
                    log_entry: entry.clone(),
                    context: AlertContext {
                        file_path: file_path.display().to_string(),
                        context_entries: vec![], // TODO: Add context window
                        correlation_thread: None, // TODO: Add correlation info
                        metrics: None, // TODO: Add current metrics
                    },
                };

                return Ok(Some(alert));
            }
        }

        Ok(None)
    }
}

impl RateLimiter {
    fn new(max_alerts: u32, window_seconds: u64, cooldown_seconds: u64) -> Self {
        Self {
            alerts: VecDeque::new(),
            max_alerts,
            window_seconds,
            last_cooldown: None,
            cooldown_seconds,
        }
    }

    fn should_alert(&mut self) -> bool {
        let now = Utc::now();
        
        // Check if we're in cooldown
        if let Some(cooldown_start) = self.last_cooldown {
            if now - cooldown_start < Duration::seconds(self.cooldown_seconds as i64) {
                return false;
            } else {
                self.last_cooldown = None;
            }
        }

        // Clean up old alerts outside the window
        let window_start = now - Duration::seconds(self.window_seconds as i64);
        while let Some(&front_time) = self.alerts.front() {
            if front_time < window_start {
                self.alerts.pop_front();
            } else {
                break;
            }
        }

        // Check if we can send more alerts
        if self.alerts.len() < self.max_alerts as usize {
            self.alerts.push_back(now);
            true
        } else {
            // Hit rate limit, start cooldown
            self.last_cooldown = Some(now);
            false
        }
    }
}

impl NotificationSender {
    fn new(channels: Vec<NotificationChannel>) -> Self {
        Self {
            channels,
            http_client: reqwest::Client::new(),
        }
    }

    async fn send_alert(&self, alert: &Alert) -> Result<()> {
        for channel in &self.channels {
            if let Err(e) = self.send_to_channel(alert, channel).await {
                eprintln!("❌ Failed to send alert to channel: {}", e);
            }
        }
        Ok(())
    }

    async fn send_to_channel(&self, alert: &Alert, channel: &NotificationChannel) -> Result<()> {
        match channel {
            NotificationChannel::Console => {
                println!("🚨 CONSOLE ALERT: {}", serde_json::to_string_pretty(alert)?);
            },
            NotificationChannel::Slack { webhook_url, channel: slack_channel, username } => {
                let payload = serde_json::json!({
                    "channel": slack_channel,
                    "username": username,
                    "text": format!("🚨 Alert: {}", alert.message),
                    "attachments": [{
                        "color": match alert.severity {
                            AlertSeverity::Emergency => "danger",
                            AlertSeverity::Critical => "danger", 
                            AlertSeverity::Warning => "warning",
                            AlertSeverity::Info => "good",
                        },
                        "fields": [
                            {
                                "title": "Rule",
                                "value": alert.rule_id,
                                "short": true
                            },
                            {
                                "title": "File",
                                "value": alert.context.file_path,
                                "short": true
                            },
                            {
                                "title": "Log Entry",
                                "value": format!("[{}] {}", 
                                    alert.log_entry.level.as_ref().map(|l| format!("{:?}", l)).unwrap_or_else(|| "UNKNOWN".to_string()),
                                    alert.log_entry.message
                                ),
                                "short": false
                            }
                        ]
                    }]
                });

                self.http_client
                    .post(webhook_url)
                    .json(&payload)
                    .send()
                    .await?;
            },
            NotificationChannel::Discord { webhook_url, username } => {
                let payload = serde_json::json!({
                    "username": username,
                    "embeds": [{
                        "title": "🚨 Log Alert",
                        "description": alert.message,
                        "color": match alert.severity {
                            AlertSeverity::Emergency => 0xFF0000, // Red
                            AlertSeverity::Critical => 0xFF4500,  // Orange Red
                            AlertSeverity::Warning => 0xFFFF00,   // Yellow
                            AlertSeverity::Info => 0x00FF00,      // Green
                        },
                        "fields": [
                            {
                                "name": "Rule",
                                "value": alert.rule_id,
                                "inline": true
                            },
                            {
                                "name": "Severity", 
                                "value": format!("{:?}", alert.severity),
                                "inline": true
                            },
                            {
                                "name": "File",
                                "value": alert.context.file_path,
                                "inline": false
                            },
                            {
                                "name": "Log Entry",
                                "value": format!("[{}] {}", 
                                    alert.log_entry.level.as_ref().map(|l| format!("{:?}", l)).unwrap_or_else(|| "UNKNOWN".to_string()),
                                    alert.log_entry.message
                                ),
                                "inline": false
                            }
                        ],
                        "timestamp": alert.timestamp.to_rfc3339()
                    }]
                });

                self.http_client
                    .post(webhook_url)
                    .json(&payload)
                    .send()
                    .await?;
            },
            NotificationChannel::Webhook { url, method, headers } => {
                let mut request = match method.to_uppercase().as_str() {
                    "GET" => self.http_client.get(url),
                    "POST" => self.http_client.post(url),
                    "PUT" => self.http_client.put(url),
                    _ => self.http_client.post(url),
                };

                for (key, value) in headers {
                    request = request.header(key, value);
                }

                request.json(alert).send().await?;
            },
            NotificationChannel::Email { .. } => {
                // TODO: Implement SMTP email sending
                println!("📧 Email notifications not yet implemented");
            },
        }

        Ok(())
    }
}

impl MetricsCollector {
    fn new(history_duration: Duration) -> Self {
        Self {
            entry_timestamps: VecDeque::new(),
            error_timestamps: VecDeque::new(),
            warning_timestamps: VecDeque::new(),
            response_times: VecDeque::new(),
            active_threads: HashMap::new(),
            failed_threads: VecDeque::new(),
            history_duration,
        }
    }

    fn cleanup_old_data(&mut self) {
        let cutoff = Utc::now() - self.history_duration;
        
        // Clean up timestamps
        while let Some(&front) = self.entry_timestamps.front() {
            if front < cutoff {
                self.entry_timestamps.pop_front();
            } else {
                break;
            }
        }

        while let Some(&front) = self.error_timestamps.front() {
            if front < cutoff {
                self.error_timestamps.pop_front();
            } else {
                break;
            }
        }

        while let Some(&front) = self.warning_timestamps.front() {
            if front < cutoff {
                self.warning_timestamps.pop_front();
            } else {
                break;
            }
        }

        while let Some(&(timestamp, _)) = self.response_times.front() {
            if timestamp < cutoff {
                self.response_times.pop_front();
            } else {
                break;
            }
        }

        while let Some(&front) = self.failed_threads.front() {
            if front < cutoff {
                self.failed_threads.pop_front();
            } else {
                break;
            }
        }
    }

    fn calculate_current_metrics(&self) -> RealTimeMetrics {
        let now = Utc::now();
        let one_minute_ago = now - Duration::minutes(1);

        // Calculate entries per second (last minute)
        let recent_entries = self.entry_timestamps.iter()
            .filter(|&&t| t > one_minute_ago)
            .count();
        let entries_per_second = recent_entries as f64 / 60.0;

        // Calculate error rate (last minute)
        let recent_errors = self.error_timestamps.iter()
            .filter(|&&t| t > one_minute_ago)
            .count();
        let error_rate = if recent_entries > 0 {
            (recent_errors as f64 / recent_entries as f64) * 100.0
        } else {
            0.0
        };

        // Calculate warning rate (last minute)
        let recent_warnings = self.warning_timestamps.iter()
            .filter(|&&t| t > one_minute_ago)
            .count();
        let warning_rate = if recent_entries > 0 {
            (recent_warnings as f64 / recent_entries as f64) * 100.0
        } else {
            0.0
        };

        // Calculate average response time (last minute)
        let recent_response_times: Vec<f64> = self.response_times.iter()
            .filter(|(t, _)| *t > one_minute_ago)
            .map(|(_, rt)| *rt)
            .collect();
        
        let avg_response_time = if !recent_response_times.is_empty() {
            Some(recent_response_times.iter().sum::<f64>() / recent_response_times.len() as f64)
        } else {
            None
        };

        let failed_threads = self.failed_threads.iter()
            .filter(|&&t| t > one_minute_ago)
            .count();

        RealTimeMetrics {
            entries_per_second,
            error_rate,
            warning_rate,
            avg_response_time,
            active_threads: self.active_threads.len(),
            failed_threads,
        }
    }
}

impl Default for RealTimeMetrics {
    fn default() -> Self {
        Self {
            entries_per_second: 0.0,
            error_rate: 0.0,
            warning_rate: 0.0,
            avg_response_time: None,
            active_threads: 0,
            failed_threads: 0,
        }
    }
}

/// Extract response time from log message using common patterns
fn extract_response_time(message: &str) -> Option<f64> {
    // Common patterns: "took 123ms", "time: 456ms", "duration=789ms", etc.
    let patterns = [
        r"took\s+([0-9.]+)ms",
        r"time[:\s]+([0-9.]+)ms", 
        r"duration[=:\s]+([0-9.]+)ms",
        r"response.*?([0-9.]+)ms",
        r"([0-9.]+)ms",
    ];

    for pattern in &patterns {
        if let Ok(regex) = Regex::new(pattern) {
            if let Some(captures) = regex.captures(message) {
                if let Some(time_str) = captures.get(1) {
                    if let Ok(time) = time_str.as_str().parse::<f64>() {
                        return Some(time);
                    }
                }
            }
        }
    }

    None
}

/// Create a default streaming configuration for testing
pub fn create_default_config(files: Vec<PathBuf>) -> StreamingConfig {
    StreamingConfig {
        files,
        alert_rules: vec![
            AlertRule {
                id: "error_alert".to_string(),
                name: "Error Detection".to_string(),
                pattern: r"(?i)error|failed|exception".to_string(),
                level_filter: None,
                source_filter: None,
                severity: AlertSeverity::Critical,
                rate_limit: RateLimit::default(),
                channels: vec!["console".to_string()],
                metadata: HashMap::new(),
            },
            AlertRule {
                id: "timeout_alert".to_string(),
                name: "Timeout Detection".to_string(),
                pattern: r"(?i)timeout|timed out".to_string(),
                level_filter: None,
                source_filter: None,
                severity: AlertSeverity::Warning,
                rate_limit: RateLimit::default(),
                channels: vec!["console".to_string()],
                metadata: HashMap::new(),
            },
        ],
        channels: vec![NotificationChannel::Console],
        settings: StreamingSettings::default(),
        correlation_enabled: true,
    }
}