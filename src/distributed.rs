use crate::{LogEntry, LogLevel, correlation::CorrelationEngine};
use anyhow::Result;
use chrono::{DateTime, Utc, Duration, Timelike};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::RwLock;
use tokio::time::{sleep, interval};
use reqwest::Client;

/// 🌐 Distributed Log Aggregation & Correlation System
/// 
/// Collects logs from multiple sources and performs cross-system correlation:
/// - File watchers for local log files
/// - TCP/UDP servers for network log ingestion  
/// - HTTP endpoints for REST API log submission
/// - Cloud service integrations (S3, CloudWatch, etc.)
/// - Real-time cross-system correlation

#[derive(Debug, Clone)]
pub struct DistributedAggregator {
    /// Central log store with time-based partitioning
    log_store: Arc<RwLock<LogStore>>,
    /// Source configurations
    sources: Vec<LogSource>,
    /// Correlation engine for cross-system analysis
    correlation_engine: Arc<Mutex<CorrelationEngine>>,
    /// Aggregation configuration
    config: AggregationConfig,
    /// HTTP client for external integrations
    _http_client: Client,
    /// Runtime metrics
    metrics: Arc<Mutex<AggregationMetrics>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregationConfig {
    /// Maximum entries to keep in memory before flushing
    pub max_memory_entries: usize,
    /// Time window for correlation analysis
    pub correlation_window: Duration,
    /// Batch size for processing
    pub batch_size: usize,
    /// Flush interval for persistent storage
    pub flush_interval_seconds: u64,
    /// Enable cross-system correlation
    pub cross_system_correlation: bool,
    /// Maximum retention time
    pub max_retention: Duration,
    /// Enable compression for storage
    pub enable_compression: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LogSource {
    /// Local file monitoring
    File {
        path: PathBuf,
        name: String,
        system_id: String,
        format: String,
    },
    /// TCP server for log ingestion
    TcpServer {
        bind_address: SocketAddr,
        name: String,
        system_id: String,
    },
    /// UDP server for syslog-style logs
    UdpServer {
        bind_address: SocketAddr,
        name: String,
        system_id: String,
    },
    /// HTTP endpoint for REST API submission
    HttpEndpoint {
        bind_address: SocketAddr,
        path: String,
        name: String,
        system_id: String,
    },
    /// AWS CloudWatch integration
    CloudWatch {
        region: String,
        log_group: String,
        name: String,
        system_id: String,
        access_key: Option<String>,
        secret_key: Option<String>,
    },
    /// External HTTP polling
    HttpPoll {
        url: String,
        interval_seconds: u64,
        name: String,
        system_id: String,
        headers: HashMap<String, String>,
    },
}

#[derive(Debug, Clone)]
struct LogStore {
    /// Time-partitioned log entries
    partitions: HashMap<DateTime<Utc>, Vec<EnrichedLogEntry>>,
    /// Cross-reference indexes
    indexes: LogIndexes,
    /// Total entries count
    total_entries: usize,
    /// Memory usage tracking
    memory_usage: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnrichedLogEntry {
    /// Original log entry
    #[serde(flatten)]
    log_entry: LogEntry,
    /// Source system information
    source_system: SystemInfo,
    /// Ingestion metadata
    ingestion_time: DateTime<Utc>,
    /// Processing tags
    tags: Vec<String>,
    /// Correlation strength with other entries
    correlation_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SystemInfo {
    /// Unique system identifier
    pub system_id: String,
    /// System name/description
    pub name: String,
    /// Source type (file, network, cloud, etc.)
    pub source_type: String,
    /// System location/endpoint
    pub location: String,
    /// System metadata
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct LogIndexes {
    /// Index by correlation IDs
    correlation_index: HashMap<String, Vec<DateTime<Utc>>>,
    /// Index by system ID
    system_index: HashMap<String, Vec<DateTime<Utc>>>,
    /// Index by log level
    level_index: HashMap<LogLevel, Vec<DateTime<Utc>>>,
    /// Full-text search index (simplified)
    message_index: HashMap<String, Vec<DateTime<Utc>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregationMetrics {
    /// Total entries processed
    pub total_entries: usize,
    /// Entries per source system
    pub entries_by_system: HashMap<String, usize>,
    /// Processing rate (entries/second)
    pub processing_rate: f64,
    /// Cross-system correlations found
    pub cross_correlations: usize,
    /// Memory usage in bytes
    pub memory_usage: usize,
    /// Last processing time
    pub last_processed: Option<DateTime<Utc>>,
    /// Error counts by type
    pub error_counts: HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossSystemCorrelation {
    /// Correlation ID spanning multiple systems
    pub correlation_id: String,
    /// Systems involved
    pub systems: Vec<String>,
    /// Total span time
    pub total_duration: Duration,
    /// Entry count across all systems
    pub total_entries: usize,
    /// Cross-system performance metrics
    pub performance_metrics: CrossSystemMetrics,
    /// Issues detected across systems
    pub issues: Vec<CrossSystemIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossSystemMetrics {
    /// Inter-system latencies
    pub inter_system_latencies: HashMap<String, f64>,
    /// System-specific processing times
    pub system_processing_times: HashMap<String, f64>,
    /// Network hop delays
    pub network_delays: Vec<f64>,
    /// End-to-end latency
    pub end_to_end_latency: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossSystemIssue {
    /// Issue type
    pub issue_type: String,
    /// Affected systems
    pub affected_systems: Vec<String>,
    /// Issue severity
    pub severity: LogLevel,
    /// Issue description
    pub description: String,
    /// First occurrence
    pub first_seen: DateTime<Utc>,
    /// Last occurrence
    pub last_seen: DateTime<Utc>,
    /// Occurrence count
    pub count: usize,
}

impl DistributedAggregator {
    /// Create new distributed aggregator
    pub fn new(config: AggregationConfig) -> Self {
        Self {
            log_store: Arc::new(RwLock::new(LogStore::new())),
            sources: Vec::new(),
            correlation_engine: Arc::new(Mutex::new(CorrelationEngine::new())),
            config,
            _http_client: Client::new(),
            metrics: Arc::new(Mutex::new(AggregationMetrics::new())),
        }
    }

    /// Add log source
    pub fn add_source(&mut self, source: LogSource) {
        self.sources.push(source);
    }

    /// Start distributed aggregation
    pub async fn start(&mut self) -> Result<()> {
        println!("🌐 Starting distributed log aggregation...");
        
        // Start source monitors
        let mut handles = Vec::new();
        
        for source in &self.sources {
            let handle = self.start_source_monitor(source.clone()).await?;
            handles.push(handle);
        }
        
        // Start correlation processor
        let correlation_handle = self.start_correlation_processor().await?;
        handles.push(correlation_handle);
        
        // Start metrics collector
        let metrics_handle = self.start_metrics_collector().await?;
        handles.push(metrics_handle);
        
        // Start maintenance tasks
        let maintenance_handle = self.start_maintenance_tasks().await?;
        handles.push(maintenance_handle);
        
        println!("✅ Distributed aggregation started with {} sources", self.sources.len());
        
        // Wait for all tasks
        for handle in handles {
            if let Err(e) = handle.await {
                eprintln!("⚠️ Task failed: {}", e);
            }
        }
        
        Ok(())
    }

    /// Start monitoring a specific source
    async fn start_source_monitor(&self, source: LogSource) -> Result<tokio::task::JoinHandle<()>> {
        let log_store = Arc::clone(&self.log_store);
        let metrics = Arc::clone(&self.metrics);
        
        let handle = match source {
            LogSource::File { path, name, system_id, format } => {
                tokio::spawn(async move {
                    if let Err(e) = Self::monitor_file_source(log_store, metrics, path, name, system_id, format).await {
                        eprintln!("🔥 File source error: {}", e);
                    }
                })
            },
            LogSource::TcpServer { bind_address, name, system_id } => {
                tokio::spawn(async move {
                    if let Err(e) = Self::run_tcp_server(log_store, metrics, bind_address, name, system_id).await {
                        eprintln!("🔥 TCP server error: {}", e);
                    }
                })
            },
            LogSource::UdpServer { bind_address, name, system_id } => {
                tokio::spawn(async move {
                    if let Err(e) = Self::run_udp_server(log_store, metrics, bind_address, name, system_id).await {
                        eprintln!("🔥 UDP server error: {}", e);
                    }
                })
            },
            LogSource::HttpEndpoint { bind_address, path, name, system_id } => {
                tokio::spawn(async move {
                    if let Err(e) = Self::run_http_endpoint(log_store, metrics, bind_address, path, name, system_id).await {
                        eprintln!("🔥 HTTP endpoint error: {}", e);
                    }
                })
            },
            LogSource::HttpPoll { url, interval_seconds, name, system_id, headers } => {
                tokio::spawn(async move {
                    if let Err(e) = Self::poll_http_source(log_store, metrics, url, interval_seconds, name, system_id, headers).await {
                        eprintln!("🔥 HTTP polling error: {}", e);
                    }
                })
            },
            LogSource::CloudWatch { .. } => {
                tokio::spawn(async move {
                    // CloudWatch integration would go here
                    println!("📊 CloudWatch integration not yet implemented");
                })
            },
        };
        
        Ok(handle)
    }

    /// Monitor file source for changes
    async fn monitor_file_source(
        log_store: Arc<RwLock<LogStore>>,
        metrics: Arc<Mutex<AggregationMetrics>>,
        path: PathBuf,
        name: String,
        system_id: String,
        _format: String,
    ) -> Result<()> {
        use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
        use tokio::sync::mpsc;
        
        println!("📁 Monitoring file: {} (system: {})", path.display(), system_id);
        
        let (tx, mut rx) = mpsc::channel(1000);
        
        let mut watcher = RecommendedWatcher::new(
            move |res: Result<Event, notify::Error>| {
                if let Ok(event) = res {
                    let _ = tx.blocking_send(event);
                }
            },
            Config::default(),
        )?;
        
        watcher.watch(&path, RecursiveMode::NonRecursive)?;
        
        let mut last_size = 0u64;
        
        loop {
            tokio::select! {
                _ = sleep(std::time::Duration::from_secs(1)) => {
                    // Check file size periodically
                    if let Ok(metadata) = std::fs::metadata(&path) {
                        let current_size = metadata.len();
                        if current_size > last_size {
                            // File grew, read new content
                            if let Err(e) = Self::process_file_updates(&log_store, &metrics, &path, &name, &system_id, last_size, current_size).await {
                                eprintln!("❌ Failed to process file updates: {}", e);
                            }
                            last_size = current_size;
                        }
                    }
                },
                Some(_event) = rx.recv() => {
                    // File changed, will be handled by size check above
                }
            }
        }
    }

    /// Process file updates
    async fn process_file_updates(
        log_store: &Arc<RwLock<LogStore>>,
        metrics: &Arc<Mutex<AggregationMetrics>>,
        path: &PathBuf,
        name: &str,
        system_id: &str,
        start_pos: u64,
        end_pos: u64,
    ) -> Result<()> {
        use std::fs::File;
        use std::io::{Read, Seek, SeekFrom};
        
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(start_pos))?;
        
        let mut buffer = vec![0; (end_pos - start_pos) as usize];
        file.read_exact(&mut buffer)?;
        
        let content = String::from_utf8_lossy(&buffer);
        let lines: Vec<&str> = content.lines().collect();
        
        for line in lines {
            if !line.trim().is_empty() {
                if let Some(entry) = Self::parse_log_line(line) {
                    let enriched_entry = EnrichedLogEntry {
                        log_entry: entry,
                        source_system: SystemInfo {
                            system_id: system_id.to_string(),
                            name: name.to_string(),
                            source_type: "file".to_string(),
                            location: path.to_string_lossy().to_string(),
                            metadata: HashMap::new(),
                        },
                        ingestion_time: Utc::now(),
                        tags: Vec::new(),
                        correlation_score: 0.0,
                    };
                    
                    Self::ingest_entry(log_store, metrics, enriched_entry).await?;
                }
            }
        }
        
        Ok(())
    }

    /// Run TCP server for log ingestion
    async fn run_tcp_server(
        log_store: Arc<RwLock<LogStore>>,
        metrics: Arc<Mutex<AggregationMetrics>>,
        bind_address: SocketAddr,
        name: String,
        system_id: String,
    ) -> Result<()> {
        let listener = TcpListener::bind(bind_address).await?;
        println!("🌐 TCP server listening on {} (system: {})", bind_address, system_id);
        
        loop {
            let (socket, addr) = listener.accept().await?;
            let log_store = Arc::clone(&log_store);
            let metrics = Arc::clone(&metrics);
            let name = name.clone();
            let system_id = system_id.clone();
            
            tokio::spawn(async move {
                if let Err(e) = Self::handle_tcp_connection(log_store, metrics, socket, addr, name, system_id).await {
                    eprintln!("❌ TCP connection error: {}", e);
                }
            });
        }
    }

    /// Handle TCP connection
    async fn handle_tcp_connection(
        log_store: Arc<RwLock<LogStore>>,
        metrics: Arc<Mutex<AggregationMetrics>>,
        mut socket: tokio::net::TcpStream,
        addr: SocketAddr,
        name: String,
        system_id: String,
    ) -> Result<()> {
        use tokio::io::{AsyncBufReadExt, BufReader};
        
        println!("🔗 New TCP connection from {}", addr);
        let reader = BufReader::new(&mut socket);
        let mut lines = reader.lines();
        
        while let Some(line) = lines.next_line().await? {
            if let Some(entry) = Self::parse_log_line(&line) {
                let enriched_entry = EnrichedLogEntry {
                    log_entry: entry,
                    source_system: SystemInfo {
                        system_id: system_id.clone(),
                        name: name.clone(),
                        source_type: "tcp".to_string(),
                        location: addr.to_string(),
                        metadata: HashMap::new(),
                    },
                    ingestion_time: Utc::now(),
                    tags: Vec::new(),
                    correlation_score: 0.0,
                };
                
                Self::ingest_entry(&log_store, &metrics, enriched_entry).await?;
            }
        }
        
        println!("🔌 TCP connection closed: {}", addr);
        Ok(())
    }

    /// Run UDP server for syslog-style logs
    async fn run_udp_server(
        log_store: Arc<RwLock<LogStore>>,
        metrics: Arc<Mutex<AggregationMetrics>>,
        bind_address: SocketAddr,
        name: String,
        system_id: String,
    ) -> Result<()> {
        let socket = UdpSocket::bind(bind_address).await?;
        println!("📡 UDP server listening on {} (system: {})", bind_address, system_id);
        
        let mut buffer = [0; 65535];
        
        loop {
            let (len, addr) = socket.recv_from(&mut buffer).await?;
            let message = String::from_utf8_lossy(&buffer[..len]);
            
            if let Some(entry) = Self::parse_log_line(&message) {
                let enriched_entry = EnrichedLogEntry {
                    log_entry: entry,
                    source_system: SystemInfo {
                        system_id: system_id.clone(),
                        name: name.clone(),
                        source_type: "udp".to_string(),
                        location: addr.to_string(),
                        metadata: HashMap::new(),
                    },
                    ingestion_time: Utc::now(),
                    tags: Vec::new(),
                    correlation_score: 0.0,
                };
                
                Self::ingest_entry(&log_store, &metrics, enriched_entry).await?;
            }
        }
    }

    /// Run HTTP endpoint for REST API submission
    async fn run_http_endpoint(
        log_store: Arc<RwLock<LogStore>>,
        metrics: Arc<Mutex<AggregationMetrics>>,
        bind_address: SocketAddr,
        path: String,
        name: String,
        system_id: String,
    ) -> Result<()> {
        use warp::Filter;
        
        println!("🌍 HTTP endpoint listening on {}{} (system: {})", bind_address, path, system_id);
        
        let log_store = warp::any().map(move || Arc::clone(&log_store));
        let metrics = warp::any().map(move || Arc::clone(&metrics));
        let name_filter = warp::any().map(move || name.clone());
        let system_id_filter = warp::any().map(move || system_id.clone());
        
        // Use a static path for now
        let logs_route = warp::path("logs")
            .and(warp::post())
            .and(warp::body::json())
            .and(log_store)
            .and(metrics)
            .and(name_filter)
            .and(system_id_filter)
            .and_then(Self::handle_http_log_submission);
        
        warp::serve(logs_route)
            .run(bind_address)
            .await;
            
        Ok(())
    }

    /// Handle HTTP log submission
    async fn handle_http_log_submission(
        entries: Vec<serde_json::Value>,
        log_store: Arc<RwLock<LogStore>>,
        metrics: Arc<Mutex<AggregationMetrics>>,
        name: String,
        system_id: String,
    ) -> Result<impl warp::Reply, warp::Rejection> {
        let mut processed = 0;
        
        for entry_json in entries {
            if let Ok(entry) = serde_json::from_value::<LogEntry>(entry_json) {
                let enriched_entry = EnrichedLogEntry {
                    log_entry: entry,
                    source_system: SystemInfo {
                        system_id: system_id.clone(),
                        name: name.clone(),
                        source_type: "http".to_string(),
                        location: "api".to_string(),
                        metadata: HashMap::new(),
                    },
                    ingestion_time: Utc::now(),
                    tags: Vec::new(),
                    correlation_score: 0.0,
                };
                
                if Self::ingest_entry(&log_store, &metrics, enriched_entry).await.is_ok() {
                    processed += 1;
                }
            }
        }
        
        Ok(warp::reply::json(&serde_json::json!({
            "status": "success",
            "processed": processed
        })))
    }

    /// Poll HTTP source for logs
    async fn poll_http_source(
        log_store: Arc<RwLock<LogStore>>,
        metrics: Arc<Mutex<AggregationMetrics>>,
        url: String,
        interval_seconds: u64,
        name: String,
        system_id: String,
        headers: HashMap<String, String>,
    ) -> Result<()> {
        let client = Client::new();
        let mut interval = interval(std::time::Duration::from_secs(interval_seconds));
        
        println!("🔄 Polling HTTP source: {} every {}s (system: {})", url, interval_seconds, system_id);
        
        loop {
            interval.tick().await;
            
            let mut request = client.get(&url);
            for (key, value) in &headers {
                request = request.header(key, value);
            }
            
            match request.send().await {
                Ok(response) => {
                    if let Ok(text) = response.text().await {
                        // Parse response as log entries (format depends on API)
                        for line in text.lines() {
                            if let Some(entry) = Self::parse_log_line(line) {
                                let enriched_entry = EnrichedLogEntry {
                                    log_entry: entry,
                                    source_system: SystemInfo {
                                        system_id: system_id.clone(),
                                        name: name.clone(),
                                        source_type: "http_poll".to_string(),
                                        location: url.clone(),
                                        metadata: HashMap::new(),
                                    },
                                    ingestion_time: Utc::now(),
                                    tags: Vec::new(),
                                    correlation_score: 0.0,
                                };
                                
                                let _ = Self::ingest_entry(&log_store, &metrics, enriched_entry).await;
                            }
                        }
                    }
                },
                Err(e) => {
                    eprintln!("❌ HTTP polling error for {}: {}", url, e);
                }
            }
        }
    }

    /// Parse log line using turbo parser
    fn parse_log_line(line: &str) -> Option<LogEntry> {
        // Use the turbo processing function directly
        let parser = crate::turbo::TurboParser::new();
        parser.parse_line_turbo(line.as_bytes())
    }

    /// Ingest enriched log entry
    async fn ingest_entry(
        log_store: &Arc<RwLock<LogStore>>,
        metrics: &Arc<Mutex<AggregationMetrics>>,
        entry: EnrichedLogEntry,
    ) -> Result<()> {
        // Add to log store
        {
            let mut store = log_store.write().await;
            store.add_entry(entry.clone());
        }
        
        // Update metrics
        {
            let mut m = metrics.lock().unwrap();
            m.total_entries += 1;
            *m.entries_by_system.entry(entry.source_system.system_id).or_insert(0) += 1;
            m.last_processed = Some(Utc::now());
        }
        
        Ok(())
    }

    /// Start correlation processor
    async fn start_correlation_processor(&self) -> Result<tokio::task::JoinHandle<()>> {
        let log_store = Arc::clone(&self.log_store);
        let correlation_engine = Arc::clone(&self.correlation_engine);
        let config = self.config.clone();
        
        let handle = tokio::spawn(async move {
            let mut interval = interval(std::time::Duration::from_secs(config.correlation_window.num_seconds() as u64));
            
            loop {
                interval.tick().await;
                
                // Process correlation in batches
                let entries = {
                    let store = log_store.read().await;
                    store.get_recent_entries(config.correlation_window)
                };
                
                if !entries.is_empty() {
                    let engine = correlation_engine.lock().unwrap();
                    let log_entries: Vec<LogEntry> = entries.into_iter().map(|e| e.log_entry).collect();
                    let _threads = engine.correlate_entries(log_entries);
                    // Process correlation results here
                }
            }
        });
        
        Ok(handle)
    }

    /// Start metrics collector
    async fn start_metrics_collector(&self) -> Result<tokio::task::JoinHandle<()>> {
        let metrics = Arc::clone(&self.metrics);
        
        let handle = tokio::spawn(async move {
            let mut interval = interval(std::time::Duration::from_secs(60));
            
            loop {
                interval.tick().await;
                
                let stats = {
                    let m = metrics.lock().unwrap();
                    m.clone()
                };
                
                println!("📊 Aggregation Stats: {} total entries, {} systems, {:.1} entries/min",
                    stats.total_entries,
                    stats.entries_by_system.len(),
                    stats.processing_rate * 60.0
                );
            }
        });
        
        Ok(handle)
    }

    /// Start maintenance tasks
    async fn start_maintenance_tasks(&self) -> Result<tokio::task::JoinHandle<()>> {
        let log_store = Arc::clone(&self.log_store);
        let config = self.config.clone();
        
        let handle = tokio::spawn(async move {
            let mut interval = interval(std::time::Duration::from_secs(config.flush_interval_seconds));
            
            loop {
                interval.tick().await;
                
                // Cleanup old entries
                {
                    let mut store = log_store.write().await;
                    store.cleanup_old_entries(config.max_retention);
                }
                
                // Flush to disk if needed
                // Implementation would depend on storage backend
            }
        });
        
        Ok(handle)
    }

    /// Get cross-system correlations
    pub async fn get_cross_system_correlations(&self) -> Result<Vec<CrossSystemCorrelation>> {
        let store = self.log_store.read().await;
        Ok(store.analyze_cross_system_correlations())
    }

    /// Get aggregation metrics
    pub fn get_metrics(&self) -> AggregationMetrics {
        self.metrics.lock().unwrap().clone()
    }
}

impl LogStore {
    fn new() -> Self {
        Self {
            partitions: HashMap::new(),
            indexes: LogIndexes::new(),
            total_entries: 0,
            memory_usage: 0,
        }
    }

    fn add_entry(&mut self, entry: EnrichedLogEntry) {
        let partition_key = entry.ingestion_time.date_naive().and_hms_opt(entry.ingestion_time.hour(), 0, 0)
            .unwrap()
            .and_utc();
        
        // Add to partition
        self.partitions
            .entry(partition_key)
            .or_insert_with(Vec::new)
            .push(entry.clone());
        
        // Update indexes
        self.indexes.update_indexes(&entry);
        
        self.total_entries += 1;
        self.memory_usage += std::mem::size_of_val(&entry);
    }

    fn get_recent_entries(&self, window: Duration) -> Vec<EnrichedLogEntry> {
        let cutoff = Utc::now() - window;
        let mut entries = Vec::new();
        
        for (timestamp, partition_entries) in &self.partitions {
            if *timestamp >= cutoff {
                entries.extend(partition_entries.iter().cloned());
            }
        }
        
        entries.sort_by_key(|e| e.ingestion_time);
        entries
    }

    fn cleanup_old_entries(&mut self, max_retention: Duration) {
        let cutoff = Utc::now() - max_retention;
        
        self.partitions.retain(|timestamp, _| *timestamp >= cutoff);
        
        // Rebuild indexes after cleanup
        self.indexes = LogIndexes::new();
        for entries in self.partitions.values() {
            for entry in entries {
                self.indexes.update_indexes(entry);
            }
        }
        
        // Recalculate metrics
        self.total_entries = self.partitions.values().map(|v| v.len()).sum();
        self.memory_usage = self.partitions.values()
            .map(|v| v.len() * std::mem::size_of::<EnrichedLogEntry>())
            .sum();
    }

    fn analyze_cross_system_correlations(&self) -> Vec<CrossSystemCorrelation> {
        let mut correlations = Vec::new();
        
        // Group entries by correlation IDs that span multiple systems
        let mut correlation_groups: HashMap<String, Vec<&EnrichedLogEntry>> = HashMap::new();
        
        for entries in self.partitions.values() {
            for entry in entries {
                // Check for correlation IDs in the log entry
                if let Some(req_id) = &entry.log_entry.request_id {
                    correlation_groups.entry(req_id.clone()).or_insert_with(Vec::new).push(entry);
                }
                if let Some(trace_id) = &entry.log_entry.trace_id {
                    correlation_groups.entry(trace_id.clone()).or_insert_with(Vec::new).push(entry);
                }
                for (_, correlation_id) in &entry.log_entry.correlation_ids {
                    correlation_groups.entry(correlation_id.clone()).or_insert_with(Vec::new).push(entry);
                }
            }
        }
        
        // Analyze groups that span multiple systems
        for (correlation_id, entries) in correlation_groups {
            let systems: std::collections::HashSet<String> = entries.iter()
                .map(|e| e.source_system.system_id.clone())
                .collect();
            
            if systems.len() > 1 {
                // This correlation spans multiple systems
                let mut system_entries: HashMap<String, Vec<&EnrichedLogEntry>> = HashMap::new();
                for entry in &entries {
                    system_entries.entry(entry.source_system.system_id.clone())
                        .or_insert_with(Vec::new)
                        .push(entry);
                }
                
                let first_time = entries.iter().filter_map(|e| e.log_entry.timestamp).min();
                let last_time = entries.iter().filter_map(|e| e.log_entry.timestamp).max();
                
                let total_duration = if let (Some(first), Some(last)) = (first_time, last_time) {
                    last.signed_duration_since(first)
                } else {
                    Duration::seconds(0)
                };
                
                let correlation = CrossSystemCorrelation {
                    correlation_id: correlation_id.clone(),
                    systems: systems.into_iter().collect(),
                    total_duration,
                    total_entries: entries.len(),
                    performance_metrics: CrossSystemMetrics {
                        inter_system_latencies: HashMap::new(),
                        system_processing_times: HashMap::new(),
                        network_delays: Vec::new(),
                        end_to_end_latency: total_duration.num_milliseconds() as f64,
                    },
                    issues: Vec::new(), // Would analyze for cross-system issues
                };
                
                correlations.push(correlation);
            }
        }
        
        correlations
    }
}

impl LogIndexes {
    fn new() -> Self {
        Self {
            correlation_index: HashMap::new(),
            system_index: HashMap::new(),
            level_index: HashMap::new(),
            message_index: HashMap::new(),
        }
    }

    fn update_indexes(&mut self, entry: &EnrichedLogEntry) {
        let timestamp = entry.ingestion_time;
        
        // Index by correlation IDs
        if let Some(req_id) = &entry.log_entry.request_id {
            self.correlation_index.entry(req_id.clone()).or_insert_with(Vec::new).push(timestamp);
        }
        if let Some(trace_id) = &entry.log_entry.trace_id {
            self.correlation_index.entry(trace_id.clone()).or_insert_with(Vec::new).push(timestamp);
        }
        
        // Index by system
        self.system_index.entry(entry.source_system.system_id.clone())
            .or_insert_with(Vec::new)
            .push(timestamp);
        
        // Index by level
        if let Some(level) = &entry.log_entry.level {
            self.level_index.entry(level.clone()).or_insert_with(Vec::new).push(timestamp);
        }
        
        // Simple message indexing (keywords)
        for word in entry.log_entry.message.split_whitespace() {
            if word.len() > 3 {
                self.message_index.entry(word.to_lowercase())
                    .or_insert_with(Vec::new)
                    .push(timestamp);
            }
        }
    }
}

impl AggregationMetrics {
    fn new() -> Self {
        Self {
            total_entries: 0,
            entries_by_system: HashMap::new(),
            processing_rate: 0.0,
            cross_correlations: 0,
            memory_usage: 0,
            last_processed: None,
            error_counts: HashMap::new(),
        }
    }
}

/// Create default distributed aggregation configuration
pub fn create_default_distributed_config() -> AggregationConfig {
    AggregationConfig {
        max_memory_entries: 100_000,
        correlation_window: Duration::minutes(5),
        batch_size: 1000,
        flush_interval_seconds: 300, // 5 minutes
        cross_system_correlation: true,
        max_retention: Duration::hours(24),
        enable_compression: true,
    }
}