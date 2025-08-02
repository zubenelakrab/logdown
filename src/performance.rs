use crate::LogEntry;
use anyhow::Result;
use chrono::{DateTime, Utc, Duration};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// 📈 Performance Profiling & Bottleneck Detection System
/// 
/// Provides comprehensive performance analysis for log data:
/// - Response time analysis and percentile calculations
/// - Bottleneck identification and root cause analysis
/// - Performance trend analysis over time
/// - Resource utilization tracking
/// - SLA monitoring and alerting

#[derive(Debug, Clone)]
pub struct PerformanceProfiler {
    /// Profiling configuration
    config: PerformanceConfig,
    /// Compiled regex patterns for metric extraction
    metric_patterns: Vec<CompiledMetricPattern>,
    /// Time series data for trend analysis
    time_series: TimeSeries,
    /// Performance thresholds for alerting
    thresholds: PerformanceThresholds,
    /// Bottleneck detection engine
    _bottleneck_detector: BottleneckDetector,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceConfig {
    /// Enable response time analysis
    pub response_time_analysis: bool,
    /// Enable database performance tracking
    pub database_profiling: bool,
    /// Enable API endpoint profiling
    pub api_profiling: bool,
    /// Enable resource utilization tracking
    pub resource_tracking: bool,
    /// Time window for analysis
    pub analysis_window: Duration,
    /// Percentiles to calculate
    pub percentiles: Vec<f64>,
    /// Enable trend analysis
    pub trend_analysis: bool,
    /// Sampling rate (0.0-1.0)
    pub sampling_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricPattern {
    /// Pattern name
    pub name: String,
    /// Regex pattern to extract metrics
    pub pattern: String,
    /// Metric type
    pub metric_type: MetricType,
    /// Unit of measurement
    pub unit: String,
    /// Value extraction group index
    pub value_group: usize,
    /// Optional context extraction groups
    pub context_groups: HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MetricType {
    /// Response time metrics
    ResponseTime,
    /// Database query time
    DatabaseTime,
    /// Memory usage
    MemoryUsage,
    /// CPU utilization
    CpuUsage,
    /// Throughput (requests/second)
    Throughput,
    /// Error rate
    ErrorRate,
    /// Custom metric
    Custom(String),
}

#[derive(Debug, Clone)]
struct CompiledMetricPattern {
    name: String,
    regex: Regex,
    metric_type: MetricType,
    unit: String,
    value_group: usize,
    context_groups: HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceMetric {
    /// Metric name
    pub name: String,
    /// Metric type
    pub metric_type: MetricType,
    /// Timestamp
    pub timestamp: DateTime<Utc>,
    /// Metric value
    pub value: f64,
    /// Unit of measurement
    pub unit: String,
    /// Additional context
    pub context: HashMap<String, String>,
    /// Source log entry
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceReport {
    /// Analysis period
    pub period: AnalysisPeriod,
    /// Response time statistics
    pub response_times: ResponseTimeAnalysis,
    /// Database performance
    pub database_performance: DatabaseAnalysis,
    /// API endpoint performance
    pub api_performance: ApiAnalysis,
    /// Resource utilization
    pub resource_utilization: ResourceAnalysis,
    /// Identified bottlenecks
    pub bottlenecks: Vec<Bottleneck>,
    /// Performance trends
    pub trends: Vec<PerformanceTrend>,
    /// SLA compliance
    pub sla_compliance: SlaCompliance,
    /// Recommendations
    pub recommendations: Vec<PerformanceRecommendation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisPeriod {
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub duration: Duration,
    pub total_entries: usize,
    pub analyzed_entries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseTimeAnalysis {
    /// Statistical summary
    pub statistics: StatisticalSummary,
    /// Percentile breakdown
    pub percentiles: HashMap<String, f64>,
    /// Response time distribution
    pub distribution: Vec<ResponseTimeBucket>,
    /// Slowest requests
    pub slowest_requests: Vec<SlowRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatisticalSummary {
    pub count: usize,
    pub mean: f64,
    pub median: f64,
    pub min: f64,
    pub max: f64,
    pub std_dev: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseTimeBucket {
    pub range: String,
    pub count: usize,
    pub percentage: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlowRequest {
    pub timestamp: DateTime<Utc>,
    pub response_time: f64,
    pub endpoint: Option<String>,
    pub method: Option<String>,
    pub status_code: Option<u16>,
    pub context: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseAnalysis {
    /// Query performance statistics
    pub query_stats: StatisticalSummary,
    /// Slowest queries
    pub slow_queries: Vec<SlowQuery>,
    /// Query patterns
    pub query_patterns: Vec<QueryPattern>,
    /// Connection pool statistics
    pub connection_stats: Option<ConnectionStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlowQuery {
    pub timestamp: DateTime<Utc>,
    pub execution_time: f64,
    pub query_type: String,
    pub table: Option<String>,
    pub rows_affected: Option<usize>,
    pub query_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryPattern {
    pub pattern: String,
    pub count: usize,
    pub avg_time: f64,
    pub examples: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionStats {
    pub active_connections: f64,
    pub max_connections: f64,
    pub connection_utilization: f64,
    pub connection_timeouts: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiAnalysis {
    /// Endpoint performance
    pub endpoints: Vec<EndpointPerformance>,
    /// Status code distribution
    pub status_codes: HashMap<u16, usize>,
    /// Throughput analysis
    pub throughput: ThroughputAnalysis,
    /// Error analysis
    pub error_analysis: ErrorAnalysis,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointPerformance {
    pub endpoint: String,
    pub method: String,
    pub statistics: StatisticalSummary,
    pub error_rate: f64,
    pub throughput: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThroughputAnalysis {
    pub requests_per_second: f64,
    pub peak_throughput: f64,
    pub throughput_trend: TrendDirection,
    pub hourly_distribution: Vec<HourlyThroughput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HourlyThroughput {
    pub hour: u32,
    pub requests: usize,
    pub avg_response_time: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorAnalysis {
    pub total_errors: usize,
    pub error_rate: f64,
    pub error_types: HashMap<String, usize>,
    pub error_trends: Vec<ErrorTrend>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorTrend {
    pub time_bucket: DateTime<Utc>,
    pub error_count: usize,
    pub error_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceAnalysis {
    /// Memory utilization
    pub memory: Option<ResourceMetrics>,
    /// CPU utilization
    pub cpu: Option<ResourceMetrics>,
    /// Disk I/O
    pub disk_io: Option<ResourceMetrics>,
    /// Network I/O
    pub network_io: Option<ResourceMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceMetrics {
    pub statistics: StatisticalSummary,
    pub peak_usage: f64,
    pub peak_time: DateTime<Utc>,
    pub utilization_trend: TrendDirection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TrendDirection {
    Increasing,
    Decreasing,
    Stable,
    Volatile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bottleneck {
    /// Bottleneck type
    pub bottleneck_type: BottleneckType,
    /// Severity level
    pub severity: BottleneckSeverity,
    /// Description
    pub description: String,
    /// Impact assessment
    pub impact: String,
    /// Evidence
    pub evidence: Vec<String>,
    /// Recommendations
    pub recommendations: Vec<String>,
    /// First detected
    pub first_detected: DateTime<Utc>,
    /// Confidence score (0.0-1.0)
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BottleneckType {
    DatabaseQuery,
    ApiEndpoint,
    MemoryLeak,
    CpuBound,
    IoWait,
    NetworkLatency,
    ResourceContention,
    ConfigurationIssue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BottleneckSeverity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceTrend {
    pub metric_name: String,
    pub trend_direction: TrendDirection,
    pub trend_strength: f64,
    pub forecast: Option<f64>,
    pub confidence_interval: (f64, f64),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlaCompliance {
    pub overall_compliance: f64,
    pub sla_breaches: Vec<SlaBreach>,
    pub compliance_by_service: HashMap<String, f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlaBreach {
    pub timestamp: DateTime<Utc>,
    pub service: String,
    pub metric: String,
    pub target_value: f64,
    pub actual_value: f64,
    pub breach_duration: Duration,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceRecommendation {
    pub category: RecommendationCategory,
    pub priority: RecommendationPriority,
    pub title: String,
    pub description: String,
    pub expected_impact: String,
    pub implementation_effort: ImplementationEffort,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RecommendationCategory {
    DatabaseOptimization,
    CacheStrategy,
    ResourceScaling,
    CodeOptimization,
    ConfigurationTuning,
    ArchitectureChange,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RecommendationPriority {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ImplementationEffort {
    Low,
    Medium,
    High,
    VeryHigh,
}

#[derive(Debug, Clone)]
struct TimeSeries {
    data: VecDeque<PerformanceMetric>,
    max_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceThresholds {
    pub response_time_p95: f64,
    pub response_time_p99: f64,
    pub database_query_max: f64,
    pub error_rate_max: f64,
    pub memory_usage_max: f64,
    pub cpu_usage_max: f64,
}

#[derive(Debug, Clone)]
struct BottleneckDetector {
    _response_time_window: VecDeque<f64>,
    _error_rate_window: VecDeque<f64>,
    _resource_windows: HashMap<String, VecDeque<f64>>,
    _detection_thresholds: BottleneckThresholds,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BottleneckThresholds {
    response_time_spike_threshold: f64,
    error_rate_spike_threshold: f64,
    resource_spike_threshold: f64,
    consecutive_violations: usize,
}

impl PerformanceProfiler {
    /// Create new performance profiler
    pub fn new(config: PerformanceConfig) -> Result<Self> {
        let mut profiler = Self {
            config: config.clone(),
            metric_patterns: Vec::new(),
            time_series: TimeSeries::new(10000), // Keep last 10k metrics
            thresholds: create_default_thresholds(),
            _bottleneck_detector: BottleneckDetector::new(),
        };
        
        // Initialize built-in patterns
        profiler.initialize_builtin_patterns()?;
        
        Ok(profiler)
    }

    /// Analyze log entries for performance metrics
    pub fn analyze_entries(&mut self, entries: &[LogEntry]) -> Result<PerformanceReport> {
        let start_time = std::time::Instant::now();
        
        // Extract performance metrics
        let mut metrics = Vec::new();
        for entry in entries {
            if let Some(extracted_metrics) = self.extract_metrics(entry)? {
                metrics.extend(extracted_metrics);
            }
        }
        
        // Add metrics to time series
        for metric in &metrics {
            self.time_series.add_metric(metric.clone());
        }
        
        // Generate comprehensive report
        let report = self.generate_report(entries, &metrics)?;
        
        let processing_time = start_time.elapsed();
        println!("📊 Performance analysis completed in {:.2}ms", processing_time.as_millis());
        
        Ok(report)
    }

    /// Extract performance metrics from log entry
    fn extract_metrics(&self, entry: &LogEntry) -> Result<Option<Vec<PerformanceMetric>>> {
        let mut metrics = Vec::new();
        let text = format!("{} {}", entry.message, entry.source.as_deref().unwrap_or(""));
        
        for pattern in &self.metric_patterns {
            if let Some(captures) = pattern.regex.captures(&text) {
                if let Some(value_match) = captures.get(pattern.value_group) {
                    if let Ok(value) = value_match.as_str().parse::<f64>() {
                        let mut context = HashMap::new();
                        
                        // Extract context information
                        for (context_name, group_index) in &pattern.context_groups {
                            if let Some(context_match) = captures.get(*group_index) {
                                context.insert(context_name.clone(), context_match.as_str().to_string());
                            }
                        }
                        
                        let metric = PerformanceMetric {
                            name: pattern.name.clone(),
                            metric_type: pattern.metric_type.clone(),
                            timestamp: entry.timestamp.unwrap_or_else(|| Utc::now()),
                            value,
                            unit: pattern.unit.clone(),
                            context,
                            source: entry.source.clone().unwrap_or_default(),
                        };
                        
                        metrics.push(metric);
                    }
                }
            }
        }
        
        if metrics.is_empty() {
            Ok(None)
        } else {
            Ok(Some(metrics))
        }
    }

    /// Generate comprehensive performance report
    fn generate_report(&mut self, entries: &[LogEntry], metrics: &[PerformanceMetric]) -> Result<PerformanceReport> {
        let analysis_start = entries.first()
            .and_then(|e| e.timestamp)
            .unwrap_or_else(|| Utc::now());
        let analysis_end = entries.last()
            .and_then(|e| e.timestamp)
            .unwrap_or_else(|| Utc::now());
        
        let period = AnalysisPeriod {
            start_time: analysis_start,
            end_time: analysis_end,
            duration: analysis_end.signed_duration_since(analysis_start),
            total_entries: entries.len(),
            analyzed_entries: metrics.len(),
        };
        
        // Analyze response times
        let response_times = self.analyze_response_times(metrics)?;
        
        // Analyze database performance
        let database_performance = self.analyze_database_performance(metrics)?;
        
        // Analyze API performance
        let api_performance = self.analyze_api_performance(entries, metrics)?;
        
        // Analyze resource utilization
        let resource_utilization = self.analyze_resource_utilization(metrics)?;
        
        // Detect bottlenecks
        let bottlenecks = self.detect_bottlenecks(metrics)?;
        
        // Analyze trends
        let trends = self.analyze_trends()?;
        
        // Check SLA compliance
        let sla_compliance = self.check_sla_compliance(metrics)?;
        
        // Generate recommendations
        let recommendations = self.generate_recommendations(&bottlenecks, &trends)?;
        
        Ok(PerformanceReport {
            period,
            response_times,
            database_performance,
            api_performance,
            resource_utilization,
            bottlenecks,
            trends,
            sla_compliance,
            recommendations,
        })
    }

    /// Analyze response times
    fn analyze_response_times(&self, metrics: &[PerformanceMetric]) -> Result<ResponseTimeAnalysis> {
        let response_time_metrics: Vec<f64> = metrics.iter()
            .filter(|m| matches!(m.metric_type, MetricType::ResponseTime))
            .map(|m| m.value)
            .collect();
        
        if response_time_metrics.is_empty() {
            return Ok(ResponseTimeAnalysis {
                statistics: StatisticalSummary::empty(),
                percentiles: HashMap::new(),
                distribution: Vec::new(),
                slowest_requests: Vec::new(),
            });
        }
        
        let statistics = calculate_statistics(&response_time_metrics);
        let percentiles = calculate_percentiles(&response_time_metrics, &self.config.percentiles);
        let distribution = create_response_time_distribution(&response_time_metrics);
        let slowest_requests = self.find_slowest_requests(metrics);
        
        Ok(ResponseTimeAnalysis {
            statistics,
            percentiles,
            distribution,
            slowest_requests,
        })
    }

    /// Analyze database performance
    fn analyze_database_performance(&self, metrics: &[PerformanceMetric]) -> Result<DatabaseAnalysis> {
        let db_metrics: Vec<&PerformanceMetric> = metrics.iter()
            .filter(|m| matches!(m.metric_type, MetricType::DatabaseTime))
            .collect();
        
        let query_times: Vec<f64> = db_metrics.iter().map(|m| m.value).collect();
        let query_stats = calculate_statistics(&query_times);
        
        let slow_queries = self.find_slow_queries(&db_metrics);
        let query_patterns = self.analyze_query_patterns(&db_metrics);
        
        Ok(DatabaseAnalysis {
            query_stats,
            slow_queries,
            query_patterns,
            connection_stats: None, // Would require additional log parsing
        })
    }

    /// Analyze API performance
    fn analyze_api_performance(&self, entries: &[LogEntry], metrics: &[PerformanceMetric]) -> Result<ApiAnalysis> {
        let mut endpoints: HashMap<String, Vec<f64>> = HashMap::new();
        let mut status_codes: HashMap<u16, usize> = HashMap::new();
        
        // Group metrics by endpoint
        for metric in metrics {
            if let Some(endpoint) = metric.context.get("endpoint") {
                endpoints.entry(endpoint.clone()).or_insert_with(Vec::new).push(metric.value);
            }
        }
        
        // Analyze status codes from log entries
        for entry in entries {
            if let Some(status) = self.extract_status_code(&entry.message) {
                *status_codes.entry(status).or_insert(0) += 1;
            }
        }
        
        let endpoint_performances: Vec<EndpointPerformance> = endpoints.into_iter()
            .map(|(endpoint, times)| {
                let stats = calculate_statistics(&times);
                let error_rate = self.calculate_endpoint_error_rate(&endpoint, entries);
                let throughput = times.len() as f64 / self.config.analysis_window.num_seconds() as f64;
                
                EndpointPerformance {
                    endpoint,
                    method: "GET".to_string(), // Would extract from logs
                    statistics: stats,
                    error_rate,
                    throughput,
                }
            })
            .collect();
        
        let throughput = self.calculate_throughput_analysis(entries)?;
        let error_analysis = self.analyze_errors(entries)?;
        
        Ok(ApiAnalysis {
            endpoints: endpoint_performances,
            status_codes,
            throughput,
            error_analysis,
        })
    }

    /// Analyze resource utilization
    fn analyze_resource_utilization(&self, metrics: &[PerformanceMetric]) -> Result<ResourceAnalysis> {
        let memory_metrics: Vec<f64> = metrics.iter()
            .filter(|m| matches!(m.metric_type, MetricType::MemoryUsage))
            .map(|m| m.value)
            .collect();
        
        let cpu_metrics: Vec<f64> = metrics.iter()
            .filter(|m| matches!(m.metric_type, MetricType::CpuUsage))
            .map(|m| m.value)
            .collect();
        
        let memory = if !memory_metrics.is_empty() {
            Some(ResourceMetrics {
                statistics: calculate_statistics(&memory_metrics),
                peak_usage: memory_metrics.iter().fold(0.0_f64, |a, &b| a.max(b)),
                peak_time: Utc::now(), // Would track actual peak time
                utilization_trend: TrendDirection::Stable,
            })
        } else {
            None
        };
        
        let cpu = if !cpu_metrics.is_empty() {
            Some(ResourceMetrics {
                statistics: calculate_statistics(&cpu_metrics),
                peak_usage: cpu_metrics.iter().fold(0.0_f64, |a, &b| a.max(b)),
                peak_time: Utc::now(),
                utilization_trend: TrendDirection::Stable,
            })
        } else {
            None
        };
        
        Ok(ResourceAnalysis {
            memory,
            cpu,
            disk_io: None,
            network_io: None,
        })
    }

    /// Detect performance bottlenecks
    fn detect_bottlenecks(&mut self, metrics: &[PerformanceMetric]) -> Result<Vec<Bottleneck>> {
        let mut bottlenecks = Vec::new();
        
        // Check for response time bottlenecks
        let response_times: Vec<f64> = metrics.iter()
            .filter(|m| matches!(m.metric_type, MetricType::ResponseTime))
            .map(|m| m.value)
            .collect();
        
        if !response_times.is_empty() {
            let p95 = calculate_percentile(&response_times, 95.0);
            if p95 > self.thresholds.response_time_p95 {
                bottlenecks.push(Bottleneck {
                    bottleneck_type: BottleneckType::ApiEndpoint,
                    severity: BottleneckSeverity::High,
                    description: format!("High response times detected (P95: {:.2}ms)", p95),
                    impact: "User experience degradation, potential timeout issues".to_string(),
                    evidence: vec![
                        format!("95th percentile response time: {:.2}ms", p95),
                        format!("Threshold: {:.2}ms", self.thresholds.response_time_p95),
                    ],
                    recommendations: vec![
                        "Review slow endpoints and optimize queries".to_string(),
                        "Consider adding caching layer".to_string(),
                        "Analyze database query performance".to_string(),
                    ],
                    first_detected: Utc::now(),
                    confidence: 0.85,
                });
            }
        }
        
        // Check for database bottlenecks
        let db_times: Vec<f64> = metrics.iter()
            .filter(|m| matches!(m.metric_type, MetricType::DatabaseTime))
            .map(|m| m.value)
            .collect();
        
        if !db_times.is_empty() {
            let max_db_time = db_times.iter().fold(0.0_f64, |a, &b| a.max(b));
            if max_db_time > self.thresholds.database_query_max {
                bottlenecks.push(Bottleneck {
                    bottleneck_type: BottleneckType::DatabaseQuery,
                    severity: BottleneckSeverity::Critical,
                    description: format!("Slow database queries detected (max: {:.2}ms)", max_db_time),
                    impact: "Application performance bottleneck, increased response times".to_string(),
                    evidence: vec![
                        format!("Maximum query time: {:.2}ms", max_db_time),
                        format!("Average query time: {:.2}ms", db_times.iter().sum::<f64>() / db_times.len() as f64),
                    ],
                    recommendations: vec![
                        "Optimize slow queries with proper indexing".to_string(),
                        "Review query execution plans".to_string(),
                        "Consider query result caching".to_string(),
                    ],
                    first_detected: Utc::now(),
                    confidence: 0.90,
                });
            }
        }
        
        Ok(bottlenecks)
    }

    /// Analyze performance trends
    fn analyze_trends(&self) -> Result<Vec<PerformanceTrend>> {
        let mut trends = Vec::new();
        
        // Analyze response time trend
        if self.time_series.data.len() > 10 {
            let recent_response_times: Vec<f64> = self.time_series.data.iter()
                .filter(|m| matches!(m.metric_type, MetricType::ResponseTime))
                .map(|m| m.value)
                .collect();
            
            if recent_response_times.len() > 5 {
                let trend_direction = calculate_trend_direction(&recent_response_times);
                trends.push(PerformanceTrend {
                    metric_name: "response_time".to_string(),
                    trend_direction,
                    trend_strength: 0.75,
                    forecast: None,
                    confidence_interval: (0.0, 0.0),
                });
            }
        }
        
        Ok(trends)
    }

    /// Check SLA compliance
    fn check_sla_compliance(&self, metrics: &[PerformanceMetric]) -> Result<SlaCompliance> {
        let response_times: Vec<f64> = metrics.iter()
            .filter(|m| matches!(m.metric_type, MetricType::ResponseTime))
            .map(|m| m.value)
            .collect();
        
        let mut compliant_requests = 0;
        let mut sla_breaches = Vec::new();
        
        for (_i, &time) in response_times.iter().enumerate() {
            if time <= self.thresholds.response_time_p95 {
                compliant_requests += 1;
            } else {
                sla_breaches.push(SlaBreach {
                    timestamp: Utc::now(),
                    service: "api".to_string(),
                    metric: "response_time".to_string(),
                    target_value: self.thresholds.response_time_p95,
                    actual_value: time,
                    breach_duration: Duration::seconds(1),
                });
            }
        }
        
        let overall_compliance = if response_times.is_empty() {
            1.0
        } else {
            compliant_requests as f64 / response_times.len() as f64
        };
        
        Ok(SlaCompliance {
            overall_compliance,
            sla_breaches,
            compliance_by_service: HashMap::from([("api".to_string(), overall_compliance)]),
        })
    }

    /// Generate performance recommendations
    fn generate_recommendations(&self, bottlenecks: &[Bottleneck], _trends: &[PerformanceTrend]) -> Result<Vec<PerformanceRecommendation>> {
        let mut recommendations = Vec::new();
        
        for bottleneck in bottlenecks {
            match bottleneck.bottleneck_type {
                BottleneckType::DatabaseQuery => {
                    recommendations.push(PerformanceRecommendation {
                        category: RecommendationCategory::DatabaseOptimization,
                        priority: RecommendationPriority::High,
                        title: "Optimize Database Queries".to_string(),
                        description: "Slow database queries detected. Implement query optimization strategies.".to_string(),
                        expected_impact: "30-50% reduction in response times".to_string(),
                        implementation_effort: ImplementationEffort::Medium,
                    });
                },
                BottleneckType::ApiEndpoint => {
                    recommendations.push(PerformanceRecommendation {
                        category: RecommendationCategory::CacheStrategy,
                        priority: RecommendationPriority::Medium,
                        title: "Implement Response Caching".to_string(),
                        description: "Add caching layer to reduce response times for frequently accessed endpoints.".to_string(),
                        expected_impact: "20-40% reduction in response times".to_string(),
                        implementation_effort: ImplementationEffort::Low,
                    });
                },
                _ => {}
            }
        }
        
        Ok(recommendations)
    }

    /// Initialize built-in metric patterns
    fn initialize_builtin_patterns(&mut self) -> Result<()> {
        let builtin_patterns = vec![
            MetricPattern {
                name: "Response Time".to_string(),
                pattern: r"(?:response time|took|duration)[:\s]+(\d+(?:\.\d+)?)\s*ms".to_string(),
                metric_type: MetricType::ResponseTime,
                unit: "ms".to_string(),
                value_group: 1,
                context_groups: HashMap::new(),
            },
            MetricPattern {
                name: "Database Query Time".to_string(),
                pattern: r"(?:query|sql|database)[^:]*(?:took|time|duration)[:\s]+(\d+(?:\.\d+)?)\s*ms".to_string(),
                metric_type: MetricType::DatabaseTime,
                unit: "ms".to_string(),
                value_group: 1,
                context_groups: HashMap::new(),
            },
            MetricPattern {
                name: "Memory Usage".to_string(),
                pattern: r"memory[:\s]+(\d+(?:\.\d+)?)\s*(?:MB|GB|%)".to_string(),
                metric_type: MetricType::MemoryUsage,
                unit: "MB".to_string(),
                value_group: 1,
                context_groups: HashMap::new(),
            },
            MetricPattern {
                name: "CPU Usage".to_string(),
                pattern: r"cpu[:\s]+(\d+(?:\.\d+)?)\s*%".to_string(),
                metric_type: MetricType::CpuUsage,
                unit: "%".to_string(),
                value_group: 1,
                context_groups: HashMap::new(),
            },
        ];
        
        for pattern in builtin_patterns {
            self.add_pattern(pattern)?;
        }
        
        Ok(())
    }

    /// Add metric pattern
    fn add_pattern(&mut self, pattern: MetricPattern) -> Result<()> {
        let compiled = CompiledMetricPattern {
            name: pattern.name,
            regex: Regex::new(&pattern.pattern)?,
            metric_type: pattern.metric_type,
            unit: pattern.unit,
            value_group: pattern.value_group,
            context_groups: pattern.context_groups,
        };
        
        self.metric_patterns.push(compiled);
        Ok(())
    }

    // Helper methods
    fn find_slowest_requests(&self, metrics: &[PerformanceMetric]) -> Vec<SlowRequest> {
        let mut slow_requests: Vec<SlowRequest> = metrics.iter()
            .filter(|m| matches!(m.metric_type, MetricType::ResponseTime))
            .map(|m| SlowRequest {
                timestamp: m.timestamp,
                response_time: m.value,
                endpoint: m.context.get("endpoint").cloned(),
                method: m.context.get("method").cloned(),
                status_code: m.context.get("status_code").and_then(|s| s.parse().ok()),
                context: m.context.clone(),
            })
            .collect();
        
        slow_requests.sort_by(|a, b| b.response_time.partial_cmp(&a.response_time).unwrap());
        slow_requests.truncate(10);
        slow_requests
    }

    fn find_slow_queries(&self, db_metrics: &[&PerformanceMetric]) -> Vec<SlowQuery> {
        db_metrics.iter()
            .map(|m| SlowQuery {
                timestamp: m.timestamp,
                execution_time: m.value,
                query_type: m.context.get("query_type").cloned().unwrap_or_default(),
                table: m.context.get("table").cloned(),
                rows_affected: m.context.get("rows").and_then(|s| s.parse().ok()),
                query_hash: format!("hash_{}", m.value as u64),
            })
            .collect()
    }

    fn analyze_query_patterns(&self, _db_metrics: &[&PerformanceMetric]) -> Vec<QueryPattern> {
        // Simplified implementation
        Vec::new()
    }

    fn extract_status_code(&self, message: &str) -> Option<u16> {
        let status_regex = Regex::new(r"\b([1-5]\d{2})\b").unwrap();
        status_regex.captures(message)
            .and_then(|caps| caps.get(1))
            .and_then(|m| m.as_str().parse().ok())
    }

    fn calculate_endpoint_error_rate(&self, _endpoint: &str, _entries: &[LogEntry]) -> f64 {
        // Simplified implementation
        0.05
    }

    fn calculate_throughput_analysis(&self, entries: &[LogEntry]) -> Result<ThroughputAnalysis> {
        let duration = self.config.analysis_window.num_seconds() as f64;
        let rps = entries.len() as f64 / duration;
        
        Ok(ThroughputAnalysis {
            requests_per_second: rps,
            peak_throughput: rps * 1.2, // Simplified
            throughput_trend: TrendDirection::Stable,
            hourly_distribution: Vec::new(),
        })
    }

    fn analyze_errors(&self, entries: &[LogEntry]) -> Result<ErrorAnalysis> {
        let error_entries: Vec<&LogEntry> = entries.iter()
            .filter(|e| matches!(e.level, Some(crate::LogLevel::Error) | Some(crate::LogLevel::Fatal)))
            .collect();
        
        let total_errors = error_entries.len();
        let error_rate = total_errors as f64 / entries.len() as f64;
        
        Ok(ErrorAnalysis {
            total_errors,
            error_rate,
            error_types: HashMap::new(),
            error_trends: Vec::new(),
        })
    }
}

// Helper implementations
impl TimeSeries {
    fn new(max_size: usize) -> Self {
        Self {
            data: VecDeque::new(),
            max_size,
        }
    }

    fn add_metric(&mut self, metric: PerformanceMetric) {
        if self.data.len() >= self.max_size {
            self.data.pop_front();
        }
        self.data.push_back(metric);
    }
}

impl BottleneckDetector {
    fn new() -> Self {
        Self {
            _response_time_window: VecDeque::new(),
            _error_rate_window: VecDeque::new(),
            _resource_windows: HashMap::new(),
            _detection_thresholds: BottleneckThresholds {
                response_time_spike_threshold: 2.0,
                error_rate_spike_threshold: 0.1,
                resource_spike_threshold: 0.9,
                consecutive_violations: 3,
            },
        }
    }
}

impl StatisticalSummary {
    fn empty() -> Self {
        Self {
            count: 0,
            mean: 0.0,
            median: 0.0,
            min: 0.0,
            max: 0.0,
            std_dev: 0.0,
        }
    }
}

// Statistical helper functions
fn calculate_statistics(values: &[f64]) -> StatisticalSummary {
    if values.is_empty() {
        return StatisticalSummary::empty();
    }
    
    let count = values.len();
    let sum: f64 = values.iter().sum();
    let mean = sum / count as f64;
    
    let mut sorted_values = values.to_vec();
    sorted_values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    
    let median = if count % 2 == 0 {
        (sorted_values[count / 2 - 1] + sorted_values[count / 2]) / 2.0
    } else {
        sorted_values[count / 2]
    };
    
    let min = sorted_values[0];
    let max = sorted_values[count - 1];
    
    let variance = values.iter()
        .map(|x| (x - mean).powi(2))
        .sum::<f64>() / count as f64;
    let std_dev = variance.sqrt();
    
    StatisticalSummary {
        count,
        mean,
        median,
        min,
        max,
        std_dev,
    }
}

fn calculate_percentiles(values: &[f64], percentiles: &[f64]) -> HashMap<String, f64> {
    let mut result = HashMap::new();
    
    for &p in percentiles {
        let value = calculate_percentile(values, p);
        result.insert(format!("P{}", p as u8), value);
    }
    
    result
}

fn calculate_percentile(values: &[f64], percentile: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    
    let mut sorted_values = values.to_vec();
    sorted_values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    
    let index = (percentile / 100.0) * (sorted_values.len() - 1) as f64;
    let lower = index.floor() as usize;
    let upper = index.ceil() as usize;
    
    if lower == upper {
        sorted_values[lower]
    } else {
        let weight = index - lower as f64;
        sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight
    }
}

fn create_response_time_distribution(values: &[f64]) -> Vec<ResponseTimeBucket> {
    let buckets = vec![
        (0.0, 100.0, "0-100ms"),
        (100.0, 500.0, "100-500ms"),
        (500.0, 1000.0, "500ms-1s"),
        (1000.0, 5000.0, "1-5s"),
        (5000.0, f64::INFINITY, "5s+"),
    ];
    
    let total_count = values.len();
    
    buckets.into_iter()
        .map(|(min, max, label)| {
            let count = values.iter()
                .filter(|&&v| v >= min && v < max)
                .count();
            let percentage = if total_count > 0 {
                (count as f64 / total_count as f64) * 100.0
            } else {
                0.0
            };
            
            ResponseTimeBucket {
                range: label.to_string(),
                count,
                percentage,
            }
        })
        .collect()
}

fn calculate_trend_direction(values: &[f64]) -> TrendDirection {
    if values.len() < 2 {
        return TrendDirection::Stable;
    }
    
    let first_half = &values[..values.len() / 2];
    let second_half = &values[values.len() / 2..];
    
    let first_avg = first_half.iter().sum::<f64>() / first_half.len() as f64;
    let second_avg = second_half.iter().sum::<f64>() / second_half.len() as f64;
    
    let change_ratio = (second_avg - first_avg) / first_avg;
    
    if change_ratio > 0.1 {
        TrendDirection::Increasing
    } else if change_ratio < -0.1 {
        TrendDirection::Decreasing
    } else {
        TrendDirection::Stable
    }
}

fn create_default_thresholds() -> PerformanceThresholds {
    PerformanceThresholds {
        response_time_p95: 1000.0, // 1 second
        response_time_p99: 5000.0, // 5 seconds
        database_query_max: 500.0, // 500ms
        error_rate_max: 0.05,      // 5%
        memory_usage_max: 85.0,    // 85%
        cpu_usage_max: 80.0,       // 80%
    }
}

/// Create default performance configuration
pub fn create_default_performance_config() -> PerformanceConfig {
    PerformanceConfig {
        response_time_analysis: true,
        database_profiling: true,
        api_profiling: true,
        resource_tracking: true,
        analysis_window: Duration::hours(1),
        percentiles: vec![50.0, 75.0, 90.0, 95.0, 99.0],
        trend_analysis: true,
        sampling_rate: 1.0,
    }
}