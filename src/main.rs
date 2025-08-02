use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use colored::*;
use logdown::{formatters::{StandardMarkdownFormatter, html::HtmlFormatter}, LogFormat, LogLevel, MarkdownFormatter, correlation::CorrelationEngine, streaming::{LogStreamer, create_default_config, NotificationChannel}, mining::PatternMiner, distributed::{DistributedAggregator, LogSource, create_default_distributed_config}, privacy::{PrivacyEngine, create_default_privacy_config, GdprRequest, GdprRequestType}, performance::{PerformanceProfiler, create_default_performance_config}, security::{SecurityAnalyzer, create_default_security_config, ThreatSeverity}};
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "logdown")]
#[command(about = "Convert log files to readable markdown format with TURBO speed")]
#[command(version)]
struct Cli {
    #[arg(help = "Input log file path")]
    input: String,

    #[arg(short, long, help = "Output file path (stdout if not specified)")]
    output: Option<PathBuf>,

    #[arg(short, long, value_enum, default_value = "auto", help = "Log format")]
    format: CliLogFormat,

    #[arg(long, help = "Don't include metadata in output")]
    no_metadata: bool,

    #[arg(long, help = "Don't include timestamps in output")]
    no_timestamp: bool,

    #[arg(long, help = "Group entries by log level")]
    group_by_level: bool,

    #[arg(long, help = "Don't show source information")]
    no_source: bool,

    #[arg(short, long, help = "Verbose output")]
    verbose: bool,

    #[arg(long, help = "Disable progress bar")]
    no_progress: bool,

    #[arg(long, help = "Process only first N lines")]
    limit: Option<usize>,

    #[arg(long, help = "Export to JSON format for data analysis")]
    json_export: bool,

    #[arg(long, help = "Generate HTML output with interactive charts")]
    html: bool,

    #[arg(long, help = "Show only errors and warnings")]
    errors_only: bool,

    #[arg(long, help = "Enable smart log correlation and threading")]
    correlate: bool,

    #[arg(long, help = "Show correlation threads (requires --correlate)")]
    show_threads: bool,

    #[arg(long, help = "Stream log file in real-time (experimental)")]
    stream: bool,

    #[arg(long, help = "Enable alerts while streaming")]
    alerts: bool,

    #[arg(long, help = "Slack webhook URL for alerts")]
    slack_webhook: Option<String>,

    #[arg(long, help = "Discord webhook URL for alerts")]
    discord_webhook: Option<String>,

    #[arg(long, help = "Enable advanced pattern mining and clustering")]
    mine_patterns: bool,

    #[arg(long, help = "Enable anomaly detection")]
    detect_anomalies: bool,

    #[arg(long, help = "Enable distributed log aggregation")]
    distributed: bool,

    #[arg(long, help = "TCP port for log ingestion (distributed mode)")]
    tcp_port: Option<u16>,

    #[arg(long, help = "UDP port for syslog ingestion (distributed mode)")]
    udp_port: Option<u16>,

    #[arg(long, help = "HTTP port for REST API ingestion (distributed mode)")]
    http_port: Option<u16>,

    #[arg(long, help = "Additional log files to monitor (distributed mode)", value_delimiter = ',')]
    watch_files: Vec<PathBuf>,

    #[arg(long, help = "External HTTP endpoints to poll (distributed mode)", value_delimiter = ',')]
    http_sources: Vec<String>,

    #[arg(long, help = "Enable log anonymization for PII protection")]
    anonymize: bool,

    #[arg(long, help = "Enable GDPR compliance features")]
    gdpr_mode: bool,

    #[arg(long, help = "GDPR request type", value_enum)]
    gdpr_request: Option<GdprRequestType>,

    #[arg(long, help = "Data subject ID for GDPR requests")]
    subject_id: Option<String>,

    #[arg(long, help = "Export anonymized data to file")]
    export_anonymized: Option<PathBuf>,

    #[arg(long, help = "Enable performance profiling and bottleneck detection")]
    profile_performance: bool,

    #[arg(long, help = "Performance analysis time window in minutes")]
    perf_window: Option<u64>,

    #[arg(long, help = "Export performance report to JSON file")]
    export_performance: Option<PathBuf>,

    #[arg(long, help = "Enable security analysis and threat detection")]
    analyze_security: bool,

    #[arg(long, help = "Security threat severity threshold", value_enum)]
    threat_threshold: Option<ThreatSeverity>,

    #[arg(long, help = "Export security report to JSON file")]
    export_security: Option<PathBuf>,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum CliLogFormat {
    Auto,
    Apache,
    Nginx,
    Syslog,
    Json,
    Windows,
    Common,
    Combined,
}

impl From<CliLogFormat> for LogFormat {
    fn from(cli_format: CliLogFormat) -> Self {
        match cli_format {
            CliLogFormat::Auto => LogFormat::Auto,
            CliLogFormat::Apache => LogFormat::Apache,
            CliLogFormat::Nginx => LogFormat::Nginx,
            CliLogFormat::Syslog => LogFormat::Syslog,
            CliLogFormat::Json => LogFormat::Json,
            CliLogFormat::Windows => LogFormat::Windows,
            CliLogFormat::Common => LogFormat::CommonLog,
            CliLogFormat::Combined => LogFormat::Combined,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Handle distributed mode first (it runs indefinitely)
    if cli.distributed {
        return run_distributed_mode(&cli).await;
    }

    // Handle streaming mode first (it runs indefinitely)
    if cli.stream {
        return run_streaming_mode(&cli).await;
    }

    if cli.verbose {
        eprintln!("{} Using Auto parser", "INFO".green());
    }

    // ALWAYS USE TURBO MODE - It's the new standard!
    let mut entries = {
        if cli.verbose {
            eprintln!("{} 🔥 Processing with TURBO performance!", "INFO".green());
        }
        
        // Use the Fire Trio's turbo implementation
        let start = std::time::Instant::now();
        let turbo_entries = logdown::turbo::process_file_turbo(&PathBuf::from(&cli.input))?;
        let elapsed = start.elapsed();
        
        if cli.verbose || !cli.no_progress {
            let lines_per_sec = turbo_entries.len() as f64 / elapsed.as_secs_f64();
            eprintln!("{} Processed {} lines in {:.2}s ({:.0} lines/sec)",
                "INFO".green(),
                turbo_entries.len().to_string().cyan(),
                elapsed.as_secs_f64(),
                lines_per_sec
            );
        }
        
        turbo_entries
    };

    // Process correlation if requested
    let correlation_threads = if cli.correlate {
        if cli.verbose {
            eprintln!("{} 🧵 Analyzing log correlation and threading...", "INFO".green());
        }
        
        let correlation_engine = CorrelationEngine::new();
        let threads = correlation_engine.correlate_entries(entries.clone());
        
        if cli.verbose {
            eprintln!("{} Found {} correlation threads", 
                "INFO".green(), 
                threads.len().to_string().cyan()
            );
            
            for thread in &threads {
                let summary = thread.summary();
                eprintln!("  🧵 Thread {}: {} entries, duration: {:.2}s, status: {:?}", 
                    summary.thread_id,
                    summary.total_entries,
                    summary.duration.num_seconds() as f64,
                    summary.status
                );
            }
        }
        
        Some(threads)
    } else {
        None
    };

    // Pattern mining and analysis if requested
    let _mining_results = if cli.mine_patterns {
        if cli.verbose {
            eprintln!("{} 🔍 Mining patterns and clustering entries...", "INFO".green());
        }
        
        let mut miner = PatternMiner::new();
        let results = miner.mine_patterns(&entries)?;
        
        if cli.verbose {
            eprintln!("{} Found {} log templates", 
                "INFO".green(), 
                results.templates.len().to_string().cyan()
            );
            eprintln!("{} Found {} frequent sequences", 
                "INFO".green(), 
                results.sequences.len().to_string().cyan()
            );
            eprintln!("{} Created {} clusters", 
                "INFO".green(), 
                results.clusters.len().to_string().cyan()
            );
            if cli.detect_anomalies {
                eprintln!("{} Detected {} anomalies", 
                    "INFO".green(), 
                    results.anomalies.len().to_string().yellow()
                );
            }
            eprintln!("{} Generated {} insights", 
                "INFO".green(), 
                results.insights.len().to_string().cyan()
            );
        }
        
        Some(results)
    } else {
        None
    };

    // Privacy processing if requested
    if cli.anonymize || cli.gdpr_mode {
        if cli.verbose {
            eprintln!("{} 🔒 Processing privacy and GDPR compliance...", "INFO".green());
        }
        
        let privacy_config = create_default_privacy_config();
        let privacy_engine = PrivacyEngine::new(privacy_config)?;
        
        // Handle GDPR requests
        if cli.gdpr_mode {
            if let (Some(request_type), Some(subject_id)) = (&cli.gdpr_request, &cli.subject_id) {
                let gdpr_request = GdprRequest {
                    request_type: request_type.clone(),
                    subject_id: subject_id.clone(),
                    timestamp: chrono::Utc::now(),
                    parameters: std::collections::HashMap::new(),
                };
                
                let response = privacy_engine.process_gdpr_request(&gdpr_request, &entries)?;
                
                if cli.verbose {
                    eprintln!("{} GDPR Request processed: {}", "INFO".green(), response.message);
                    eprintln!("  📊 Affected records: {}", response.affected_records);
                    eprintln!("  📋 Compliance notes: {}", response.compliance_notes.join(", "));
                }
                
                // Export GDPR data if requested
                if let Some(export_path) = &cli.export_anonymized {
                    if let Some(data) = response.data {
                        fs::write(export_path, serde_json::to_string_pretty(&data)?)?;
                        if cli.verbose {
                            eprintln!("{} GDPR data exported to: {}", "INFO".green(), export_path.display());
                        }
                    }
                }
            }
        }
        
        // Anonymize entries if requested
        if cli.anonymize {
            let mut anonymized_entries = Vec::new();
            let mut total_pii_found = 0;
            
            for entry in &entries {
                let result = privacy_engine.anonymize_entry(entry)?;
                total_pii_found += result.metadata.pii_count;
                anonymized_entries.push(result.anonymized_entry);
            }
            
            if cli.verbose {
                eprintln!("{} Anonymization completed:", "INFO".green());
                eprintln!("  📊 Total PII items found and anonymized: {}", total_pii_found);
                eprintln!("  🔒 Entries processed: {}", anonymized_entries.len());
            }
            
            // Replace original entries with anonymized ones
            entries = anonymized_entries;
        }
    }

    // Performance profiling if requested
    if cli.profile_performance {
        if cli.verbose {
            eprintln!("{} 📈 Analyzing performance and detecting bottlenecks...", "INFO".green());
        }
        
        let mut perf_config = create_default_performance_config();
        
        // Override time window if specified
        if let Some(window_minutes) = cli.perf_window {
            perf_config.analysis_window = chrono::Duration::minutes(window_minutes as i64);
        }
        
        let mut profiler = PerformanceProfiler::new(perf_config)?;
        let performance_report = profiler.analyze_entries(&entries)?;
        
        if cli.verbose {
            eprintln!("{} Performance analysis completed:", "INFO".green());
            eprintln!("  📊 Analyzed {} entries over {}", 
                performance_report.period.analyzed_entries,
                format_duration(&performance_report.period.duration)
            );
            eprintln!("  ⚡ Response time P95: {:.2}ms", 
                performance_report.response_times.percentiles.get("P95").unwrap_or(&0.0)
            );
            eprintln!("  🔍 Bottlenecks detected: {}", performance_report.bottlenecks.len());
            eprintln!("  💡 Recommendations: {}", performance_report.recommendations.len());
            
            // Show critical bottlenecks
            for bottleneck in &performance_report.bottlenecks {
                if matches!(bottleneck.severity, logdown::performance::BottleneckSeverity::Critical | logdown::performance::BottleneckSeverity::High) {
                    eprintln!("  🚨 {}: {}", 
                        format!("{:?}", bottleneck.bottleneck_type).red(),
                        bottleneck.description
                    );
                }
            }
        }
        
        // Export performance report if requested
        if let Some(export_path) = &cli.export_performance {
            let report_json = serde_json::to_string_pretty(&performance_report)?;
            fs::write(export_path, report_json)?;
            if cli.verbose {
                eprintln!("{} Performance report exported to: {}", "INFO".green(), export_path.display());
            }
        }
    }

    // Security analysis if requested
    if cli.analyze_security {
        if cli.verbose {
            eprintln!("{} 🛡️ Analyzing security threats and anomalies...", "INFO".green());
        }
        
        let mut security_config = create_default_security_config();
        
        // Override threat threshold if specified
        if let Some(threshold) = cli.threat_threshold {
            security_config.threat_threshold = threshold;
        }
        
        let mut analyzer = SecurityAnalyzer::new(security_config)?;
        let security_report = analyzer.analyze_entries(&entries)?;
        
        if cli.verbose {
            eprintln!("{} Security analysis completed:", "INFO".green());
            eprintln!("  🛡️ Overall risk score: {:.1}/100", security_report.summary.overall_risk_score);
            eprintln!("  ⚠️ Threats detected: {} ({} high severity)", 
                security_report.summary.threat_count,
                security_report.summary.high_severity_threats
            );
            eprintln!("  📊 Anomalies detected: {}", security_report.anomalies.len());
            eprintln!("  🌐 Unique attack sources: {}", security_report.summary.unique_attack_sources);
            eprintln!("  🔍 Recommendations: {}", security_report.recommendations.len());
            
            // Show critical threats
            for threat in &security_report.threats {
                if matches!(threat.severity, logdown::security::ThreatSeverity::Critical | logdown::security::ThreatSeverity::High) {
                    eprintln!("  🚨 {}: {} ({})", 
                        format!("{:?}", threat.category).red(),
                        threat.description,
                        format!("{:?}", threat.severity)
                    );
                }
            }
            
            // Show compliance score
            eprintln!("  📋 Compliance score: {:.1}%", security_report.compliance.compliance_score);
        }
        
        // Export security report if requested
        if let Some(export_path) = &cli.export_security {
            let report_json = serde_json::to_string_pretty(&security_report)?;
            fs::write(export_path, report_json)?;
            if cli.verbose {
                eprintln!("{} Security report exported to: {}", "INFO".green(), export_path.display());
            }
        }
    }

    // Filter entries if requested
    if cli.errors_only {
        entries.retain(|e| matches!(e.level, Some(LogLevel::Error) | Some(LogLevel::Fatal) | Some(LogLevel::Warn)));
        if cli.verbose {
            eprintln!("{} Filtered to {} error/warning entries", "INFO".green(), entries.len().to_string().cyan());
        }
    }

    // Format output based on requested format
    let output_content = if cli.html {
        if cli.verbose {
            eprintln!("{} Generating interactive HTML output", "INFO".green());
        }
        HtmlFormatter::format_entries(&entries)
    } else if cli.json_export {
        if cli.verbose {
            eprintln!("{} Exporting to JSON format", "INFO".green());
        }
        serde_json::to_string_pretty(&entries)?
    } else {
        // Default markdown output
        let formatter = StandardMarkdownFormatter::with_options(
            !cli.no_metadata,
            !cli.no_timestamp,
            cli.group_by_level,
            !cli.no_source,
        );
        
        // Use correlation threads if available
        if let Some(threads) = correlation_threads {
            formatter.format_entries_with_threads(entries, Some(threads))
        } else {
            formatter.format_entries(entries)
        }
    };

    // Write output
    match cli.output {
        Some(output_path) => {
            if cli.verbose {
                eprintln!("{} Writing to file: {}", "INFO".green(), output_path.display().to_string().cyan());
            }
            fs::write(&output_path, output_content)
                .with_context(|| format!("Failed to write to output file: {}", output_path.display()))?;
            
            if cli.verbose {
                let format_name = if cli.html { "HTML" } else if cli.json_export { "JSON" } else { "markdown" };
                eprintln!("{} Successfully wrote {} to {}", 
                    "SUCCESS".bright_green(), format_name, output_path.display().to_string().cyan());
            }
        }
        None => {
            print!("{}", output_content);
        }
    }

    Ok(())
}

/// Handle streaming mode
async fn run_streaming_mode(cli: &Cli) -> Result<()> {
    eprintln!("{} 📊 Starting real-time log streaming mode...", "INFO".green());

    // Build notification channels
    let mut channels = vec![NotificationChannel::Console];
    
    if let Some(slack_url) = &cli.slack_webhook {
        channels.push(NotificationChannel::Slack {
            webhook_url: slack_url.clone(),
            channel: "#alerts".to_string(),
            username: "logdown-bot".to_string(),
        });
    }
    
    if let Some(discord_url) = &cli.discord_webhook {
        channels.push(NotificationChannel::Discord {
            webhook_url: discord_url.clone(),
            username: "LogDown Bot".to_string(),
        });
    }

    // Create streaming configuration
    let mut config = create_default_config(vec![PathBuf::from(&cli.input)]);
    
    if cli.alerts {
        config.channels = channels;
    } else {
        config.alert_rules.clear(); // Disable alerts if not requested
    }
    
    config.correlation_enabled = cli.correlate;

    // Create and start the streamer
    let mut streamer = LogStreamer::new(config)?;
    
    eprintln!("{} Watching file: {}", "INFO".green(), cli.input.cyan());
    eprintln!("{} Press Ctrl+C to stop streaming", "INFO".yellow());
    
    if cli.alerts {
        eprintln!("{} Alert monitoring: {}", "INFO".green(), "ENABLED".bright_green());
    }
    
    if cli.correlate {
        eprintln!("{} Real-time correlation: {}", "INFO".green(), "ENABLED".bright_green());
    }

    // Start streaming (this runs indefinitely)
    streamer.start().await
}

/// Handle distributed aggregation mode
async fn run_distributed_mode(cli: &Cli) -> Result<()> {
    eprintln!("{} 🌐 Starting distributed log aggregation mode...", "INFO".green());

    // Create distributed aggregator
    let config = create_default_distributed_config();
    let mut aggregator = DistributedAggregator::new(config);
    
    // Add the primary input file as a source
    aggregator.add_source(LogSource::File {
        path: PathBuf::from(&cli.input),
        name: "primary".to_string(),
        system_id: "local-primary".to_string(),
        format: "auto".to_string(),
    });
    
    // Add additional file sources
    for (i, watch_file) in cli.watch_files.iter().enumerate() {
        aggregator.add_source(LogSource::File {
            path: watch_file.clone(),
            name: format!("watch-{}", i),
            system_id: format!("local-watch-{}", i),
            format: "auto".to_string(),
        });
        eprintln!("{} Added file source: {}", "INFO".green(), watch_file.display());
    }
    
    // Add TCP server if port specified
    if let Some(tcp_port) = cli.tcp_port {
        aggregator.add_source(LogSource::TcpServer {
            bind_address: format!("0.0.0.0:{}", tcp_port).parse()?,
            name: "tcp-ingress".to_string(),
            system_id: "tcp-server".to_string(),
        });
        eprintln!("{} TCP server will listen on port {}", "INFO".green(), tcp_port);
    }
    
    // Add UDP server if port specified
    if let Some(udp_port) = cli.udp_port {
        aggregator.add_source(LogSource::UdpServer {
            bind_address: format!("0.0.0.0:{}", udp_port).parse()?,
            name: "udp-ingress".to_string(),
            system_id: "udp-server".to_string(),
        });
        eprintln!("{} UDP server will listen on port {}", "INFO".green(), udp_port);
    }
    
    // Add HTTP endpoint if port specified
    if let Some(http_port) = cli.http_port {
        aggregator.add_source(LogSource::HttpEndpoint {
            bind_address: format!("0.0.0.0:{}", http_port).parse()?,
            path: "/logs".to_string(),
            name: "http-api".to_string(),
            system_id: "http-server".to_string(),
        });
        eprintln!("{} HTTP API will listen on port {} at /logs", "INFO".green(), http_port);
    }
    
    // Add HTTP polling sources
    for (i, http_source) in cli.http_sources.iter().enumerate() {
        aggregator.add_source(LogSource::HttpPoll {
            url: http_source.clone(),
            interval_seconds: 60, // Poll every minute
            name: format!("http-poll-{}", i),
            system_id: format!("external-{}", i),
            headers: std::collections::HashMap::new(),
        });
        eprintln!("{} Added HTTP polling source: {}", "INFO".green(), http_source);
    }
    
    eprintln!("{} Configuration complete:", "INFO".green());
    eprintln!("  📁 File sources: {}", 1 + cli.watch_files.len());
    eprintln!("  🌐 Network servers: {}", 
        [cli.tcp_port.is_some(), cli.udp_port.is_some(), cli.http_port.is_some()]
        .iter().filter(|&&x| x).count());
    eprintln!("  🔄 HTTP polling: {}", cli.http_sources.len());
    eprintln!("  🧵 Cross-system correlation: ENABLED");
    eprintln!("  📊 Real-time metrics: ENABLED");
    
    eprintln!("{} Press Ctrl+C to stop aggregation", "INFO".yellow());
    
    if cli.verbose {
        eprintln!("{} Starting aggregation with verbose logging", "INFO".green());
    }
    
    // Start the aggregator (this runs indefinitely)
    aggregator.start().await
}

/// Format duration for display
fn format_duration(duration: &chrono::Duration) -> String {
    let total_seconds = duration.num_seconds();
    if total_seconds < 60 {
        format!("{}s", total_seconds)
    } else if total_seconds < 3600 {
        format!("{}m {}s", total_seconds / 60, total_seconds % 60)
    } else {
        format!("{}h {}m", total_seconds / 3600, (total_seconds % 3600) / 60)
    }
}