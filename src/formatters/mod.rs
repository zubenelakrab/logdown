use crate::{LogEntry, LogLevel, MarkdownFormatter};
use crate::correlation::{CorrelationThread, ThreadStatus};
use chrono::{DateTime, Utc, Timelike};
use std::collections::HashMap;

pub mod html;

pub struct StandardMarkdownFormatter {
    include_metadata: bool,
    include_timestamp: bool,
    group_by_level: bool,
    show_source: bool,
}

impl StandardMarkdownFormatter {
    pub fn new() -> Self {
        Self {
            include_metadata: true,
            include_timestamp: true,
            group_by_level: false,
            show_source: true,
        }
    }

    pub fn with_options(
        include_metadata: bool,
        include_timestamp: bool,
        group_by_level: bool,
        show_source: bool,
    ) -> Self {
        Self {
            include_metadata,
            include_timestamp,
            group_by_level,
            show_source,
        }
    }


    fn generate_summary(entries: &[LogEntry]) -> String {
        let mut level_counts: HashMap<String, usize> = HashMap::new();
        let mut source_counts: HashMap<String, usize> = HashMap::new();
        let mut hourly_counts: HashMap<u32, usize> = HashMap::new();
        let mut error_patterns: HashMap<String, usize> = HashMap::new();
        
        let mut first_timestamp: Option<DateTime<Utc>> = None;
        let mut last_timestamp: Option<DateTime<Utc>> = None;

        for entry in entries {
            // Count levels
            let level_key = match &entry.level {
                Some(l) => format!("{:?}", l),
                None => "Unknown".to_string(),
            };
            *level_counts.entry(level_key.clone()).or_insert(0) += 1;

            // Count sources
            if let Some(source) = &entry.source {
                *source_counts.entry(source.clone()).or_insert(0) += 1;
            }

            // Track timestamps for time range and hourly distribution
            if let Some(ts) = &entry.timestamp {
                if first_timestamp.is_none() || first_timestamp.as_ref().unwrap() > ts {
                    first_timestamp = Some(*ts);
                }
                if last_timestamp.is_none() || last_timestamp.as_ref().unwrap() < ts {
                    last_timestamp = Some(*ts);
                }
                
                let hour = ts.hour();
                *hourly_counts.entry(hour).or_insert(0) += 1;
            }

            // Extract error patterns (for errors and warnings)
            if matches!(entry.level, Some(LogLevel::Error) | Some(LogLevel::Warn) | Some(LogLevel::Fatal)) {
                let msg_lower = entry.message.to_lowercase();
                if msg_lower.contains("connection") {
                    *error_patterns.entry("Connection Issues".to_string()).or_insert(0) += 1;
                } else if msg_lower.contains("timeout") {
                    *error_patterns.entry("Timeout Errors".to_string()).or_insert(0) += 1;
                } else if msg_lower.contains("authentication") || msg_lower.contains("auth") {
                    *error_patterns.entry("Authentication Issues".to_string()).or_insert(0) += 1;
                } else if msg_lower.contains("permission") || msg_lower.contains("access denied") {
                    *error_patterns.entry("Permission Issues".to_string()).or_insert(0) += 1;
                } else if msg_lower.contains("file not found") || msg_lower.contains("404") {
                    *error_patterns.entry("File/Resource Not Found".to_string()).or_insert(0) += 1;
                } else if msg_lower.contains("database") || msg_lower.contains("sql") {
                    *error_patterns.entry("Database Issues".to_string()).or_insert(0) += 1;
                }
            }
        }

        let mut summary = String::from("# 🔍 Log Analysis Dashboard\n\n");
        
        // Time range section
        if let (Some(first), Some(last)) = (first_timestamp, last_timestamp) {
            let duration = last.signed_duration_since(first);
            summary.push_str("## ⏱️ Time Range\n\n");
            summary.push_str(&format!("📅 **From:** {} \n", first.format("%Y-%m-%d %H:%M:%S UTC")));
            summary.push_str(&format!("📅 **To:** {} \n", last.format("%Y-%m-%d %H:%M:%S UTC")));
            summary.push_str(&format!("⏳ **Duration:** {} \n\n", Self::format_duration(duration)));
        }

        // Overview section with health indicator
        summary.push_str("## 📊 Overview\n\n");
        let error_count = level_counts.get("Error").unwrap_or(&0) + level_counts.get("Fatal").unwrap_or(&0);
        let warn_count = level_counts.get("Warn").unwrap_or(&0);
        let health_emoji = if error_count > 0 { "🔴" } else if *warn_count > 0 { "🟡" } else { "🟢" };
        
        summary.push_str(&format!("{} **System Health:** {} \n", health_emoji, 
            if error_count > 0 { "Critical Issues Detected" } 
            else if *warn_count > 0 { "Warnings Present" } 
            else { "All Systems Normal" }));
        summary.push_str(&format!("📝 **Total Log Entries:** {} \n", entries.len()));
        summary.push_str(&format!("⚠️ **Issues Found:** {} errors, {} warnings \n\n", error_count, warn_count));

        // Log levels with visual bars
        if !level_counts.is_empty() {
            summary.push_str("## 📈 Log Level Distribution\n\n");
            let max_count = level_counts.values().max().unwrap_or(&1);
            
            let level_order = ["Fatal", "Error", "Warn", "Info", "Debug", "Trace", "Unknown"];
            for level in level_order {
                if let Some(count) = level_counts.get(level) {
                    let emoji = match level {
                        "Trace" => "🔍",
                        "Debug" => "🐛", 
                        "Info" => "ℹ️",
                        "Warn" => "⚠️",
                        "Error" => "❌",
                        "Fatal" => "💀",
                        _ => "❓",
                    };
                    let percentage = (*count as f64 / entries.len() as f64 * 100.0) as usize;
                    let bar_length = (*count * 20 / max_count).max(1);
                    let bar = "█".repeat(bar_length);
                    summary.push_str(&format!("{} **{}**: {} ({:.1}%) `{}`\n", 
                        emoji, level, count, percentage as f64, bar));
                }
            }
            summary.push('\n');
        }

        // Error patterns analysis
        if !error_patterns.is_empty() {
            summary.push_str("## 🚨 Common Issues Detected\n\n");
            let mut patterns: Vec<_> = error_patterns.iter().collect();
            patterns.sort_by(|a, b| b.1.cmp(a.1));
            
            for (pattern, count) in patterns.iter().take(10) {
                let icon = match pattern.as_str() {
                    "Connection Issues" => "🔌",
                    "Timeout Errors" => "⏰", 
                    "Authentication Issues" => "🔐",
                    "Permission Issues" => "🚫",
                    "File/Resource Not Found" => "📁",
                    "Database Issues" => "🗄️",
                    _ => "⚠️",
                };
                summary.push_str(&format!("{} **{}**: {} occurrences\n", icon, pattern, count));
            }
            summary.push('\n');
        }

        // Activity timeline (hourly distribution)
        if !hourly_counts.is_empty() && hourly_counts.len() > 1 {
            summary.push_str("## 📅 Activity Timeline (24h)\n\n");
            summary.push_str("```\n");
            let max_hourly = hourly_counts.values().max().unwrap_or(&1);
            
            for hour in 0..24 {
                let count = hourly_counts.get(&hour).unwrap_or(&0);
                let bar_length = if *max_hourly > 0 { (*count * 30 / max_hourly).max(0) } else { 0 };
                let bar = if bar_length > 0 { "█".repeat(bar_length) } else { "".to_string() };
                summary.push_str(&format!("{:02}:00 |{:<30} {}\n", hour, bar, count));
            }
            summary.push_str("```\n\n");
        }

        // Top sources
        if !source_counts.is_empty() {
            summary.push_str("## 🗂️ Top Sources\n\n");
            let mut sources: Vec<_> = source_counts.iter().collect();
            sources.sort_by(|a, b| b.1.cmp(a.1));
            
            for (source, count) in sources.iter().take(10) {
                let percentage = **count as f64 / entries.len() as f64 * 100.0;
                summary.push_str(&format!("📄 **{}**: {} entries ({:.1}%)\n", source, count, percentage));
            }
            summary.push('\n');
        }

        summary
    }

    fn format_duration(duration: chrono::Duration) -> String {
        let total_seconds = duration.num_seconds();
        if total_seconds < 60 {
            format!("{} seconds", total_seconds)
        } else if total_seconds < 3600 {
            format!("{} minutes {} seconds", total_seconds / 60, total_seconds % 60)
        } else if total_seconds < 86400 {
            let hours = total_seconds / 3600;
            let minutes = (total_seconds % 3600) / 60;
            format!("{} hours {} minutes", hours, minutes)
        } else {
            let days = total_seconds / 86400;
            let hours = (total_seconds % 86400) / 3600;
            format!("{} days {} hours", days, hours)
        }
    }

    fn generate_correlation_section(threads: &[CorrelationThread]) -> String {
        let mut section = String::from("## 🧵 Correlation Threads Analysis\n\n");
        
        // Overview statistics
        let total_threads = threads.len();
        let active_threads = threads.iter().filter(|t| matches!(t.summary().status, ThreadStatus::Active)).count();
        let failed_threads = threads.iter().filter(|t| matches!(t.summary().status, ThreadStatus::Failed)).count();
        let completed_threads = threads.iter().filter(|t| matches!(t.summary().status, ThreadStatus::Completed)).count();
        
        section.push_str(&format!("📊 **Overview:** {} total threads ({} active, {} completed, {} failed)\n\n", 
            total_threads, active_threads, completed_threads, failed_threads));
        
        // Threads table
        section.push_str("| 🧵 Thread ID | 📈 Status | ⏱️ Duration | 📝 Entries | 🏢 Services | ⚠️ Issues |\n");
        section.push_str("|--------------|-----------|-------------|-------------|-------------|------------|\n");
        
        for thread in threads {
            let summary = thread.summary();
            let status_emoji = match summary.status {
                ThreadStatus::Active => "🟢",
                ThreadStatus::Completed => "✅", 
                ThreadStatus::Failed => "❌",
                ThreadStatus::TimedOut => "⏰",
                ThreadStatus::Abandoned => "⚠️",
            };
            
            let duration_str = if summary.duration.num_seconds() < 60 {
                format!("{}s", summary.duration.num_seconds())
            } else {
                format!("{}m {}s", summary.duration.num_minutes(), summary.duration.num_seconds() % 60)
            };
            
            let services_str = if summary.services.len() > 3 {
                format!("{} (+{})", summary.services[..3].join(", "), summary.services.len() - 3)
            } else {
                summary.services.join(", ")
            };
            
            let issues_str = if thread.metadata.error_count > 0 || thread.metadata.warning_count > 0 {
                format!("{}🔴 {}⚠️", thread.metadata.error_count, thread.metadata.warning_count)
            } else {
                "None".to_string()
            };
            
            section.push_str(&format!("| `{}` | {} {:?} | {} | {} | {} | {} |\n",
                summary.thread_id,
                status_emoji,
                summary.status,
                duration_str,
                summary.total_entries,
                services_str,
                issues_str
            ));
        }
        
        section.push_str("\n");
        
        // Detailed thread breakdown for interesting threads
        section.push_str("### 🔍 Thread Details\n\n");
        
        // Show failed threads first, then long-running or multi-service threads
        let mut interesting_threads: Vec<_> = threads.iter()
            .filter(|t| {
                let summary = t.summary();
                matches!(summary.status, ThreadStatus::Failed) ||
                summary.duration.num_seconds() > 10 ||
                summary.services.len() > 2 ||
                t.metadata.error_count > 0
            })
            .collect();
        
        interesting_threads.sort_by_key(|t| {
            let summary = t.summary();
            match summary.status {
                ThreadStatus::Failed => 0,
                ThreadStatus::TimedOut => 1,
                _ => 2,
            }
        });
        
        for thread in interesting_threads.iter().take(10) {
            let summary = thread.summary();
            
            section.push_str(&format!("#### 🧵 Thread `{}`\n\n", summary.thread_id));
            
            let status_info = match summary.status {
                ThreadStatus::Failed => "❌ **Status:** Failed - Contains errors that need attention",
                ThreadStatus::Active => "🟢 **Status:** Active - Still processing",
                ThreadStatus::Completed => "✅ **Status:** Completed successfully",
                ThreadStatus::TimedOut => "⏰ **Status:** Timed out - Exceeded maximum duration",
                ThreadStatus::Abandoned => "⚠️ **Status:** Abandoned - No recent activity",
            };
            
            section.push_str(&format!("{}\n", status_info));
            section.push_str(&format!("⏱️ **Duration:** {}\n", Self::format_duration(summary.duration)));
            section.push_str(&format!("🏢 **Services:** {}\n", summary.services.join(" → ")));
            section.push_str(&format!("📊 **Performance:** {} entries processed\n", summary.total_entries));
            
            if thread.metadata.error_count > 0 || thread.metadata.warning_count > 0 {
                section.push_str(&format!("⚠️ **Issues:** {} errors, {} warnings\n", thread.metadata.error_count, thread.metadata.warning_count));
            }
            
            // Show entry flow for failed or complex threads
            if matches!(summary.status, ThreadStatus::Failed) || summary.services.len() > 2 {
                section.push_str("\n**📋 Request Flow:**\n");
                for (i, entry) in thread.entries.iter().enumerate().take(8) {
                    let level_emoji = entry.level.as_ref().map(|l| l.emoji()).unwrap_or("❓");
                    let source = entry.source.as_ref().map(|s| s.as_str()).unwrap_or("Unknown");
                    let time = entry.timestamp.map(|t| t.format("%H:%M:%S").to_string()).unwrap_or("??:??:??".to_string());
                    
                    let message_preview = if entry.message.len() > 60 {
                        format!("{}...", &entry.message[..57])
                    } else {
                        entry.message.clone()
                    };
                    
                    section.push_str(&format!("{}. `{}` {} **{}**: {}\n", 
                        i + 1, time, level_emoji, source, message_preview));
                }
                
                if thread.entries.len() > 8 {
                    section.push_str(&format!("   ... and {} more entries\n", thread.entries.len() - 8));
                }
            }
            
            section.push_str("\n");
        }
        
        if interesting_threads.len() > 10 {
            section.push_str(&format!("*Showing top 10 threads. {} additional threads available.*\n\n", 
                interesting_threads.len() - 10));
        }
        
        section.push_str("---\n\n");
        section
    }
}

impl MarkdownFormatter for StandardMarkdownFormatter {
    fn format_entries(&self, entries: Vec<LogEntry>) -> String {
        self.format_entries_with_threads(entries, None)
    }
}

impl StandardMarkdownFormatter {
    /// Format entries with optional correlation threads
    pub fn format_entries_with_threads(&self, entries: Vec<LogEntry>, threads: Option<Vec<CorrelationThread>>) -> String {
        if entries.is_empty() {
            return "# 🔍 Log Analysis Dashboard\n\n🔍 **No log entries found.** \n\nThe log file appears to be empty or the format couldn't be detected.\n\n---\n*Generated by logdown* 🚀\n".to_string();
        }

        let mut output = Self::generate_summary(&entries);
        
        // Add correlation threads section if available
        if let Some(thread_data) = &threads {
            if !thread_data.is_empty() {
                output.push_str(&Self::generate_correlation_section(thread_data));
            }
        }

        if self.group_by_level {
            let mut grouped: HashMap<String, Vec<&LogEntry>> = HashMap::new();
            
            for entry in &entries {
                let level_key = match &entry.level {
                    Some(l) => format!("{:?}", l),
                    None => "Unknown".to_string(),
                };
                grouped.entry(level_key).or_insert_with(Vec::new).push(entry);
            }

            // Sort by severity: Fatal -> Error -> Warn -> Info -> Debug -> Trace -> Unknown
            let level_order = ["Fatal", "Error", "Warn", "Info", "Debug", "Trace", "Unknown"];
            for level in level_order {
                if let Some(level_entries) = grouped.get(level) {
                    let emoji = match level {
                        "Fatal" => "💀",
                        "Error" => "❌",
                        "Warn" => "⚠️",
                        "Info" => "ℹ️",
                        "Debug" => "🐛",
                        "Trace" => "🔍",
                        _ => "❓",
                    };
                    
                    output.push_str(&format!("## {} {} Entries\n\n", emoji, level));
                    
                    for (i, entry) in level_entries.iter().enumerate() {
                        output.push_str(&Self::format_single_entry(entry, i + 1, self));
                    }
                }
            }
        } else {
            output.push_str("## 📜 Detailed Log Entries\n\n");
            output.push_str("> *Showing all entries in chronological order*\n\n");
            
            for (i, entry) in entries.iter().enumerate() {
                output.push_str(&Self::format_single_entry(entry, i + 1, self));
            }
        }

        output.push_str("---\n\n");
        output.push_str(&format!("🚀 *Generated by **logdown** - {} entries analyzed with ❤️*\n", entries.len()));
        output.push_str(&format!("⚡ *Lightning-fast log analysis completed in milliseconds*\n"));
        output
    }

}

impl StandardMarkdownFormatter {
    fn format_single_entry(entry: &LogEntry, index: usize, formatter: &StandardMarkdownFormatter) -> String {
        let mut output = String::new();
        
        // Entry header with appropriate emoji and styling
        let level_info = match &entry.level {
            Some(LogLevel::Fatal) => ("💀", "FATAL", "🟥"),
            Some(LogLevel::Error) => ("❌", "ERROR", "🔴"),
            Some(LogLevel::Warn) => ("⚠️", "WARNING", "🟡"),
            Some(LogLevel::Info) => ("ℹ️", "INFO", "🔵"),
            Some(LogLevel::Debug) => ("🐛", "DEBUG", "🟤"),
            Some(LogLevel::Trace) => ("🔍", "TRACE", "⚫"),
            Some(LogLevel::Unknown(_)) => ("❓", "UNKNOWN", "⚪"),
            None => ("❓", "UNKNOWN", "⚪"),
        };

        output.push_str(&format!("### {} **Entry #{}** - {} {}\n\n", 
            level_info.0, index, level_info.2, level_info.1));

        // Timestamp with relative time if possible
        if formatter.include_timestamp {
            if let Some(ts) = &entry.timestamp {
                output.push_str(&format!("🕐 **Time:** {} \n", ts.format("%Y-%m-%d %H:%M:%S UTC")));
            } else {
                output.push_str("🕐 **Time:** *Unknown* \n");
            }
        }

        // Source information
        if formatter.show_source {
            if let Some(source) = &entry.source {
                output.push_str(&format!("📍 **Source:** `{}` \n", source));
            }
        }

        // Enhanced message formatting
        output.push_str(&format!("💬 **Message:**\n"));
        
        // Try to detect and highlight important parts of the message
        let formatted_message = Self::enhance_message(&entry.message, &entry.level);
        
        if entry.message.lines().count() > 1 || entry.message.len() > 100 {
            output.push_str(&format!("```\n{}\n```\n", formatted_message));
        } else {
            output.push_str(&format!("> {}\n", formatted_message));
        }

        // Metadata with better formatting
        if formatter.include_metadata && !entry.metadata.is_empty() {
            output.push_str("\n🔍 **Additional Details:**\n");
            for (key, value) in &entry.metadata {
                let icon = match key.to_lowercase().as_str() {
                    "ip" | "client_ip" | "remote_addr" => "🌐",
                    "status" | "status_code" | "response_code" => "📊",
                    "method" | "http_method" => "🔧",
                    "url" | "path" | "request_uri" => "🔗",
                    "user" | "username" | "user_id" => "👤",
                    "size" | "bytes" | "content_length" => "📏",
                    "duration" | "response_time" => "⏱️",
                    _ => "📋",
                };
                output.push_str(&format!("- {} **{}**: `{}`\n", icon, key, value));
            }
        }

        // Add contextual hints for problematic entries
        if matches!(entry.level, Some(LogLevel::Error) | Some(LogLevel::Fatal)) {
            output.push_str("\n💡 **Troubleshooting Hint:** ");
            output.push_str(&Self::get_troubleshooting_hint(&entry.message));
            output.push_str("\n");
        }

        output.push_str("\n<details>\n<summary>🔧 <strong>Technical Details</strong></summary>\n\n");
        output.push_str(&format!("- **Entry Index:** {}\n", index));
        output.push_str(&format!("- **Log Level:** {:?}\n", entry.level.as_ref().unwrap_or(&LogLevel::Info)));
        output.push_str(&format!("- **Message Length:** {} characters\n", entry.message.len()));
        output.push_str(&format!("- **Metadata Fields:** {}\n", entry.metadata.len()));
        output.push_str("\n</details>\n\n");
        
        output.push_str("---\n\n");
        output
    }

    fn enhance_message(message: &str, level: &Option<LogLevel>) -> String {
        let mut enhanced = message.to_string();
        
        // Highlight common patterns based on log level
        if matches!(level, Some(LogLevel::Error) | Some(LogLevel::Fatal)) {
            // Highlight error codes and common error patterns
            enhanced = enhanced
                .replace("404", "**404** (Not Found)")
                .replace("500", "**500** (Internal Server Error)")
                .replace("403", "**403** (Forbidden)")
                .replace("401", "**401** (Unauthorized)")
                .replace("timeout", "**timeout**")
                .replace("connection refused", "**connection refused**")
                .replace("permission denied", "**permission denied**");
        }
        
        enhanced
    }

    fn get_troubleshooting_hint(message: &str) -> String {
        let msg_lower = message.to_lowercase();
        
        if msg_lower.contains("404") || msg_lower.contains("not found") {
            "Check if the requested resource exists and the path is correct.".to_string()
        } else if msg_lower.contains("connection") && (msg_lower.contains("refused") || msg_lower.contains("timeout")) {
            "Verify network connectivity and that the target service is running.".to_string()
        } else if msg_lower.contains("permission") || msg_lower.contains("forbidden") || msg_lower.contains("403") {
            "Check file/directory permissions and user access rights.".to_string()
        } else if msg_lower.contains("authentication") || msg_lower.contains("401") {
            "Verify credentials and authentication configuration.".to_string()
        } else if msg_lower.contains("database") || msg_lower.contains("sql") {
            "Check database connectivity and query syntax.".to_string()
        } else if msg_lower.contains("memory") || msg_lower.contains("out of") {
            "Monitor system resources and consider increasing memory allocation.".to_string()
        } else if msg_lower.contains("disk") || msg_lower.contains("space") {
            "Check available disk space and clean up unnecessary files.".to_string()
        } else {
            "Review the error details above and check system logs for more context.".to_string()
        }
    }
}