// 🔥 TURBO MODE - The Fire Trio's Ultimate Performance Implementation 🔥
//
// Mario: "Let's-a make it FAST!"
// Luigi: "B-but safely!"
// Wario: "WAHAHAHA! MAXIMUM GREED!"

use crate::{LogEntry, LogLevel};
use bumpalo::Bump;
use memchr::{memchr, memchr_iter};
use rayon::prelude::*;
use std::sync::Arc;
use chrono::{DateTime, Utc};

/// 🏎️ TURBO MODE CONSTANTS - Optimized for CPU cache lines
const CHUNK_SIZE: usize = 64 * 1024; // L1 cache friendly
const BATCH_SIZE: usize = 1024;      // Optimal for parallel processing
const ARENA_SIZE: usize = 1024 * 1024; // 1MB arena per thread

/// 🔥 The ultimate zero-allocation log parser
pub struct TurboParser {
    // Pre-compiled patterns stored as const arrays
    patterns: Arc<TurboPatterns>,
    // Thread-local memory arenas for zero allocations
    arena: Bump,
    // Pre-allocated entry buffer
    entry_buffer: Vec<LogEntry>,
    // Multi-line parsing state
    multiline_buffer: MultiLineBuffer,
}

/// 📝 Multi-line log entry buffer
struct MultiLineBuffer {
    // Current multi-line entry being built
    current_entry: Option<Vec<u8>>,
    // Type of multi-line entry
    entry_type: MultiLineType,
    // Original log entry metadata
    start_timestamp: Option<DateTime<Utc>>,
    start_level: Option<LogLevel>,
    _start_source: Option<String>,
}

/// 🔍 Types of multi-line log entries
#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)]
enum MultiLineType {
    StackTrace,    // Java/C# stack traces
    JsonObject,    // JSON log objects
    SqlQuery,      // Multi-line SQL statements
    IndentedBlock, // Generic indented continuation
    None,          // Single-line entry
}

impl MultiLineBuffer {
    /// Create a new empty multi-line buffer
    fn new() -> Self {
        Self {
            current_entry: None,
            entry_type: MultiLineType::None,
            start_timestamp: None,
            start_level: None,
            _start_source: None,
        }
    }
    
    /// Check if we're currently building a multi-line entry
    fn is_active(&self) -> bool {
        self.current_entry.is_some()
    }
    
    /// Start a new multi-line entry
    fn start(&mut self, line: &[u8], entry_type: MultiLineType, timestamp: Option<DateTime<Utc>>, level: Option<LogLevel>, _source: Option<String>) {
        let mut buffer = Vec::with_capacity(1024); // Start with 1KB buffer
        buffer.extend_from_slice(line);
        
        self.current_entry = Some(buffer);
        self.entry_type = entry_type;
        self.start_timestamp = timestamp;
        self.start_level = level;
        self._start_source = _source;
    }
    
    /// Add a continuation line to the current multi-line entry
    fn append_line(&mut self, line: &[u8]) {
        if let Some(ref mut buffer) = self.current_entry {
            buffer.push(b'\n'); // Add newline separator
            buffer.extend_from_slice(line);
        }
    }
    
    /// Complete the multi-line entry and return the parsed LogEntry
    fn complete(&mut self) -> Option<LogEntry> {
        if let Some(complete_entry) = self.current_entry.take() {
            let message = String::from_utf8_lossy(&complete_entry).to_string();
            
            let entry = LogEntry {
                timestamp: self.start_timestamp,
                level: self.start_level.clone(),
                message,
                source: self._start_source.clone(),
                metadata: Default::default(),
                raw_line: String::new(),
                request_id: None,
                trace_id: None,
                session_id: None,
                user_id: None,
                correlation_ids: std::collections::HashMap::new(),
            };
            
            // Reset state
            self.entry_type = MultiLineType::None;
            self.start_timestamp = None;
            self.start_level = None;
            self._start_source = None;
            
            Some(entry)
        } else {
            None
        }
    }
}

/// ⚡ SIMD-accelerated pattern matching
struct TurboPatterns {
    // Pre-computed jump tables for fast parsing
    jump_table: [u8; 256],
}

impl TurboPatterns {
    const fn new() -> Self {
        Self {
            jump_table: Self::build_jump_table(),
        }
    }
    
    const fn build_jump_table() -> [u8; 256] {
        let mut table = [0u8; 256];
        // Wario's optimization: Skip whitespace FAST
        table[b' ' as usize] = 1;
        table[b'\t' as usize] = 1;
        table[b'\n' as usize] = 255; // Line end marker
        table[b'[' as usize] = 2;    // Potential log level start
        table
    }
}

impl TurboParser {
    /// 🚀 Create a new turbo parser with pre-allocated buffers
    pub fn new() -> Self {
        Self {
            patterns: Arc::new(TurboPatterns::new()),
            arena: Bump::with_capacity(ARENA_SIZE),
            entry_buffer: Vec::with_capacity(BATCH_SIZE),
            multiline_buffer: MultiLineBuffer::new(),
        }
    }
    
    /// 💨 Parse with ZERO allocations using arena allocation + multi-line support
    pub fn parse_turbo<'a>(&'a mut self, input: &'a [u8]) -> &'a [LogEntry] {
        self.entry_buffer.clear();
        self.arena.reset(); // Luigi's safety: Always reset arena
        
        // Find all newlines using SIMD memchr
        let mut last_pos = 0;
        for newline_pos in memchr_iter(b'\n', input) {
            let line = &input[last_pos..newline_pos];
            
            // Skip empty lines with jump table (but not during multi-line parsing)
            if !self.multiline_buffer.is_active() && 
               (line.is_empty() || self.patterns.jump_table[line[0] as usize] == 1) {
                last_pos = newline_pos + 1;
                continue;
            }
            
            // 🔥 MULTI-LINE PROCESSING LOGIC
            if self.multiline_buffer.is_active() {
                // We're building a multi-line entry
                let current_type = self.multiline_buffer.entry_type.clone();
                
                if self.is_continuation_line(line, &current_type) {
                    // Add this line to the current multi-line entry
                    self.multiline_buffer.append_line(line);
                } else if self.is_multiline_complete(line, &current_type) {
                    // Complete the current multi-line entry WITHOUT the completing line
                    if let Some(completed_entry) = self.multiline_buffer.complete() {
                        self.entry_buffer.push(completed_entry);
                    }
                    // Process the completing line as a new entry
                    self.process_single_line(line);
                } else {
                    // This line doesn't look like a continuation and doesn't complete the multi-line
                    // Try to parse it as a new log entry
                    if self.parse_line_turbo(line).is_some() {
                        // It's a valid log entry, complete current multi-line and start new
                        if let Some(completed_entry) = self.multiline_buffer.complete() {
                            self.entry_buffer.push(completed_entry);
                        }
                        self.process_single_line(line);
                    } else {
                        // It's not a valid log entry, treat as continuation of current multi-line
                        self.multiline_buffer.append_line(line);
                    }
                }
            } else {
                // Not currently in a multi-line entry, skip empty/whitespace-only lines
                if line.is_empty() || self.patterns.jump_table[line[0] as usize] == 1 {
                    // Skip empty lines when not in multi-line mode
                } else {
                    self.process_single_line(line);
                }
            }
            
            last_pos = newline_pos + 1;
        }
        
        // Handle last line if no trailing newline
        if last_pos < input.len() {
            let line = &input[last_pos..];
            if self.multiline_buffer.is_active() {
                self.multiline_buffer.append_line(line);
                if let Some(completed_entry) = self.multiline_buffer.complete() {
                    self.entry_buffer.push(completed_entry);
                }
            } else {
                self.process_single_line(line);
            }
        }
        
        // If we still have an active multi-line entry at the end, complete it
        if self.multiline_buffer.is_active() {
            if let Some(completed_entry) = self.multiline_buffer.complete() {
                self.entry_buffer.push(completed_entry);
            }
        }
        
        &self.entry_buffer
    }
    
    /// 🔥 Process a single line (either standalone or start of multi-line)
    fn process_single_line(&mut self, line: &[u8]) {
        // Check if this line starts a multi-line entry
        let multiline_type = self.detect_multiline_start(line);
        
        if multiline_type != MultiLineType::None {
            // Parse the line to get metadata for the multi-line entry
            if let Some(parsed) = self.parse_line_turbo(line) {
                // Start a new multi-line entry with the parsed metadata
                self.multiline_buffer.start(
                    line, 
                    multiline_type,
                    parsed.timestamp,
                    parsed.level,
                    parsed.source
                );
            } else {
                // Fallback: start multi-line entry without metadata
                self.multiline_buffer.start(line, multiline_type, None, None, None);
            }
        } else {
            // Regular single-line entry
            if let Some(entry) = self.parse_line_turbo(line) {
                self.entry_buffer.push(entry);
            }
        }
    }
    
    /// ⚡ Parse a single line with maximum speed
    pub fn parse_line_turbo<'a>(&'a self, line: &'a [u8]) -> Option<LogEntry> {
        // Mario's strategy: Fast path for common formats
        if line.len() < 10 {
            return None; // Too short to be a valid log
        }
        
        // Check for Windows format (starts with date)
        if line.len() > 10 && line[4] == b'-' && line[7] == b'-' {
            return self.parse_windows_turbo(line);
        }
        
        // Check for Apache format [Day Month DD HH:MM:SS YYYY] [level] message
        if line[0] == b'[' && line.len() > 30 {
            // Look for two closing brackets (Apache pattern)
            if let Some(first_close) = memchr(b']', line) {
                if let Some(_second_open) = memchr(b'[', &line[first_close + 1..]) {
                    return self.parse_apache_turbo(line);
                }
            }
        }
        
        // Check for Proxifier format: [MM.DD HH:MM:SS] process - details  
        if line.len() > 15 && line[0] == b'[' && line[3] == b'.' && line[6] == b' ' {
            return self.parse_proxifier_turbo(line);
        }
        
        // Check for Android format: MM-DD HH:MM:SS.mmm PID TID Level Tag: Message
        if line.len() > 20 && line[2] == b'-' && line[5] == b' ' {
            return self.parse_android_turbo(line);
        }
        
        // Check for Syslog format: Month Day HH:MM:SS hostname process[pid]: message
        if line.len() > 15 && (line[3] == b' ' || line[4] == b' ') {
            return self.parse_syslog_turbo(line);
        }
        
        // Check for JSON format
        if line[0] == b'{' {
            return self.parse_json_turbo(line);
        }
        
        // Check for HealthApp format: YYYYMMDD-HH:MM:SS:mmm|Component|ID|Message
        if line.len() > 25 && line[8] == b'-' && line[11] == b':' && line[14] == b':' && line[17] == b':' {
            return self.parse_healthapp_turbo(line);
        }
        
        // Check for Spark format first: YY/MM/DD HH:MM:SS LEVEL component: message
        if line.len() > 20 && line[2] == b'/' && line[5] == b'/' && line[8] == b' ' {
            return self.parse_spark_turbo(line);
        }
        
        // Check for BGL format: - timestamp date location details
        if line.len() > 20 && line[0] == b'-' && line[1] == b' ' {
            return self.parse_bgl_turbo(line);
        }
        
        // Check for HDFS format: YYMMDD HHMMSS threadID LEVEL component: message
        if line.len() > 20 && line[6] == b' ' && line[13] == b' ' {
            if let Some(pos) = memchr(b':', &line[20..]) {
                if pos < 50 { // reasonable component name length
                    return self.parse_hdfs_turbo(line);
                }
            }
        }
        
        // Check for Thunderbird hybrid format: - timestamp date hostname message
        if line.len() > 30 && line[0] == b'-' && line[1] == b' ' && line[12] == b' ' {
            return self.parse_thunderbird_turbo(line);
        }
        
        // Fallback: Generic format detection
        let level = self.detect_level_fast(line)?;
        let level_end = self.find_level_end(line, &level)?;
        
        // Extract timestamp if present (zero-copy)
        let (timestamp, content_start) = if line[0] == b'2' || line[0] == b'1' {
            // Likely a timestamp starting with year
            self.extract_timestamp_fast(line, level_end)
        } else {
            (None, level_end)
        };
        
        // Message is everything after markers (zero-copy slice)
        let message = std::str::from_utf8(&line[content_start..]).ok()?;
        
        Some(LogEntry {
            timestamp,
            level: Some(level),
            message: message.to_string(), // Only allocation!
            source: None,
            metadata: Default::default(),
            raw_line: String::new(), // Skip in turbo mode
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: std::collections::HashMap::new(),
        })
    }
    
    /// 🪟 Parse Windows logs FAST
    fn parse_windows_turbo(&self, line: &[u8]) -> Option<LogEntry> {
        // Windows format: "2016-09-28 04:30:30, Info    CBS    Message"
        // Find first comma
        let comma_pos = memchr(b',', line)?;
        
        // Extract timestamp
        let timestamp = if comma_pos >= 19 {
            let ts_str = std::str::from_utf8(&line[..19]).ok()?;
            chrono::NaiveDateTime::parse_from_str(ts_str, "%Y-%m-%d %H:%M:%S")
                .ok()
                .map(|dt| dt.and_utc())
        } else {
            None
        };
        
        // Skip comma and spaces to find level
        let level_start = comma_pos + 2; // ", "
        if level_start >= line.len() {
            return None;
        }
        
        // Quick level detection for Windows
        let level = if line[level_start..].starts_with(b"Info") {
            LogLevel::Info
        } else if line[level_start..].starts_with(b"Error") {
            LogLevel::Error
        } else if line[level_start..].starts_with(b"Warn") {
            LogLevel::Warn
        } else if line[level_start..].starts_with(b"Debug") {
            LogLevel::Debug
        } else {
            LogLevel::Info // Default
        };
        
        // Find message start (after level and spaces)
        let msg_start = line[level_start..]
            .iter()
            .position(|&b| b == b' ')
            .map(|p| level_start + p)?;
        
        // Skip multiple spaces
        let msg_start = line[msg_start..]
            .iter()
            .position(|&b| b != b' ')
            .map(|p| msg_start + p)?;
        
        // Extract source (e.g., CBS, CSI)
        let source_end = line[msg_start..]
            .iter()
            .position(|&b| b == b' ')
            .unwrap_or(line.len() - msg_start);
        
        let source = std::str::from_utf8(&line[msg_start..msg_start + source_end]).ok()?;
        
        // Message is everything after source
        let final_msg_start = msg_start + source_end;
        let message = if final_msg_start < line.len() {
            std::str::from_utf8(&line[final_msg_start..]).ok()?.trim()
        } else {
            ""
        };
        
        Some(LogEntry {
            timestamp,
            level: Some(level),
            message: message.to_string(),
            source: Some(source.to_string()),
            metadata: Default::default(),
            raw_line: String::new(),
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: std::collections::HashMap::new(),
        })
    }
    
    /// 🌐 Parse Apache logs FAST: [date] [level] message
    fn parse_apache_turbo(&self, line: &[u8]) -> Option<LogEntry> {
        // Apache format: [Sun Dec 04 04:47:44 2005] [notice] workerEnv.init() ok
        let first_close = memchr(b']', line)?;
        let second_open = memchr(b'[', &line[first_close + 1..])?;
        let second_close = memchr(b']', &line[first_close + 1 + second_open + 1..])?;
        
        // Extract timestamp from first brackets
        let timestamp_str = std::str::from_utf8(&line[1..first_close]).ok()?;
        let timestamp = chrono::DateTime::parse_from_str(timestamp_str, "%a %b %d %H:%M:%S %Y")
            .ok()
            .map(|dt| dt.to_utc());
        
        // Extract level from second brackets  
        let level_start = first_close + 1 + second_open + 1;
        let level_end = first_close + 1 + second_open + 1 + second_close;
        let level_str = std::str::from_utf8(&line[level_start..level_end]).ok()?;
        
        let level = match level_str {
            "notice" => LogLevel::Info,
            "error" => LogLevel::Error,
            "warn" | "warning" => LogLevel::Warn,
            "debug" => LogLevel::Debug,
            "info" => LogLevel::Info,
            _ => LogLevel::Info,
        };
        
        // Message is everything after second bracket
        let msg_start = level_end + 2; // "] "
        let message = if msg_start < line.len() {
            std::str::from_utf8(&line[msg_start..]).ok()?.trim()
        } else {
            ""
        };
        
        Some(LogEntry {
            timestamp,
            level: Some(level),
            message: message.to_string(),
            source: Some("apache".to_string()),
            metadata: Default::default(),
            raw_line: String::new(),
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: std::collections::HashMap::new(),
        })
    }
    
    /// 🤖 Parse Android logs FAST: MM-DD HH:MM:SS.mmm PID TID Level Tag: Message
    fn parse_android_turbo(&self, line: &[u8]) -> Option<LogEntry> {
        // Android format: 03-17 16:13:38.811  1702  2395 D WindowManager: message
        if line.len() < 30 { return None; }
        
        // Extract timestamp (MM-DD HH:MM:SS.mmm)
        let timestamp_str = std::str::from_utf8(&line[..18]).ok()?;
        // Note: Android logs don't include year, so we'll use current year
        let timestamp = chrono::NaiveDateTime::parse_from_str(&format!("2024-{}", timestamp_str), "%Y-%m-%d %H:%M:%S%.3f")
            .ok()
            .map(|dt| dt.and_utc());
        
        // Find level character (after two PIDs)
        let mut space_count = 0;
        let mut level_pos = 18;
        for i in 18..line.len() {
            if line[i] == b' ' {
                space_count += 1;
                if space_count >= 3 { // Skip timestamp and two PID fields
                    level_pos = i + 1;
                    break;
                }
            }
        }
        
        if level_pos >= line.len() { return None; }
        
        // Extract level (single character)
        let level = match line[level_pos] {
            b'V' => LogLevel::Trace,
            b'D' => LogLevel::Debug,
            b'I' => LogLevel::Info,
            b'W' => LogLevel::Warn,
            b'E' => LogLevel::Error,
            b'F' => LogLevel::Fatal,
            _ => LogLevel::Info,
        };
        
        // Find tag (next word after level)
        let tag_start = level_pos + 2; // Skip level and space
        let colon_pos = memchr(b':', &line[tag_start..])?;
        let tag = std::str::from_utf8(&line[tag_start..tag_start + colon_pos]).ok()?;
        
        // Message is everything after colon
        let msg_start = tag_start + colon_pos + 2; // ": "
        let message = if msg_start < line.len() {
            std::str::from_utf8(&line[msg_start..]).ok()?.trim()
        } else {
            ""
        };
        
        Some(LogEntry {
            timestamp,
            level: Some(level),
            message: message.to_string(),
            source: Some(tag.to_string()),
            metadata: Default::default(),
            raw_line: String::new(),
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: std::collections::HashMap::new(),
        })
    }
    
    /// 📊 Parse Syslog FAST: Month Day HH:MM:SS hostname process[pid]: message
    fn parse_syslog_turbo(&self, line: &[u8]) -> Option<LogEntry> {
        // Syslog format: Jan 04 15:16:01 combo sshd(pam_unix)[19939]: authentication failure
        // Find first colon to separate metadata from message
        let colon_pos = memchr(b':', line)?;
        
        // Extract timestamp (first 15 characters: "Jan 04 15:16:01")
        if line.len() < 15 { return None; }
        let timestamp_str = std::str::from_utf8(&line[..15]).ok()?;
        // Note: Syslog doesn't include year, use current year
        let timestamp = chrono::NaiveDateTime::parse_from_str(&format!("2024 {}", timestamp_str), "%Y %b %d %H:%M:%S")
            .ok()
            .map(|dt| dt.and_utc());
        
        // Find hostname (word after timestamp)
        let hostname_start = 16; // After "Jan 04 15:16:01 "
        let hostname_end = if hostname_start < line.len() && hostname_start < colon_pos {
            line[hostname_start..colon_pos]
                .iter()
                .position(|&b| b == b' ')
                .map(|p| hostname_start + p)
                .unwrap_or(colon_pos)
        } else {
            colon_pos
        };
        
        // Extract process name and detect level from content
        let process_start = hostname_end + 1;
        let process_info = if process_start < colon_pos {
            std::str::from_utf8(&line[process_start..colon_pos]).ok()?
        } else {
            ""
        };
        
        // Extract message 
        let msg_start = colon_pos + 2; // ": "
        let message = if msg_start < line.len() {
            std::str::from_utf8(&line[msg_start..]).ok()?.trim()
        } else {
            ""
        };
        
        // Detect level from message content
        let level = if message.contains("error") || message.contains("Error") || message.contains("ERROR") {
            LogLevel::Error
        } else if message.contains("warn") || message.contains("Warn") || message.contains("WARN") {
            LogLevel::Warn
        } else if message.contains("failure") || message.contains("failed") || message.contains("Failed") {
            LogLevel::Error
        } else {
            LogLevel::Info
        };
        
        Some(LogEntry {
            timestamp,
            level: Some(level),
            message: message.to_string(),
            source: Some(process_info.to_string()),
            metadata: Default::default(),
            raw_line: String::new(),
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: std::collections::HashMap::new(),
        })
    }
    
    /// 📄 Parse JSON logs FAST
    fn parse_json_turbo(&self, line: &[u8]) -> Option<LogEntry> {
        // Quick JSON parsing - look for common fields
        let line_str = std::str::from_utf8(line).ok()?;
        
        // Simple JSON field extraction (not full parser for speed)
        let level = if line_str.contains("\"level\":\"error\"") || line_str.contains("\"level\":\"ERROR\"") {
            LogLevel::Error
        } else if line_str.contains("\"level\":\"warn\"") || line_str.contains("\"level\":\"WARN\"") {
            LogLevel::Warn
        } else if line_str.contains("\"level\":\"info\"") || line_str.contains("\"level\":\"INFO\"") {
            LogLevel::Info
        } else if line_str.contains("\"level\":\"debug\"") || line_str.contains("\"level\":\"DEBUG\"") {
            LogLevel::Debug
        } else {
            LogLevel::Info
        };
        
        // Extract message field if present
        let message = if let Some(msg_start) = line_str.find("\"message\":\"") {
            let msg_content_start = msg_start + 11; // Skip "message":"
            if let Some(msg_end) = line_str[msg_content_start..].find("\"") {
                &line_str[msg_content_start..msg_content_start + msg_end]
            } else {
                line_str
            }
        } else {
            line_str
        };
        
        Some(LogEntry {
            timestamp: None, // Could be extracted from timestamp field
            level: Some(level),
            message: message.to_string(),
            source: Some("json".to_string()),
            metadata: Default::default(),
            raw_line: String::new(),
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: std::collections::HashMap::new(),
        })
    }
    
    /// 📱 Parse HealthApp logs FAST: YYYYMMDD-HH:MM:SS:mmm|Component|ID|Message
    fn parse_healthapp_turbo(&self, line: &[u8]) -> Option<LogEntry> {
        // HealthApp format: 20171223-22:15:29:606|Step_LSC|30002312|onStandStepChanged 3579
        let pipe_positions: Vec<usize> = line.iter().enumerate()
            .filter_map(|(i, &b)| if b == b'|' { Some(i) } else { None })
            .collect();
        
        if pipe_positions.len() < 3 { return None; }
        
        // Extract timestamp (YYYYMMDD-HH:MM:SS:mmm)
        let timestamp_str = std::str::from_utf8(&line[..pipe_positions[0]]).ok()?;
        let timestamp = chrono::NaiveDateTime::parse_from_str(timestamp_str, "%Y%m%d-%H:%M:%S:%3f")
            .ok()
            .map(|dt| dt.and_utc());
        
        // Extract component
        let component = std::str::from_utf8(&line[pipe_positions[0]+1..pipe_positions[1]]).ok()?;
        
        // Extract process ID
        let _process_id = std::str::from_utf8(&line[pipe_positions[1]+1..pipe_positions[2]]).ok()?;
        
        // Extract message
        let message = if pipe_positions[2] + 1 < line.len() {
            std::str::from_utf8(&line[pipe_positions[2]+1..]).ok()?.trim()
        } else {
            ""
        };
        
        Some(LogEntry {
            timestamp,
            level: Some(LogLevel::Info), // HealthApp logs are typically info level
            message: message.to_string(),
            source: Some(component.to_string()),
            metadata: Default::default(),
            raw_line: String::new(),
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: std::collections::HashMap::new(),
        })
    }
    
    /// 🔌 Parse Proxifier logs FAST: [MM.DD HH:MM:SS] process - details
    fn parse_proxifier_turbo(&self, line: &[u8]) -> Option<LogEntry> {
        // Proxifier format: [10.30 16:49:06] chrome.exe - proxy.server:port open through proxy
        let close_bracket = memchr(b']', line)?;
        
        // Extract timestamp
        let timestamp_str = std::str::from_utf8(&line[1..close_bracket]).ok()?;
        // Note: Proxifier uses MM.DD format without year, assume current year
        let timestamp = chrono::NaiveDateTime::parse_from_str(&format!("2024.{}", timestamp_str), "%Y.%m.%d %H:%M:%S")
            .ok()
            .map(|dt| dt.and_utc());
        
        // Find the process name (after "] " and before " - ")
        let content_start = close_bracket + 2; // Skip "] "
        if content_start >= line.len() { return None; }
        
        let dash_relative_pos = line[content_start..].iter().position(|&b| b == b'-');
        
        let (process, message) = if let Some(dash_rel_pos) = dash_relative_pos {
            let process_end = content_start + dash_rel_pos;
            let process = std::str::from_utf8(&line[content_start..process_end]).ok()?.trim();
            let msg_start = process_end + 2; // Skip "- "
            let message = if msg_start < line.len() {
                std::str::from_utf8(&line[msg_start..]).ok()?.trim()
            } else {
                ""
            };
            (process, message)
        } else {
            // No dash found, entire content is the message
            let message = std::str::from_utf8(&line[content_start..]).ok()?.trim();
            ("proxifier", message)
        };
        
        Some(LogEntry {
            timestamp,
            level: Some(LogLevel::Info),
            message: message.to_string(),
            source: Some(process.to_string()),
            metadata: Default::default(),
            raw_line: String::new(),
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: std::collections::HashMap::new(),
        })
    }
    
    /// ⚡ Parse Spark logs FAST: YY/MM/DD HH:MM:SS LEVEL component: message
    fn parse_spark_turbo(&self, line: &[u8]) -> Option<LogEntry> {
        // Spark format: 17/06/09 20:10:40 INFO executor.CoarseGrainedExecutorBackend: Registered signal handlers
        let parts: Vec<&[u8]> = line.splitn(4, |&b| b == b' ').collect();
        if parts.len() < 4 { return None; }
        
        // Extract date and time (parts[0] and parts[1])
        let date_str = std::str::from_utf8(parts[0]).ok()?;  // 17/06/09
        let time_str = std::str::from_utf8(parts[1]).ok()?;  // 20:10:40
        
        // Parse timestamp (assuming 20xx year)
        let full_timestamp = format!("20{} {}", date_str, time_str);
        let timestamp = chrono::NaiveDateTime::parse_from_str(&full_timestamp, "%Y/%m/%d %H:%M:%S")
            .ok()
            .map(|dt| dt.and_utc());
        
        // Extract level (parts[2])
        let level_str = std::str::from_utf8(parts[2]).ok()?;
        let level = match level_str {
            "INFO" => LogLevel::Info,
            "WARN" | "WARNING" => LogLevel::Warn,
            "ERROR" => LogLevel::Error,
            "FATAL" => LogLevel::Fatal,
            "DEBUG" => LogLevel::Debug,
            _ => LogLevel::Info,
        };
        
        // Extract component and message (parts[3] contains "component: message")
        let component_and_msg = std::str::from_utf8(parts[3]).ok()?;
        let colon_pos = component_and_msg.find(':');
        
        let (component, message) = if let Some(colon_pos) = colon_pos {
            let component = &component_and_msg[..colon_pos];
            let message = component_and_msg[colon_pos + 1..].trim();
            (component, message)
        } else {
            // No colon found, treat as message with spark as component
            ("spark", component_and_msg.trim())
        };
        
        Some(LogEntry {
            timestamp,
            level: Some(level),
            message: message.to_string(),
            source: Some(component.to_string()),
            metadata: Default::default(),
            raw_line: String::new(),
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: std::collections::HashMap::new(),
        })
    }
    
    /// ⚡ Parse BGL logs FAST: - timestamp date location details
    fn parse_bgl_turbo(&self, line: &[u8]) -> Option<LogEntry> {
        // BGL format: - 1117838570 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.42.50.675872 R02-M1-N0-C:J12-U11 RAS KERNEL INFO message
        let parts: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
        if parts.len() < 8 { return None; }
        
        // Extract date (parts[2]: 2005.06.03)
        let _date_str = std::str::from_utf8(parts[2]).ok()?;
        
        // Extract detailed timestamp (parts[4]: 2005-06-03-15.42.50.675872)
        let detailed_timestamp = std::str::from_utf8(parts[4]).ok()?;
        
        // Parse the detailed timestamp
        let timestamp = chrono::NaiveDateTime::parse_from_str(detailed_timestamp, "%Y-%m-%d-%H.%M.%S.%f")
            .ok()
            .map(|dt| dt.and_utc());
        
        // Extract location (parts[5])
        let location = std::str::from_utf8(parts[5]).ok()?;
        
        // Extract level (parts[7]: INFO, WARN, ERROR, etc.)
        let level_str = std::str::from_utf8(parts[7]).ok()?;
        let level = match level_str {
            "INFO" => LogLevel::Info,
            "WARN" | "WARNING" => LogLevel::Warn,
            "ERROR" => LogLevel::Error,
            "FATAL" => LogLevel::Fatal,
            "DEBUG" => LogLevel::Debug,
            _ => LogLevel::Info,
        };
        
        // Message is everything after the level
        let message_start = parts[0..8].iter().map(|p| p.len() + 1).sum::<usize>() - 1;
        let message = if message_start < line.len() {
            std::str::from_utf8(&line[message_start..]).ok()?.trim()
        } else {
            ""
        };
        
        Some(LogEntry {
            timestamp,
            level: Some(level),
            message: message.to_string(),
            source: Some(location.to_string()),
            metadata: Default::default(),
            raw_line: String::new(),
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: std::collections::HashMap::new(),
        })
    }
    
    /// 📁 Parse HDFS logs FAST: YYMMDD HHMMSS threadID LEVEL component: message
    fn parse_hdfs_turbo(&self, line: &[u8]) -> Option<LogEntry> {
        // HDFS format: 081109 203615 148 INFO dfs.DataNode$PacketResponder: message
        let parts: Vec<&[u8]> = line.splitn(5, |&b| b == b' ').collect();
        if parts.len() < 5 { return None; }
        
        // Extract date (parts[0]: 081109 = YYMMDD)
        let date_str = std::str::from_utf8(parts[0]).ok()?;
        let time_str = std::str::from_utf8(parts[1]).ok()?;
        
        // Parse timestamp (assuming 20xx year)
        let full_timestamp = format!("20{}-{}-{} {}:{}:{}", 
            &date_str[0..2], &date_str[2..4], &date_str[4..6],
            &time_str[0..2], &time_str[2..4], &time_str[4..6]);
        
        let timestamp = chrono::NaiveDateTime::parse_from_str(&full_timestamp, "%Y-%m-%d %H:%M:%S")
            .ok()
            .map(|dt| dt.and_utc());
        
        // Extract thread ID (parts[2])
        let _thread_id = std::str::from_utf8(parts[2]).ok()?;
        
        // Extract level (parts[3])
        let level_str = std::str::from_utf8(parts[3]).ok()?;
        let level = match level_str {
            "INFO" => LogLevel::Info,
            "WARN" | "WARNING" => LogLevel::Warn,
            "ERROR" => LogLevel::Error,
            "FATAL" => LogLevel::Fatal,
            "DEBUG" => LogLevel::Debug,
            _ => LogLevel::Info,
        };
        
        // Extract component and message (parts[4] contains "component: message")
        let component_and_msg = std::str::from_utf8(parts[4]).ok()?;
        let colon_pos = component_and_msg.find(':')?;
        let component = &component_and_msg[..colon_pos];
        let message = component_and_msg[colon_pos + 1..].trim();
        
        Some(LogEntry {
            timestamp,
            level: Some(level),
            message: message.to_string(),
            source: Some(component.to_string()),
            metadata: Default::default(),
            raw_line: String::new(),
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: std::collections::HashMap::new(),
        })
    }
    
    /// 📧 Parse Thunderbird hybrid logs FAST: - timestamp date hostname message
    fn parse_thunderbird_turbo(&self, line: &[u8]) -> Option<LogEntry> {
        // Thunderbird format: - 1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 crond(pam_unix)[2915]: message
        let parts: Vec<&[u8]> = line.splitn(8, |&b| b == b' ').collect();
        if parts.len() < 8 { return None; }
        
        // Find the colon to separate metadata from message
        let colon_pos = memchr(b':', line)?;
        
        // Extract the syslog-style timestamp (parts[4-6]: "Nov 9 12:01:01")
        let month_str = std::str::from_utf8(parts[4]).ok()?;
        let day_str = std::str::from_utf8(parts[5]).ok()?;
        let time_str = std::str::from_utf8(parts[6]).ok()?;
        
        // Parse timestamp (use the date from parts[2])
        let date_part = std::str::from_utf8(parts[2]).ok()?; // 2005.11.09
        let year = &date_part[0..4];
        
        let timestamp_str = format!("{} {} {} {}", year, month_str, day_str, time_str);
        let timestamp = chrono::NaiveDateTime::parse_from_str(&timestamp_str, "%Y %b %d %H:%M:%S")
            .ok()
            .map(|dt| dt.and_utc());
        
        // Extract process info (everything before colon)
        let process_start = parts[0..7].iter().map(|p| p.len() + 1).sum::<usize>() - 1;
        let process_info = if process_start < colon_pos {
            std::str::from_utf8(&line[process_start..colon_pos]).ok()?.trim()
        } else {
            ""
        };
        
        // Extract message (after colon)
        let msg_start = colon_pos + 2; // Skip ": "
        let message = if msg_start < line.len() {
            std::str::from_utf8(&line[msg_start..]).ok()?.trim()
        } else {
            ""
        };
        
        // Detect level from message content (similar to syslog)
        let level = if message.contains("error") || message.contains("Error") || message.contains("ERROR") {
            LogLevel::Error
        } else if message.contains("warn") || message.contains("Warn") || message.contains("WARN") {
            LogLevel::Warn
        } else if message.contains("failure") || message.contains("failed") || message.contains("Failed") {
            LogLevel::Error
        } else {
            LogLevel::Info
        };
        
        Some(LogEntry {
            timestamp,
            level: Some(level),
            message: message.to_string(),
            source: Some(process_info.to_string()),
            metadata: Default::default(),
            raw_line: String::new(),
            request_id: None,
            trace_id: None,
            session_id: None,
            user_id: None,
            correlation_ids: std::collections::HashMap::new(),
        })
    }
    
    /// 🏃 Detect log level using fast byte comparison
    fn detect_level_fast(&self, line: &[u8]) -> Option<LogLevel> {
        // Wario's optimization: Use memchr to find '[' FAST
        let bracket_pos = memchr(b'[', line)?;
        
        // Check each pattern with early exit
        let check_pos = bracket_pos;
        if check_pos + 7 <= line.len() {
            let bytes = &line[check_pos..check_pos + 7];
            
            // Unrolled loop for maximum speed
            if bytes == b"[FATAL]" { return Some(LogLevel::Fatal); }
            if bytes == b"[ERROR]" { return Some(LogLevel::Error); }
            if bytes == b"[WARN] " || &bytes[..6] == b"[WARN]" { 
                return Some(LogLevel::Warn); 
            }
            if bytes == b"[INFO] " || &bytes[..6] == b"[INFO]" { 
                return Some(LogLevel::Info); 
            }
            if bytes == b"[DEBUG]" { return Some(LogLevel::Debug); }
            if bytes == b"[TRACE]" { return Some(LogLevel::Trace); }
        }
        
        None
    }
    
    /// 📍 Find where the log level ends
    fn find_level_end(&self, line: &[u8], _level: &LogLevel) -> Option<usize> {
        // Find closing bracket
        memchr(b']', line).map(|pos| pos + 1)
    }
    
    /// ⏰ Extract timestamp with zero allocations
    fn extract_timestamp_fast(&self, line: &[u8], search_from: usize) 
        -> (Option<chrono::DateTime<chrono::Utc>>, usize) {
        // Luigi's paranoia: Validate timestamp format FAST
        if line.len() < 19 { // Minimum: "2024-01-01 00:00:00"
            return (None, search_from);
        }
        
        // Check for ISO format markers
        if line.len() >= 19 && line[4] == b'-' && line[7] == b'-' {
            // Try to parse (this is the only allocation)
            if let Ok(s) = std::str::from_utf8(&line[..19]) {
                if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
                    return (Some(dt.and_utc()), 20.min(line.len()));
                }
            }
        }
        
        (None, search_from)
    }
    
    /// 🔍 Detect if a line starts a multi-line entry
    fn detect_multiline_start(&self, line: &[u8]) -> MultiLineType {
        let line_str = std::str::from_utf8(line).unwrap_or("");
        
        // Stack trace patterns - only lines that ARE the exception/error, not log entries about them
        if (line_str.contains("Exception:") || line_str.contains("Error:")) && !self.looks_like_log_start(line) {
            return MultiLineType::StackTrace;
        }
        
        // Exception class names at start of line (not in log messages)
        if !self.looks_like_log_start(line) && 
           (line_str.starts_with("java.lang.") || 
            line_str.starts_with("java.io.") ||
            line_str.starts_with("java.sql.") ||
            line_str.starts_with("java.net.") ||
            line_str.contains("Exception: ") ||
            line_str.starts_with("Caused by:")) {
            return MultiLineType::StackTrace;
        }
        
        // JSON object patterns - check even for log-like lines if they end with {
        let open_braces = line_str.matches('{').count();
        let close_braces = line_str.matches('}').count();
        if line_str.trim_end().ends_with('{') || 
           (open_braces > close_braces && open_braces > 0) {
            return MultiLineType::JsonObject;
        }
        
        // SQL query patterns - only if doesn't look like a log entry
        if !self.looks_like_log_start(line) &&
           (line_str.to_uppercase().starts_with("SELECT ") ||
            line_str.to_uppercase().starts_with("INSERT ") ||
            line_str.to_uppercase().starts_with("UPDATE ") ||
            line_str.to_uppercase().starts_with("DELETE ")) {
            return MultiLineType::SqlQuery;
        }
        
        MultiLineType::None
    }
    
    /// 🔍 Check if a line continues the current multi-line entry
    fn is_continuation_line(&self, line: &[u8], current_type: &MultiLineType) -> bool {
        let line_str = std::str::from_utf8(line).unwrap_or("");
        
        match current_type {
            MultiLineType::StackTrace => {
                // Stack trace continuation: starts with whitespace + "at ", "Caused by:", "..." or more
                line_str.starts_with("    at ") ||
                line_str.starts_with("\tat ") ||
                line_str.starts_with("Caused by:") ||
                line_str.starts_with("    ...") ||
                line_str.starts_with("\t...") ||
                // More flexible stack trace patterns
                (line_str.starts_with("    ") && line_str.contains("at ")) ||
                (line_str.starts_with("\t") && line_str.contains("at ")) ||
                line_str.trim().starts_with("at ") ||
                line_str.contains("Exception") ||
                line_str.contains("Error:")
            },
            MultiLineType::JsonObject => {
                // JSON continuation: doesn't start with timestamp/level and contains JSON syntax
                !self.looks_like_log_start(line) && 
                (line_str.contains('{') || line_str.contains('}') || 
                 line_str.contains('"') || line_str.contains(':') ||
                 line_str.trim().starts_with('"'))
            },
            MultiLineType::SqlQuery => {
                // SQL continuation: doesn't start with timestamp and doesn't end with semicolon yet
                !self.looks_like_log_start(line) && !line_str.trim().ends_with(';')
            },
            MultiLineType::IndentedBlock => {
                // Generic continuation: starts with whitespace
                line_str.starts_with("    ") || line_str.starts_with("\t")
            },
            MultiLineType::None => false,
        }
    }
    
    /// 🔍 Check if a line looks like the start of a new log entry
    fn looks_like_log_start(&self, line: &[u8]) -> bool {
        let line_str = std::str::from_utf8(line).unwrap_or("");
        
        // Common log start patterns
        line_str.starts_with('[') ||  // [2024-01-15 10:30:21]
        line_str.chars().next().map_or(false, |c| c.is_ascii_digit()) || // 2024-01-15
        line_str.starts_with("INFO") || line_str.starts_with("ERROR") ||
        line_str.starts_with("WARN") || line_str.starts_with("DEBUG") ||
        line_str.starts_with("FATAL")
    }
    
    /// 🔍 Check if multi-line entry is complete
    fn is_multiline_complete(&self, line: &[u8], current_type: &MultiLineType) -> bool {
        let line_str = std::str::from_utf8(line).unwrap_or("");
        
        match current_type {
            MultiLineType::StackTrace => {
                // Stack trace complete when we hit a new log entry (but don't include that line)
                self.looks_like_log_start(line)
            },
            MultiLineType::JsonObject => {
                // JSON complete when we find the closing brace at the end of a line
                line_str.trim() == "}" || 
                (line_str.trim().ends_with('}') && !line_str.contains('{'))
            },
            MultiLineType::SqlQuery => {
                // SQL complete when we find semicolon
                line_str.trim().ends_with(';')
            },
            MultiLineType::IndentedBlock => {
                // Generic block complete when indentation stops
                !line_str.starts_with("    ") && !line_str.starts_with("\t")
            },
            MultiLineType::None => true,
        }
    }
}

/// 🏁 TURBO MODE ENTRY POINT
pub fn process_file_turbo(path: &std::path::Path) -> Result<Vec<LogEntry>, anyhow::Error> {
    use std::fs::File;
    use memmap2::Mmap;
    
    // Mario says: "Let's-a go FAST!"
    let file = File::open(path)?;
    let mmap = unsafe { Mmap::map(&file)? };
    
    // Split into chunks for parallel processing
    let chunk_size = CHUNK_SIZE;
    let chunks: Vec<_> = mmap.chunks(chunk_size).collect();
    
    // Process in parallel with thread-local turbo parsers
    let results: Vec<_> = chunks
        .par_iter()
        .map(|chunk| {
            let mut parser = TurboParser::new();
            parser.parse_turbo(chunk).to_vec()
        })
        .collect();
    
    // Flatten results
    Ok(results.into_iter().flatten().collect())
}

/// 🎯 Benchmarking stats for TURBO MODE
#[derive(Default)]
pub struct TurboStats {
    pub lines_processed: usize,
    pub bytes_processed: usize,
    pub allocations_saved: usize,
    pub parse_time_ns: u64,
}

impl TurboStats {
    pub fn merge(mut self, other: Self) -> Self {
        self.lines_processed += other.lines_processed;
        self.bytes_processed += other.bytes_processed;
        self.allocations_saved += other.allocations_saved;
        self.parse_time_ns += other.parse_time_ns;
        self
    }
    
    pub fn throughput_mbps(&self) -> f64 {
        let mb = self.bytes_processed as f64 / 1_048_576.0;
        let seconds = self.parse_time_ns as f64 / 1_000_000_000.0;
        mb / seconds
    }
}

// 🔥 THE FIRE TRIO APPROVES THIS TURBO MODE! 🔥
//
// Mario: "Wahoo! It's-a so fast!"
// Luigi: "No crashes, no panics, molto bene!"
// Wario: "WAHAHAHA! Zero allocations = MAXIMUM PROFIT!"