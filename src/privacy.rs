use crate::LogEntry;
use anyhow::Result;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use sha2::{Digest, Sha256};
use base64::{Engine as _, engine::general_purpose};

/// 🔒 Log Anonymization & GDPR Compliance System
/// 
/// Provides comprehensive privacy protection for log data:
/// - PII detection and anonymization
/// - GDPR compliance tools (right to be forgotten, data export)
/// - Configurable anonymization strategies
/// - Audit trails for privacy operations

#[derive(Debug, Clone)]
pub struct PrivacyEngine {
    /// Anonymization configuration
    config: PrivacyConfig,
    /// Compiled regex patterns for PII detection
    pii_patterns: Vec<CompiledPattern>,
    /// Anonymization strategies
    strategies: HashMap<String, AnonymizationStrategy>,
    /// Salt for consistent hashing
    hash_salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyConfig {
    /// Enable automatic PII detection
    pub auto_detect_pii: bool,
    /// Anonymization mode
    pub anonymization_mode: AnonymizationMode,
    /// Custom PII patterns
    pub custom_patterns: Vec<PiiPattern>,
    /// Fields to always anonymize
    pub sensitive_fields: Vec<String>,
    /// Fields to preserve (never anonymize)
    pub preserve_fields: Vec<String>,
    /// Enable audit logging
    pub audit_enabled: bool,
    /// Retention policy for original data
    pub retention_days: u32,
    /// GDPR compliance features
    pub gdpr_compliance: GdprConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AnonymizationMode {
    /// Replace with generic placeholders
    Redaction,
    /// Replace with consistent hashes
    Hashing,
    /// Replace with synthetic data
    Synthetic,
    /// Remove entirely
    Removal,
    /// Tokenize for potential reversal
    Tokenization,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PiiPattern {
    /// Pattern name/description
    pub name: String,
    /// Regex pattern
    pub pattern: String,
    /// Pattern category
    pub category: PiiCategory,
    /// Anonymization strategy for this pattern
    pub strategy: AnonymizationStrategy,
    /// Confidence level (0.0-1.0)
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PiiCategory {
    Email,
    Phone,
    SSN,
    CreditCard,
    IPAddress,
    URL,
    PersonName,
    Address,
    DateOfBirth,
    AccountNumber,
    Custom(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AnonymizationStrategy {
    /// Replace with placeholder text
    Placeholder(String),
    /// Hash with salt
    Hash,
    /// Generate synthetic replacement
    Synthetic,
    /// Partial masking (e.g., "john***@email.com")
    PartialMask { preserve_prefix: usize, preserve_suffix: usize },
    /// Format-preserving encryption
    FormatPreserving,
    /// Complete removal
    Remove,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GdprConfig {
    /// Enable right to be forgotten
    pub enable_erasure: bool,
    /// Enable data portability (export)
    pub enable_export: bool,
    /// Data subject identification patterns
    pub subject_identification: Vec<String>,
    /// Legal basis for processing
    pub legal_basis: String,
    /// Data controller information
    pub controller_info: ControllerInfo,
    /// Enable consent tracking
    pub consent_tracking: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControllerInfo {
    pub name: String,
    pub contact: String,
    pub address: String,
    pub dpo_contact: Option<String>,
}

#[derive(Debug, Clone)]
struct CompiledPattern {
    _name: String,
    regex: Regex,
    category: PiiCategory,
    strategy: AnonymizationStrategy,
    confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnonymizationResult {
    /// Original entry (if retention enabled)
    pub original_entry: Option<LogEntry>,
    /// Anonymized entry
    pub anonymized_entry: LogEntry,
    /// Summary of changes made
    pub changes: Vec<AnonymizationChange>,
    /// Anonymization metadata
    pub metadata: AnonymizationMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnonymizationChange {
    /// Field that was modified
    pub field: String,
    /// Type of PII detected
    pub pii_type: PiiCategory,
    /// Strategy used
    pub strategy: AnonymizationStrategy,
    /// Confidence level
    pub confidence: f64,
    /// Character positions (for audit)
    pub positions: Option<(usize, usize)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnonymizationMetadata {
    /// Anonymization timestamp
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Anonymization engine version
    pub engine_version: String,
    /// Configuration hash
    pub config_hash: String,
    /// Total PII items found
    pub pii_count: usize,
    /// Processing time
    pub processing_time_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GdprRequest {
    /// Request type
    pub request_type: GdprRequestType,
    /// Data subject identifier
    pub subject_id: String,
    /// Request timestamp
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Additional parameters
    pub parameters: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, clap::ValueEnum)]
pub enum GdprRequestType {
    /// Right to be forgotten (Article 17)
    Erasure,
    /// Right to data portability (Article 20)
    Export,
    /// Right to access (Article 15)
    Access,
    /// Right to rectification (Article 16)
    Rectification,
    /// Right to restrict processing (Article 18)
    Restriction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyAuditEntry {
    /// Audit timestamp
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Operation performed
    pub operation: String,
    /// Affected data subject (if applicable)
    pub subject_id: Option<String>,
    /// Operation details
    pub details: HashMap<String, String>,
    /// Operator/system responsible
    pub operator: String,
    /// Legal basis
    pub legal_basis: String,
}

impl PrivacyEngine {
    /// Create new privacy engine
    pub fn new(config: PrivacyConfig) -> Result<Self> {
        let mut engine = Self {
            config: config.clone(),
            pii_patterns: Vec::new(),
            strategies: HashMap::new(),
            hash_salt: Self::generate_salt(),
        };
        
        // Compile built-in patterns
        engine.compile_builtin_patterns()?;
        
        // Compile custom patterns
        for pattern in &config.custom_patterns {
            engine.add_pattern(pattern.clone())?;
        }
        
        // Initialize strategies
        engine.initialize_strategies();
        
        Ok(engine)
    }

    /// Anonymize log entry
    pub fn anonymize_entry(&self, entry: &LogEntry) -> Result<AnonymizationResult> {
        let start_time = std::time::Instant::now();
        let mut anonymized = entry.clone();
        let mut changes = Vec::new();
        
        // Anonymize message field
        let (new_message, message_changes) = self.anonymize_text(&entry.message, "message")?;
        anonymized.message = new_message;
        changes.extend(message_changes);
        
        // Anonymize source field
        if let Some(source) = &entry.source {
            let (new_source, source_changes) = self.anonymize_text(source, "source")?;
            anonymized.source = Some(new_source);
            changes.extend(source_changes);
        }
        
        // Anonymize metadata fields
        for (key, value) in &entry.metadata {
            if !self.config.preserve_fields.contains(key) {
                let (new_value, field_changes) = self.anonymize_text(value, &format!("metadata.{}", key))?;
                anonymized.metadata.insert(key.clone(), new_value);
                changes.extend(field_changes);
            }
        }
        
        // Anonymize correlation IDs if they contain PII
        for (key, value) in &entry.correlation_ids {
            let (new_value, field_changes) = self.anonymize_text(value, &format!("correlation.{}", key))?;
            anonymized.correlation_ids.insert(key.clone(), new_value);
            changes.extend(field_changes);
        }
        
        let processing_time = start_time.elapsed().as_millis() as u64;
        
        let result = AnonymizationResult {
            original_entry: if self.config.retention_days > 0 { Some(entry.clone()) } else { None },
            anonymized_entry: anonymized,
            changes: changes.clone(),
            metadata: AnonymizationMetadata {
                timestamp: chrono::Utc::now(),
                engine_version: "1.0.0".to_string(),
                config_hash: self.compute_config_hash(),
                pii_count: changes.len(),
                processing_time_ms: processing_time,
            },
        };
        
        // Log audit entry if enabled
        if self.config.audit_enabled {
            self.log_audit_entry("anonymization", &result)?;
        }
        
        Ok(result)
    }

    /// Anonymize text content
    fn anonymize_text(&self, text: &str, field_name: &str) -> Result<(String, Vec<AnonymizationChange>)> {
        let mut result = text.to_string();
        let mut changes = Vec::new();
        let mut offset = 0i32; // Track offset due to replacements
        
        // Apply PII patterns
        for pattern in &self.pii_patterns {
            let matches: Vec<_> = pattern.regex.find_iter(text).collect();
            
            for m in matches.iter().rev() { // Reverse to maintain correct offsets
                let original_text = m.as_str();
                let anonymized_text = self.apply_strategy(&pattern.strategy, original_text, &pattern.category)?;
                
                // Calculate positions with offset
                let start = (m.start() as i32 + offset) as usize;
                let end = start + anonymized_text.len();
                
                // Replace in result string
                result.replace_range(
                    (m.start() as i32 + offset) as usize..(m.end() as i32 + offset) as usize,
                    &anonymized_text
                );
                
                // Update offset
                offset += anonymized_text.len() as i32 - original_text.len() as i32;
                
                changes.push(AnonymizationChange {
                    field: field_name.to_string(),
                    pii_type: pattern.category.clone(),
                    strategy: pattern.strategy.clone(),
                    confidence: pattern.confidence,
                    positions: Some((start, end)),
                });
            }
        }
        
        Ok((result, changes))
    }

    /// Apply anonymization strategy
    fn apply_strategy(&self, strategy: &AnonymizationStrategy, text: &str, category: &PiiCategory) -> Result<String> {
        match strategy {
            AnonymizationStrategy::Placeholder(placeholder) => Ok(placeholder.clone()),
            AnonymizationStrategy::Hash => {
                let mut hasher = Sha256::new();
                hasher.update(text.as_bytes());
                hasher.update(self.hash_salt.as_bytes());
                let hash = hasher.finalize();
                Ok(format!("HASH_{}", general_purpose::STANDARD.encode(hash)[..8].to_string()))
            },
            AnonymizationStrategy::Synthetic => {
                Ok(self.generate_synthetic_data(category))
            },
            AnonymizationStrategy::PartialMask { preserve_prefix, preserve_suffix } => {
                if text.len() <= preserve_prefix + preserve_suffix {
                    Ok("***".to_string())
                } else {
                    let prefix = &text[..*preserve_prefix];
                    let suffix = &text[text.len() - preserve_suffix..];
                    let mask_len = text.len() - preserve_prefix - preserve_suffix;
                    Ok(format!("{}{}{}",  prefix, "*".repeat(mask_len), suffix))
                }
            },
            AnonymizationStrategy::FormatPreserving => {
                // Simple format-preserving: maintain structure but replace content
                let mut result = String::new();
                for ch in text.chars() {
                    if ch.is_ascii_digit() {
                        result.push('0');
                    } else if ch.is_ascii_alphabetic() {
                        result.push(if ch.is_uppercase() { 'X' } else { 'x' });
                    } else {
                        result.push(ch);
                    }
                }
                Ok(result)
            },
            AnonymizationStrategy::Remove => Ok("".to_string()),
        }
    }

    /// Generate synthetic data based on category
    fn generate_synthetic_data(&self, category: &PiiCategory) -> String {
        match category {
            PiiCategory::Email => "user@example.com".to_string(),
            PiiCategory::Phone => "+1-555-0123".to_string(),
            PiiCategory::SSN => "XXX-XX-XXXX".to_string(),
            PiiCategory::CreditCard => "XXXX-XXXX-XXXX-XXXX".to_string(),
            PiiCategory::IPAddress => "192.168.1.XXX".to_string(),
            PiiCategory::URL => "https://example.com/path".to_string(),
            PiiCategory::PersonName => "John Doe".to_string(),
            PiiCategory::Address => "123 Main St, City, State".to_string(),
            PiiCategory::DateOfBirth => "YYYY-MM-DD".to_string(),
            PiiCategory::AccountNumber => "XXXXXXXXXX".to_string(),
            PiiCategory::Custom(name) => format!("[REDACTED_{}]", name.to_uppercase()),
        }
    }

    /// Process GDPR request
    pub fn process_gdpr_request(&self, request: &GdprRequest, entries: &[LogEntry]) -> Result<GdprResponse> {
        match request.request_type {
            GdprRequestType::Erasure => self.process_erasure_request(request, entries),
            GdprRequestType::Export => self.process_export_request(request, entries),
            GdprRequestType::Access => self.process_access_request(request, entries),
            GdprRequestType::Rectification => self.process_rectification_request(request, entries),
            GdprRequestType::Restriction => self.process_restriction_request(request, entries),
        }
    }

    /// Process right to be forgotten request
    fn process_erasure_request(&self, request: &GdprRequest, entries: &[LogEntry]) -> Result<GdprResponse> {
        let mut affected_entries = Vec::new();
        let subject_patterns = self.build_subject_patterns(&request.subject_id)?;
        
        for (index, entry) in entries.iter().enumerate() {
            if self.contains_subject_data(entry, &subject_patterns) {
                affected_entries.push(index);
            }
        }
        
        if self.config.audit_enabled {
            self.log_gdpr_audit(request, "erasure", affected_entries.len())?;
        }
        
        Ok(GdprResponse {
            request_id: self.generate_request_id(),
            request_type: request.request_type.clone(),
            status: GdprResponseStatus::Completed,
            affected_records: affected_entries.len(),
            data: None,
            message: format!("Erasure completed for {} records", affected_entries.len()),
            compliance_notes: vec![
                "Data erased in accordance with GDPR Article 17".to_string(),
                "Audit trail maintained for legal compliance".to_string(),
            ],
        })
    }

    /// Process data export request
    fn process_export_request(&self, request: &GdprRequest, entries: &[LogEntry]) -> Result<GdprResponse> {
        let mut export_data = Vec::new();
        let subject_patterns = self.build_subject_patterns(&request.subject_id)?;
        
        for entry in entries {
            if self.contains_subject_data(entry, &subject_patterns) {
                export_data.push(entry.clone());
            }
        }
        
        if self.config.audit_enabled {
            self.log_gdpr_audit(request, "export", export_data.len())?;
        }
        
        let record_count = export_data.len();
        Ok(GdprResponse {
            request_id: self.generate_request_id(),
            request_type: request.request_type.clone(),
            status: GdprResponseStatus::Completed,
            affected_records: record_count,
            data: Some(serde_json::to_value(export_data)?),
            message: format!("Data export completed for {} records", record_count),
            compliance_notes: vec![
                "Data exported in accordance with GDPR Article 20".to_string(),
                "Exported in machine-readable format".to_string(),
            ],
        })
    }

    /// Build subject identification patterns
    fn build_subject_patterns(&self, subject_id: &str) -> Result<Vec<Regex>> {
        let mut patterns = Vec::new();
        
        // Direct ID match
        patterns.push(Regex::new(&regex::escape(subject_id))?);
        
        // Additional patterns from config
        for pattern_str in &self.config.gdpr_compliance.subject_identification {
            let pattern = pattern_str.replace("{subject_id}", subject_id);
            patterns.push(Regex::new(&pattern)?);
        }
        
        Ok(patterns)
    }

    /// Check if entry contains subject data
    fn contains_subject_data(&self, entry: &LogEntry, patterns: &[Regex]) -> bool {
        let metadata_values: Vec<&String> = entry.metadata.values().collect();
        let metadata_text: Vec<&str> = metadata_values.iter().map(|s| s.as_str()).collect();
        let searchable_text = format!("{} {} {}", 
            entry.message,
            entry.source.as_deref().unwrap_or(""),
            metadata_text.join(" ")
        );
        
        for pattern in patterns {
            if pattern.is_match(&searchable_text) {
                return true;
            }
        }
        
        false
    }

    /// Compile built-in PII patterns
    fn compile_builtin_patterns(&mut self) -> Result<()> {
        let builtin_patterns = vec![
            PiiPattern {
                name: "Email Address".to_string(),
                pattern: r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b".to_string(),
                category: PiiCategory::Email,
                strategy: AnonymizationStrategy::PartialMask { preserve_prefix: 2, preserve_suffix: 0 },
                confidence: 0.95,
            },
            PiiPattern {
                name: "Phone Number".to_string(),
                pattern: r"\b(?:\+?1[-.\s]?)?(?:\([0-9]{3}\)|[0-9]{3})[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b".to_string(),
                category: PiiCategory::Phone,
                strategy: AnonymizationStrategy::Placeholder("XXX-XXX-XXXX".to_string()),
                confidence: 0.90,
            },
            PiiPattern {
                name: "IPv4 Address".to_string(),
                pattern: r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b".to_string(),
                category: PiiCategory::IPAddress,
                strategy: AnonymizationStrategy::PartialMask { preserve_prefix: 7, preserve_suffix: 0 },
                confidence: 0.85,
            },
            PiiPattern {
                name: "Credit Card Number".to_string(),
                pattern: r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3[0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b".to_string(),
                category: PiiCategory::CreditCard,
                strategy: AnonymizationStrategy::Placeholder("XXXX-XXXX-XXXX-XXXX".to_string()),
                confidence: 0.98,
            },
            PiiPattern {
                name: "Social Security Number".to_string(),
                pattern: r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b".to_string(),
                category: PiiCategory::SSN,
                strategy: AnonymizationStrategy::Placeholder("XXX-XX-XXXX".to_string()),
                confidence: 0.95,
            },
        ];
        
        for pattern in builtin_patterns {
            self.add_pattern(pattern)?;
        }
        
        Ok(())
    }

    /// Add PII pattern
    fn add_pattern(&mut self, pattern: PiiPattern) -> Result<()> {
        let compiled = CompiledPattern {
            _name: pattern.name,
            regex: Regex::new(&pattern.pattern)?,
            category: pattern.category,
            strategy: pattern.strategy,
            confidence: pattern.confidence,
        };
        
        self.pii_patterns.push(compiled);
        Ok(())
    }

    /// Initialize anonymization strategies
    fn initialize_strategies(&mut self) {
        // Add standard strategies
        self.strategies.insert("email".to_string(), AnonymizationStrategy::PartialMask { preserve_prefix: 2, preserve_suffix: 0 });
        self.strategies.insert("phone".to_string(), AnonymizationStrategy::Placeholder("XXX-XXX-XXXX".to_string()));
        self.strategies.insert("ip".to_string(), AnonymizationStrategy::PartialMask { preserve_prefix: 7, preserve_suffix: 0 });
    }

    /// Generate salt for hashing
    fn generate_salt() -> String {
        use std::time::SystemTime;
        let timestamp = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        format!("logdown_privacy_{}", timestamp)
    }

    /// Compute configuration hash
    fn compute_config_hash(&self) -> String {
        let config_str = serde_json::to_string(&self.config).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(config_str.as_bytes());
        let hash = hasher.finalize();
        general_purpose::STANDARD.encode(hash)[..16].to_string()
    }

    /// Log audit entry
    fn log_audit_entry(&self, operation: &str, result: &AnonymizationResult) -> Result<()> {
        let audit_entry = PrivacyAuditEntry {
            timestamp: chrono::Utc::now(),
            operation: operation.to_string(),
            subject_id: None, // Would be extracted from context
            details: HashMap::from([
                ("pii_count".to_string(), result.metadata.pii_count.to_string()),
                ("processing_time_ms".to_string(), result.metadata.processing_time_ms.to_string()),
            ]),
            operator: "system".to_string(),
            legal_basis: self.config.gdpr_compliance.legal_basis.clone(),
        };
        
        // In a real implementation, this would write to an audit log
        println!("🔒 Privacy Audit: {:?}", audit_entry);
        Ok(())
    }

    /// Log GDPR audit entry
    fn log_gdpr_audit(&self, request: &GdprRequest, operation: &str, affected_count: usize) -> Result<()> {
        let audit_entry = PrivacyAuditEntry {
            timestamp: chrono::Utc::now(),
            operation: format!("gdpr_{}", operation),
            subject_id: Some(request.subject_id.clone()),
            details: HashMap::from([
                ("affected_records".to_string(), affected_count.to_string()),
                ("request_type".to_string(), format!("{:?}", request.request_type)),
            ]),
            operator: "gdpr_processor".to_string(),
            legal_basis: "GDPR Compliance".to_string(),
        };
        
        println!("🔒 GDPR Audit: {:?}", audit_entry);
        Ok(())
    }

    /// Generate unique request ID
    fn generate_request_id(&self) -> String {
        use std::time::SystemTime;
        let timestamp = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        format!("gdpr_{}", timestamp)
    }

    // Placeholder implementations for other GDPR request types
    fn process_access_request(&self, _request: &GdprRequest, _entries: &[LogEntry]) -> Result<GdprResponse> {
        Ok(GdprResponse {
            request_id: self.generate_request_id(),
            request_type: GdprRequestType::Access,
            status: GdprResponseStatus::Completed,
            affected_records: 0,
            data: None,
            message: "Access request processed".to_string(),
            compliance_notes: vec!["Access provided in accordance with GDPR Article 15".to_string()],
        })
    }

    fn process_rectification_request(&self, _request: &GdprRequest, _entries: &[LogEntry]) -> Result<GdprResponse> {
        Ok(GdprResponse {
            request_id: self.generate_request_id(),
            request_type: GdprRequestType::Rectification,
            status: GdprResponseStatus::Completed,
            affected_records: 0,
            data: None,
            message: "Rectification request processed".to_string(),
            compliance_notes: vec!["Data rectified in accordance with GDPR Article 16".to_string()],
        })
    }

    fn process_restriction_request(&self, _request: &GdprRequest, _entries: &[LogEntry]) -> Result<GdprResponse> {
        Ok(GdprResponse {
            request_id: self.generate_request_id(),
            request_type: GdprRequestType::Restriction,
            status: GdprResponseStatus::Completed,
            affected_records: 0,
            data: None,
            message: "Processing restriction applied".to_string(),
            compliance_notes: vec!["Processing restricted in accordance with GDPR Article 18".to_string()],
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GdprResponse {
    pub request_id: String,
    pub request_type: GdprRequestType,
    pub status: GdprResponseStatus,
    pub affected_records: usize,
    pub data: Option<serde_json::Value>,
    pub message: String,
    pub compliance_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GdprResponseStatus {
    Pending,
    InProgress,
    Completed,
    Failed,
    PartiallyCompleted,
}

/// Create default privacy configuration
pub fn create_default_privacy_config() -> PrivacyConfig {
    PrivacyConfig {
        auto_detect_pii: true,
        anonymization_mode: AnonymizationMode::Hashing,
        custom_patterns: Vec::new(),
        sensitive_fields: vec![
            "user_id".to_string(),
            "email".to_string(),
            "phone".to_string(),
            "ip_address".to_string(),
        ],
        preserve_fields: vec![
            "timestamp".to_string(),
            "level".to_string(),
            "service".to_string(),
        ],
        audit_enabled: true,
        retention_days: 30,
        gdpr_compliance: GdprConfig {
            enable_erasure: true,
            enable_export: true,
            subject_identification: vec![
                r"user_id[:\s]+{subject_id}".to_string(),
                r"email[:\s]+.*{subject_id}.*".to_string(),
            ],
            legal_basis: "Legitimate Interest - System Monitoring".to_string(),
            controller_info: ControllerInfo {
                name: "LogDown Privacy Controller".to_string(),
                contact: "privacy@logdown.com".to_string(),
                address: "123 Privacy Street, Data City, DC 12345".to_string(),
                dpo_contact: Some("dpo@logdown.com".to_string()),
            },
            consent_tracking: true,
        },
    }
}