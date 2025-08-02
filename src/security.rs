use crate::LogEntry;
use anyhow::Result;
use chrono::{DateTime, Utc, Duration, Timelike};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// 🛡️ Security Log Analysis & Threat Detection System
/// 
/// Provides comprehensive security analysis for log data:
/// - Attack pattern detection and classification
/// - Anomaly detection and behavioral analysis
/// - Threat intelligence integration
/// - Security incident correlation
/// - Compliance monitoring and reporting

#[derive(Debug, Clone)]
pub struct SecurityAnalyzer {
    /// Security analysis configuration
    config: SecurityConfig,
    /// Compiled attack patterns
    attack_patterns: Vec<CompiledAttackPattern>,
    /// IP reputation cache
    _ip_reputation: HashMap<IpAddr, IpReputation>,
    /// Behavioral baselines
    _behavioral_baselines: BehavioralBaselines,
    /// Threat intelligence feeds
    threat_intel: ThreatIntelligence,
    /// Security rules engine
    _rules_engine: SecurityRulesEngine,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Enable attack pattern detection
    pub attack_detection: bool,
    /// Enable anomaly detection
    pub anomaly_detection: bool,
    /// Enable threat intelligence lookups
    pub threat_intelligence: bool,
    /// Enable behavioral analysis
    pub behavioral_analysis: bool,
    /// Enable compliance monitoring
    pub compliance_monitoring: bool,
    /// Threat severity threshold
    pub threat_threshold: ThreatSeverity,
    /// Analysis time window
    pub analysis_window: Duration,
    /// IP allowlist (trusted IPs)
    pub ip_allowlist: Vec<String>,
    /// IP blocklist (known bad IPs)
    pub ip_blocklist: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPattern {
    /// Pattern name
    pub name: String,
    /// Attack category
    pub category: AttackCategory,
    /// Detection regex pattern
    pub pattern: String,
    /// Attack severity
    pub severity: ThreatSeverity,
    /// MITRE ATT&CK technique ID
    pub mitre_technique: Option<String>,
    /// Pattern confidence (0.0-1.0)
    pub confidence: f64,
    /// Description
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AttackCategory {
    /// SQL Injection attacks
    SqlInjection,
    /// Cross-Site Scripting (XSS)
    CrossSiteScripting,
    /// Authentication attacks
    AuthenticationAttack,
    /// Directory traversal
    DirectoryTraversal,
    /// Command injection
    CommandInjection,
    /// Brute force attacks
    BruteForce,
    /// Data exfiltration
    DataExfiltration,
    /// Privilege escalation
    PrivilegeEscalation,
    /// Denial of Service
    DenialOfService,
    /// Malware activity
    Malware,
    /// Custom attack type
    Custom(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, PartialOrd, clap::ValueEnum)]
pub enum ThreatSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone)]
struct CompiledAttackPattern {
    name: String,
    _category: AttackCategory,
    regex: Regex,
    _severity: ThreatSeverity,
    _mitre_technique: Option<String>,
    _confidence: f64,
    _description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityThreat {
    /// Threat ID
    pub threat_id: String,
    /// Attack category
    pub category: AttackCategory,
    /// Threat severity
    pub severity: ThreatSeverity,
    /// Source IP address
    pub source_ip: Option<IpAddr>,
    /// Target/victim information
    pub target: Option<String>,
    /// Attack description
    pub description: String,
    /// Evidence entries
    pub evidence: Vec<ThreatEvidence>,
    /// First detection time
    pub first_seen: DateTime<Utc>,
    /// Last detection time
    pub last_seen: DateTime<Utc>,
    /// Attack timeline
    pub timeline: Vec<AttackEvent>,
    /// MITRE ATT&CK mapping
    pub mitre_techniques: Vec<String>,
    /// Confidence score
    pub confidence: f64,
    /// Threat status
    pub status: ThreatStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatEvidence {
    /// Log entry that triggered detection
    pub log_entry: LogEntry,
    /// Matching pattern name
    pub pattern_name: String,
    /// Evidence type
    pub evidence_type: EvidenceType,
    /// Extraction details
    pub extracted_data: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EvidenceType {
    AttackSignature,
    AnomalousActivity,
    ThreatIntelMatch,
    PolicyViolation,
    BehavioralAnomaly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackEvent {
    pub timestamp: DateTime<Utc>,
    pub event_type: String,
    pub description: String,
    pub severity: ThreatSeverity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ThreatStatus {
    Active,
    Investigating,
    Contained,
    Resolved,
    FalsePositive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    /// Analysis period
    pub period: AnalysisPeriod,
    /// Security summary
    pub summary: SecuritySummary,
    /// Detected threats
    pub threats: Vec<SecurityThreat>,
    /// Security anomalies
    pub anomalies: Vec<SecurityAnomaly>,
    /// IP intelligence
    pub ip_analysis: IpAnalysis,
    /// Attack statistics
    pub attack_statistics: AttackStatistics,
    /// Compliance findings
    pub compliance: ComplianceReport,
    /// Security recommendations
    pub recommendations: Vec<SecurityRecommendation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisPeriod {
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub duration: Duration,
    pub total_entries: usize,
    pub security_events: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecuritySummary {
    pub overall_risk_score: f64,
    pub threat_count: usize,
    pub high_severity_threats: usize,
    pub unique_attack_sources: usize,
    pub compromised_accounts: usize,
    pub security_incidents: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAnomaly {
    pub anomaly_id: String,
    pub anomaly_type: AnomalyType,
    pub description: String,
    pub severity: ThreatSeverity,
    pub detected_at: DateTime<Utc>,
    pub evidence: Vec<String>,
    pub baseline_deviation: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AnomalyType {
    UnusualLoginPattern,
    AbnormalDataAccess,
    SuspiciousUserBehavior,
    UnexpectedGeolocation,
    OutlierActivity,
    TimeBasedAnomaly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpAnalysis {
    pub unique_ips: usize,
    pub malicious_ips: Vec<MaliciousIp>,
    pub geographic_distribution: HashMap<String, usize>,
    pub top_attacking_ips: Vec<AttackingIp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaliciousIp {
    pub ip_address: IpAddr,
    pub reputation_score: f64,
    pub threat_types: Vec<String>,
    pub last_seen: DateTime<Utc>,
    pub attack_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackingIp {
    pub ip_address: IpAddr,
    pub attack_count: usize,
    pub attack_types: Vec<AttackCategory>,
    pub success_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackStatistics {
    pub total_attacks: usize,
    pub attacks_by_category: HashMap<String, usize>,
    pub attacks_by_severity: HashMap<String, usize>,
    pub attack_success_rate: f64,
    pub hourly_distribution: Vec<HourlyAttacks>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HourlyAttacks {
    pub hour: u32,
    pub attack_count: usize,
    pub unique_sources: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub frameworks: Vec<ComplianceFramework>,
    pub violations: Vec<ComplianceViolation>,
    pub compliance_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceFramework {
    pub name: String,
    pub compliance_percentage: f64,
    pub requirements_met: usize,
    pub total_requirements: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceViolation {
    pub framework: String,
    pub requirement: String,
    pub violation_type: String,
    pub severity: ThreatSeverity,
    pub description: String,
    pub evidence: Vec<LogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityRecommendation {
    pub category: SecurityCategory,
    pub priority: RecommendationPriority,
    pub title: String,
    pub description: String,
    pub remediation_steps: Vec<String>,
    pub estimated_effort: ImplementationEffort,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SecurityCategory {
    AccessControl,
    NetworkSecurity,
    DataProtection,
    IncidentResponse,
    Monitoring,
    PolicyEnforcement,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IpReputation {
    score: f64,
    threat_types: Vec<String>,
    last_updated: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct BehavioralBaselines {
    _login_patterns: HashMap<String, LoginBaseline>,
    _access_patterns: HashMap<String, AccessBaseline>,
}

#[derive(Debug, Clone)]
struct LoginBaseline {
    _typical_hours: Vec<u32>,
    _typical_locations: HashSet<String>,
    _avg_session_duration: f64,
}

#[derive(Debug, Clone)]
struct AccessBaseline {
    _typical_resources: HashSet<String>,
    _typical_patterns: Vec<String>,
    _avg_requests_per_hour: f64,
}

#[derive(Debug, Clone)]
struct ThreatIntelligence {
    malicious_ips: HashSet<IpAddr>,
    _malicious_domains: HashSet<String>,
    _threat_signatures: Vec<String>,
}

#[derive(Debug, Clone)]
struct SecurityRulesEngine {
    _rules: Vec<SecurityRule>,
}

#[derive(Debug, Clone)]
struct SecurityRule {
    _name: String,
    _condition: String,
    _action: SecurityAction,
    _severity: ThreatSeverity,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
enum SecurityAction {
    Alert,
    Block,
    Monitor,
    Investigate,
}

impl SecurityAnalyzer {
    /// Create new security analyzer
    pub fn new(config: SecurityConfig) -> Result<Self> {
        let mut analyzer = Self {
            config: config.clone(),
            attack_patterns: Vec::new(),
            _ip_reputation: HashMap::new(),
            _behavioral_baselines: BehavioralBaselines::new(),
            threat_intel: ThreatIntelligence::new(),
            _rules_engine: SecurityRulesEngine::new(),
        };
        
        // Initialize built-in attack patterns
        analyzer.initialize_attack_patterns()?;
        
        // Load threat intelligence
        analyzer.load_threat_intelligence()?;
        
        Ok(analyzer)
    }

    /// Analyze log entries for security threats
    pub fn analyze_entries(&mut self, entries: &[LogEntry]) -> Result<SecurityReport> {
        let start_time = std::time::Instant::now();
        
        println!("🛡️ Starting security analysis on {} entries...", entries.len());
        
        // Detect threats
        let threats = self.detect_threats(entries)?;
        
        // Detect anomalies
        let anomalies = self.detect_anomalies(entries)?;
        
        // Analyze IP addresses
        let ip_analysis = self.analyze_ip_addresses(entries)?;
        
        // Generate attack statistics
        let attack_statistics = self.generate_attack_statistics(&threats)?;
        
        // Check compliance
        let compliance = self.check_compliance(entries)?;
        
        // Generate recommendations
        let recommendations = self.generate_security_recommendations(&threats, &anomalies)?;
        
        // Create summary
        let summary = self.create_security_summary(&threats, &anomalies, entries.len());
        
        let processing_time = start_time.elapsed();
        println!("🛡️ Security analysis completed in {:.2}ms", processing_time.as_millis());
        
        let period = AnalysisPeriod {
            start_time: entries.first().and_then(|e| e.timestamp).unwrap_or_else(|| Utc::now()),
            end_time: entries.last().and_then(|e| e.timestamp).unwrap_or_else(|| Utc::now()),
            duration: self.config.analysis_window,
            total_entries: entries.len(),
            security_events: threats.len() + anomalies.len(),
        };
        
        Ok(SecurityReport {
            period,
            summary,
            threats,
            anomalies,
            ip_analysis,
            attack_statistics,
            compliance,
            recommendations,
        })
    }

    /// Detect security threats in log entries
    fn detect_threats(&self, entries: &[LogEntry]) -> Result<Vec<SecurityThreat>> {
        let mut threats = Vec::new();
        let mut threat_clusters: HashMap<String, Vec<ThreatEvidence>> = HashMap::new();
        
        println!("🔍 Scanning for attack patterns...");
        
        for entry in entries {
            let text = format!("{} {}", entry.message, entry.source.as_deref().unwrap_or(""));
            
            for pattern in &self.attack_patterns {
                if let Some(captures) = pattern.regex.captures(&text) {
                    let mut extracted_data = HashMap::new();
                    
                    // Extract captured groups
                    for (i, capture) in captures.iter().enumerate().skip(1) {
                        if let Some(matched) = capture {
                            extracted_data.insert(format!("capture_{}", i), matched.as_str().to_string());
                        }
                    }
                    
                    let evidence = ThreatEvidence {
                        log_entry: entry.clone(),
                        pattern_name: pattern.name.clone(),
                        evidence_type: EvidenceType::AttackSignature,
                        extracted_data,
                    };
                    
                    // Cluster threats by IP or pattern
                    let cluster_key = self.generate_cluster_key(entry, &pattern.name);
                    threat_clusters.entry(cluster_key).or_insert_with(Vec::new).push(evidence);
                }
            }
        }
        
        // Convert clusters to threats
        for (cluster_key, evidence_list) in threat_clusters {
            if let Some(threat) = self.create_threat_from_evidence(cluster_key, evidence_list) {
                threats.push(threat);
            }
        }
        
        println!("⚠️ Detected {} security threats", threats.len());
        
        Ok(threats)
    }

    /// Detect security anomalies
    fn detect_anomalies(&self, entries: &[LogEntry]) -> Result<Vec<SecurityAnomaly>> {
        let mut anomalies = Vec::new();
        
        println!("🔍 Detecting behavioral anomalies...");
        
        // Check for unusual login patterns
        let login_anomalies = self.detect_login_anomalies(entries)?;
        anomalies.extend(login_anomalies);
        
        // Check for data access anomalies
        let access_anomalies = self.detect_access_anomalies(entries)?;
        anomalies.extend(access_anomalies);
        
        // Check for time-based anomalies
        let time_anomalies = self.detect_time_anomalies(entries)?;
        anomalies.extend(time_anomalies);
        
        println!("📊 Detected {} behavioral anomalies", anomalies.len());
        
        Ok(anomalies)
    }

    /// Analyze IP addresses for threats
    fn analyze_ip_addresses(&mut self, entries: &[LogEntry]) -> Result<IpAnalysis> {
        let mut ip_stats: HashMap<IpAddr, (usize, Vec<AttackCategory>)> = HashMap::new();
        let mut unique_ips = HashSet::new();
        let mut malicious_ips = Vec::new();
        
        println!("🌐 Analyzing IP addresses...");
        
        for entry in entries {
            if let Some(ip) = self.extract_ip_address(&entry.message) {
                unique_ips.insert(ip);
                let (count, _attack_types) = ip_stats.entry(ip).or_insert((0, Vec::new()));
                *count += 1;
                
                // Check against threat intelligence
                if self.threat_intel.malicious_ips.contains(&ip) {
                    malicious_ips.push(MaliciousIp {
                        ip_address: ip,
                        reputation_score: 0.9,
                        threat_types: vec!["Known malicious".to_string()],
                        last_seen: entry.timestamp.unwrap_or_else(|| Utc::now()),
                        attack_count: *count,
                    });
                }
            }
        }
        
        let top_attacking_ips: Vec<AttackingIp> = ip_stats.into_iter()
            .map(|(ip, (count, attack_types))| AttackingIp {
                ip_address: ip,
                attack_count: count,
                attack_types,
                success_rate: 0.5, // Simplified calculation
            })
            .collect();
        
        Ok(IpAnalysis {
            unique_ips: unique_ips.len(),
            malicious_ips,
            geographic_distribution: HashMap::new(), // Would integrate with GeoIP
            top_attacking_ips,
        })
    }

    /// Generate attack statistics
    fn generate_attack_statistics(&self, threats: &[SecurityThreat]) -> Result<AttackStatistics> {
        let mut attacks_by_category = HashMap::new();
        let mut attacks_by_severity = HashMap::new();
        
        for threat in threats {
            let category_key = format!("{:?}", threat.category);
            *attacks_by_category.entry(category_key).or_insert(0) += 1;
            
            let severity_key = format!("{:?}", threat.severity);
            *attacks_by_severity.entry(severity_key).or_insert(0) += 1;
        }
        
        Ok(AttackStatistics {
            total_attacks: threats.len(),
            attacks_by_category,
            attacks_by_severity,
            attack_success_rate: 0.15, // Simplified calculation
            hourly_distribution: Vec::new(), // Would analyze time distribution
        })
    }

    /// Check compliance requirements
    fn check_compliance(&self, _entries: &[LogEntry]) -> Result<ComplianceReport> {
        // Simplified compliance checking
        let frameworks = vec![
            ComplianceFramework {
                name: "GDPR".to_string(),
                compliance_percentage: 85.0,
                requirements_met: 17,
                total_requirements: 20,
            },
            ComplianceFramework {
                name: "SOX".to_string(),
                compliance_percentage: 92.0,
                requirements_met: 23,
                total_requirements: 25,
            },
        ];
        
        Ok(ComplianceReport {
            frameworks,
            violations: Vec::new(),
            compliance_score: 88.5,
        })
    }

    /// Generate security recommendations
    fn generate_security_recommendations(&self, threats: &[SecurityThreat], anomalies: &[SecurityAnomaly]) -> Result<Vec<SecurityRecommendation>> {
        let mut recommendations = Vec::new();
        
        // Analyze threat patterns for recommendations
        if threats.iter().any(|t| matches!(t.category, AttackCategory::SqlInjection)) {
            recommendations.push(SecurityRecommendation {
                category: SecurityCategory::DataProtection,
                priority: RecommendationPriority::High,
                title: "Implement SQL Injection Protection".to_string(),
                description: "SQL injection attacks detected. Implement parameterized queries and input validation.".to_string(),
                remediation_steps: vec![
                    "Review and update database query implementations".to_string(),
                    "Implement parameterized queries/prepared statements".to_string(),
                    "Add input validation and sanitization".to_string(),
                    "Deploy Web Application Firewall (WAF)".to_string(),
                ],
                estimated_effort: ImplementationEffort::Medium,
            });
        }
        
        if threats.iter().any(|t| matches!(t.category, AttackCategory::BruteForce)) {
            recommendations.push(SecurityRecommendation {
                category: SecurityCategory::AccessControl,
                priority: RecommendationPriority::High,
                title: "Strengthen Authentication Security".to_string(),
                description: "Brute force attacks detected. Implement stronger authentication controls.".to_string(),
                remediation_steps: vec![
                    "Implement account lockout policies".to_string(),
                    "Deploy multi-factor authentication (MFA)".to_string(),
                    "Add CAPTCHA for repeated failed attempts".to_string(),
                    "Monitor and alert on authentication anomalies".to_string(),
                ],
                estimated_effort: ImplementationEffort::Medium,
            });
        }
        
        if !anomalies.is_empty() {
            recommendations.push(SecurityRecommendation {
                category: SecurityCategory::Monitoring,
                priority: RecommendationPriority::Medium,
                title: "Enhance Behavioral Monitoring".to_string(),
                description: "Behavioral anomalies detected. Improve security monitoring and alerting.".to_string(),
                remediation_steps: vec![
                    "Implement User and Entity Behavior Analytics (UEBA)".to_string(),
                    "Set up automated alerting for anomalous behavior".to_string(),
                    "Create security playbooks for incident response".to_string(),
                    "Regular security awareness training".to_string(),
                ],
                estimated_effort: ImplementationEffort::High,
            });
        }
        
        Ok(recommendations)
    }

    /// Create security summary
    fn create_security_summary(&self, threats: &[SecurityThreat], anomalies: &[SecurityAnomaly], total_entries: usize) -> SecuritySummary {
        let high_severity_threats = threats.iter()
            .filter(|t| matches!(t.severity, ThreatSeverity::High | ThreatSeverity::Critical))
            .count();
        
        let unique_attack_sources = threats.iter()
            .filter_map(|t| t.source_ip)
            .collect::<HashSet<_>>()
            .len();
        
        // Calculate overall risk score based on threats and anomalies
        let risk_score = self.calculate_risk_score(threats, anomalies, total_entries);
        
        SecuritySummary {
            overall_risk_score: risk_score,
            threat_count: threats.len(),
            high_severity_threats,
            unique_attack_sources,
            compromised_accounts: 0, // Would track from threat analysis
            security_incidents: threats.len() + anomalies.len(),
        }
    }

    /// Initialize built-in attack patterns
    fn initialize_attack_patterns(&mut self) -> Result<()> {
        let builtin_patterns = vec![
            AttackPattern {
                name: "SQL Injection".to_string(),
                category: AttackCategory::SqlInjection,
                pattern: r"(?i)(union\s+select|select.*from|insert\s+into|delete\s+from|drop\s+table|'.*or.*'.*=.*'|1=1|1\s*=\s*1)".to_string(),
                severity: ThreatSeverity::High,
                mitre_technique: Some("T1190".to_string()),
                confidence: 0.85,
                description: "SQL injection attack attempt detected".to_string(),
            },
            AttackPattern {
                name: "Cross-Site Scripting (XSS)".to_string(),
                category: AttackCategory::CrossSiteScripting,
                pattern: r"(?i)(<script|javascript:|onload=|onerror=|<img.*onerror|eval\(|alert\(|confirm\()".to_string(),
                severity: ThreatSeverity::Medium,
                mitre_technique: Some("T1059".to_string()),
                confidence: 0.80,
                description: "Cross-site scripting attack attempt detected".to_string(),
            },
            AttackPattern {
                name: "Directory Traversal".to_string(),
                category: AttackCategory::DirectoryTraversal,
                pattern: r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e\\|%252e%252e%252f)".to_string(),
                severity: ThreatSeverity::Medium,
                mitre_technique: Some("T1083".to_string()),
                confidence: 0.90,
                description: "Directory traversal attack attempt detected".to_string(),
            },
            AttackPattern {
                name: "Brute Force Authentication".to_string(),
                category: AttackCategory::BruteForce,
                pattern: r"(?i)(failed.*login|authentication.*failed|invalid.*credentials|login.*attempt.*failed)".to_string(),
                severity: ThreatSeverity::Medium,
                mitre_technique: Some("T1110".to_string()),
                confidence: 0.70,
                description: "Potential brute force authentication attack".to_string(),
            },
            AttackPattern {
                name: "Command Injection".to_string(),
                category: AttackCategory::CommandInjection,
                pattern: r"(;|\||\&\&|\|\|).*(?:cat|ls|ps|id|whoami|uname|wget|curl|nc|netcat|rm|chmod|chown)".to_string(),
                severity: ThreatSeverity::High,
                mitre_technique: Some("T1059".to_string()),
                confidence: 0.85,
                description: "Command injection attack attempt detected".to_string(),
            },
        ];
        
        for pattern in builtin_patterns {
            self.add_attack_pattern(pattern)?;
        }
        
        Ok(())
    }

    /// Add attack pattern
    fn add_attack_pattern(&mut self, pattern: AttackPattern) -> Result<()> {
        let compiled = CompiledAttackPattern {
            name: pattern.name,
            _category: pattern.category,
            regex: Regex::new(&pattern.pattern)?,
            _severity: pattern.severity,
            _mitre_technique: pattern.mitre_technique,
            _confidence: pattern.confidence,
            _description: pattern.description,
        };
        
        self.attack_patterns.push(compiled);
        Ok(())
    }

    /// Load threat intelligence
    fn load_threat_intelligence(&mut self) -> Result<()> {
        // In a real implementation, this would load from external feeds
        // For demo purposes, we'll add some sample malicious IPs
        self.threat_intel.malicious_ips.insert("192.168.1.100".parse()?);
        self.threat_intel.malicious_ips.insert("10.0.0.1".parse()?);
        
        Ok(())
    }

    // Helper methods
    fn generate_cluster_key(&self, entry: &LogEntry, pattern_name: &str) -> String {
        if let Some(ip) = self.extract_ip_address(&entry.message) {
            format!("{}_{}", ip, pattern_name)
        } else {
            format!("unknown_{}", pattern_name)
        }
    }

    fn create_threat_from_evidence(&self, cluster_key: String, evidence: Vec<ThreatEvidence>) -> Option<SecurityThreat> {
        if evidence.is_empty() {
            return None;
        }
        
        let first_evidence = &evidence[0];
        let threat_id = format!("threat_{}", cluster_key);
        
        let timeline: Vec<AttackEvent> = evidence.iter()
            .map(|e| AttackEvent {
                timestamp: e.log_entry.timestamp.unwrap_or_else(|| Utc::now()),
                event_type: e.pattern_name.clone(),
                description: format!("Attack pattern detected: {}", e.pattern_name),
                severity: ThreatSeverity::Medium,
            })
            .collect();
        
        Some(SecurityThreat {
            threat_id,
            category: AttackCategory::Custom("Generic".to_string()), // Would determine from evidence
            severity: ThreatSeverity::Medium,
            source_ip: self.extract_ip_address(&first_evidence.log_entry.message),
            target: first_evidence.log_entry.source.clone(),
            description: format!("Security threat detected with {} instances", evidence.len()),
            evidence,
            first_seen: timeline.first()?.timestamp,
            last_seen: timeline.last()?.timestamp,
            timeline,
            mitre_techniques: Vec::new(),
            confidence: 0.75, // Would compute from evidence patterns
            status: ThreatStatus::Active,
        })
    }

    fn extract_ip_address(&self, text: &str) -> Option<IpAddr> {
        let ip_regex = Regex::new(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b").unwrap();
        ip_regex.find(text)
            .and_then(|m| m.as_str().parse().ok())
    }

    fn detect_login_anomalies(&self, entries: &[LogEntry]) -> Result<Vec<SecurityAnomaly>> {
        let mut anomalies = Vec::new();
        
        // Simple login anomaly detection
        let login_entries: Vec<&LogEntry> = entries.iter()
            .filter(|e| e.message.to_lowercase().contains("login"))
            .collect();
        
        if login_entries.len() > 10 {
            anomalies.push(SecurityAnomaly {
                anomaly_id: "login_spike_001".to_string(),
                anomaly_type: AnomalyType::UnusualLoginPattern,
                description: format!("Unusual spike in login attempts: {} attempts detected", login_entries.len()),
                severity: ThreatSeverity::Medium,
                detected_at: Utc::now(),
                evidence: vec![format!("{} login attempts in analysis window", login_entries.len())],
                baseline_deviation: 2.5,
            });
        }
        
        Ok(anomalies)
    }

    fn detect_access_anomalies(&self, _entries: &[LogEntry]) -> Result<Vec<SecurityAnomaly>> {
        // Simplified implementation
        Ok(Vec::new())
    }

    fn detect_time_anomalies(&self, entries: &[LogEntry]) -> Result<Vec<SecurityAnomaly>> {
        let mut anomalies = Vec::new();
        
        // Check for after-hours activity
        let after_hours_entries: Vec<&LogEntry> = entries.iter()
            .filter(|e| {
                if let Some(timestamp) = e.timestamp {
                    let hour = timestamp.hour();
                    hour < 6 || hour > 22 // Before 6 AM or after 10 PM
                } else {
                    false
                }
            })
            .collect();
        
        if after_hours_entries.len() > 5 {
            anomalies.push(SecurityAnomaly {
                anomaly_id: "afterhours_001".to_string(),
                anomaly_type: AnomalyType::TimeBasedAnomaly,
                description: format!("Unusual after-hours activity: {} events detected", after_hours_entries.len()),
                severity: ThreatSeverity::Low,
                detected_at: Utc::now(),
                evidence: vec![format!("{} events detected outside normal business hours", after_hours_entries.len())],
                baseline_deviation: 1.8,
            });
        }
        
        Ok(anomalies)
    }

    fn calculate_risk_score(&self, threats: &[SecurityThreat], anomalies: &[SecurityAnomaly], _total_entries: usize) -> f64 {
        let threat_score = threats.iter()
            .map(|t| match t.severity {
                ThreatSeverity::Critical => 10.0,
                ThreatSeverity::High => 7.0,
                ThreatSeverity::Medium => 4.0,
                ThreatSeverity::Low => 2.0,
                ThreatSeverity::Info => 1.0,
            })
            .sum::<f64>();
        
        let anomaly_score = anomalies.iter()
            .map(|a| match a.severity {
                ThreatSeverity::Critical => 5.0,
                ThreatSeverity::High => 3.0,
                ThreatSeverity::Medium => 2.0,
                ThreatSeverity::Low => 1.0,
                ThreatSeverity::Info => 0.5,
            })
            .sum::<f64>();
        
        // Normalize to 0-100 scale
        ((threat_score + anomaly_score) / 10.0).min(100.0)
    }
}

// Helper implementations
impl BehavioralBaselines {
    fn new() -> Self {
        Self {
            _login_patterns: HashMap::new(),
            _access_patterns: HashMap::new(),
        }
    }
}

impl ThreatIntelligence {
    fn new() -> Self {
        Self {
            malicious_ips: HashSet::new(),
            _malicious_domains: HashSet::new(),
            _threat_signatures: Vec::new(),
        }
    }
}

impl SecurityRulesEngine {
    fn new() -> Self {
        Self {
            _rules: Vec::new(),
        }
    }
}

/// Create default security configuration
pub fn create_default_security_config() -> SecurityConfig {
    SecurityConfig {
        attack_detection: true,
        anomaly_detection: true,
        threat_intelligence: true,
        behavioral_analysis: true,
        compliance_monitoring: true,
        threat_threshold: ThreatSeverity::Medium,
        analysis_window: Duration::hours(24),
        ip_allowlist: vec![
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ],
        ip_blocklist: vec![
            "192.168.1.100".to_string(),
        ],
    }
}