use crate::{LogEntry, LogLevel};
use anyhow::Result;
use chrono::{DateTime, Utc, Duration};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use regex::Regex;

/// 🔍🧠 Advanced Pattern Mining & Log Clustering System
/// 
/// Implements sophisticated algorithms to automatically discover patterns,
/// cluster similar log entries, detect anomalies, and generate insights.

#[derive(Debug, Clone)]
pub struct PatternMiner {
    /// Drain algorithm for log template extraction
    drain: DrainAlgorithm,
    /// Sequence mining for behavioral patterns
    sequence_miner: SequenceMiner,
    /// Clustering engine for grouping similar entries
    clustering_engine: ClusteringEngine,
    /// Anomaly detector for outlier identification
    anomaly_detector: AnomalyDetector,
    /// Configuration settings
    config: MiningConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiningConfig {
    /// Drain algorithm parameters
    pub drain_depth: usize,
    pub similarity_threshold: f64,
    pub max_children: usize,
    /// Sequence mining parameters
    pub min_sequence_length: usize,
    pub max_sequence_length: usize,
    pub min_support: f64,
    /// Clustering parameters
    pub cluster_threshold: f64,
    pub max_clusters: usize,
    /// Anomaly detection parameters
    pub anomaly_threshold: f64,
    pub time_window_minutes: u64,
}

// === DRAIN ALGORITHM FOR LOG TEMPLATE EXTRACTION ===

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainAlgorithm {
    /// Root of the parse tree
    root_node: DrainNode,
    /// Log clusters indexed by cluster ID
    clusters: HashMap<u32, LogCluster>,
    /// Configuration
    depth: usize,
    similarity_threshold: f64,
    max_children: usize,
    next_cluster_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainNode {
    /// Node type
    node_type: DrainNodeType,
    /// Child nodes
    children: HashMap<String, DrainNode>,
    /// Cluster IDs for leaf nodes
    cluster_ids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DrainNodeType {
    Root,
    Length(usize),      // First level: group by log length
    FirstToken(String), // Second level: group by first token
    Leaf,              // Final level: contains cluster IDs
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogCluster {
    /// Unique cluster ID
    pub id: u32,
    /// Log template (with wildcards for variables)
    pub template: String,
    /// Example log messages in this cluster
    pub examples: Vec<String>,
    /// Count of messages matching this template
    pub count: usize,
    /// Template tokens for matching
    template_tokens: Vec<String>,
}

// === SEQUENCE MINING FOR BEHAVIORAL PATTERNS ===

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequenceMiner {
    /// Frequent sequences discovered
    frequent_sequences: Vec<LogSequence>,
    /// Sequence support counts
    sequence_counts: HashMap<Vec<String>, usize>,
    /// Configuration
    min_length: usize,
    max_length: usize,
    min_support: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogSequence {
    /// Sequence of log templates
    pub sequence: Vec<String>,
    /// Support count (frequency)
    pub support: usize,
    /// Confidence score
    pub confidence: f64,
    /// Example occurrences
    pub examples: Vec<SequenceExample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequenceExample {
    /// Timestamps of the sequence occurrence
    pub timestamps: Vec<DateTime<Utc>>,
    /// Duration of the sequence
    pub duration: Duration,
    /// Context information
    pub context: HashMap<String, String>,
}

// === CLUSTERING ENGINE ===

#[derive(Debug, Clone)]
pub struct ClusteringEngine {
    /// Discovered clusters
    clusters: Vec<LogClusterGroup>,
    /// Cluster centroids for similarity calculation (not serializable)
    centroids: Vec<LogCentroid>,
    /// Configuration
    _threshold: f64,
    max_clusters: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogClusterGroup {
    /// Cluster ID
    pub id: usize,
    /// Representative entries
    pub representatives: Vec<LogEntry>,
    /// Cluster statistics
    pub stats: ClusterStats,
    /// Cluster characteristics
    pub characteristics: ClusterCharacteristics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterStats {
    /// Number of entries in cluster
    pub size: usize,
    /// Time range of entries
    pub time_range: Option<(DateTime<Utc>, DateTime<Utc>)>,
    /// Log level distribution
    pub level_distribution: HashMap<LogLevel, usize>,
    /// Source distribution
    pub source_distribution: HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterCharacteristics {
    /// Dominant log level
    pub dominant_level: Option<LogLevel>,
    /// Common keywords
    pub keywords: Vec<String>,
    /// Anomaly score (higher = more unusual)
    pub anomaly_score: f64,
}

#[derive(Debug, Clone)]
struct LogCentroid {
    /// Feature vector for clustering
    features: HashMap<String, f64>,
    /// Representative message
    _representative_message: String,
}

// === ANOMALY DETECTOR ===

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyDetector {
    /// Baseline patterns
    baseline: BaselineModel,
    /// Detected anomalies
    anomalies: Vec<Anomaly>,
    /// Configuration
    threshold: f64,
    time_window: Duration,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineModel {
    /// Normal log frequency patterns
    frequency_patterns: HashMap<String, FrequencyProfile>,
    /// Normal timing patterns
    timing_patterns: HashMap<String, TimingProfile>,
    /// Normal sequence patterns
    sequence_patterns: HashMap<Vec<String>, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrequencyProfile {
    /// Expected frequency (entries per hour)
    pub expected_frequency: f64,
    /// Standard deviation
    pub std_deviation: f64,
    /// Confidence interval
    pub confidence_interval: (f64, f64),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimingProfile {
    /// Expected intervals between occurrences
    pub expected_interval: Duration,
    /// Interval variance
    pub interval_variance: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anomaly {
    /// Anomaly type
    pub anomaly_type: AnomalyType,
    /// Severity score (0.0 to 1.0)
    pub severity: f64,
    /// Description of the anomaly
    pub description: String,
    /// Evidence supporting the anomaly
    pub evidence: Vec<LogEntry>,
    /// Detection timestamp
    pub detected_at: DateTime<Utc>,
    /// Confidence in the detection
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AnomalyType {
    /// Unusual frequency spike or drop
    FrequencyAnomaly {
        pattern: String,
        expected: f64,
        actual: f64,
        deviation: f64,
    },
    /// Unusual timing pattern
    TimingAnomaly {
        pattern: String,
        expected_interval: Duration,
        actual_interval: Duration,
    },
    /// New, previously unseen pattern
    NovelPattern {
        pattern: String,
        similarity_to_known: f64,
    },
    /// Sequence anomaly (unusual order of events)
    SequenceAnomaly {
        expected_sequence: Vec<String>,
        actual_sequence: Vec<String>,
        break_point: usize,
    },
    /// Outlier in clustering
    ClusterOutlier {
        entry: LogEntry,
        distance_to_nearest: f64,
        cluster_id: Option<usize>,
    },
}

// === MINING RESULTS AND INSIGHTS ===

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiningResults {
    /// Discovered log templates
    pub templates: Vec<LogCluster>,
    /// Frequent behavioral sequences
    pub sequences: Vec<LogSequence>,
    /// Entry clusters
    pub clusters: Vec<LogClusterGroup>,
    /// Detected anomalies
    pub anomalies: Vec<Anomaly>,
    /// Generated insights
    pub insights: Vec<MiningInsight>,
    /// Analysis metadata
    pub metadata: MiningMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiningInsight {
    /// Insight type
    pub insight_type: InsightType,
    /// Confidence score
    pub confidence: f64,
    /// Human-readable description
    pub description: String,
    /// Supporting evidence
    pub evidence: Vec<String>,
    /// Recommended actions
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InsightType {
    /// System health insights
    HealthTrend {
        trend: String, // "improving", "degrading", "stable"
        indicators: Vec<String>,
    },
    /// Performance insights
    PerformanceTrend {
        metric: String,
        trend: String,
        change_percent: f64,
    },
    /// Error pattern insights
    ErrorPattern {
        pattern: String,
        frequency: usize,
        trend: String,
    },
    /// Operational insights
    OperationalInsight {
        category: String,
        observation: String,
        impact: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiningMetadata {
    /// Total entries processed
    pub total_entries: usize,
    /// Processing time
    pub processing_time_ms: u64,
    /// Time range analyzed
    pub time_range: Option<(DateTime<Utc>, DateTime<Utc>)>,
    /// Algorithm versions
    pub algorithm_versions: HashMap<String, String>,
}

impl Default for MiningConfig {
    fn default() -> Self {
        Self {
            drain_depth: 4,
            similarity_threshold: 0.9,
            max_children: 100,
            min_sequence_length: 2,
            max_sequence_length: 10,
            min_support: 0.01, // 1% minimum support
            cluster_threshold: 0.8,
            max_clusters: 50,
            anomaly_threshold: 2.0, // 2 standard deviations
            time_window_minutes: 60,
        }
    }
}

impl PatternMiner {
    /// Create a new pattern miner with default configuration
    pub fn new() -> Self {
        Self::with_config(MiningConfig::default())
    }

    /// Create a pattern miner with custom configuration
    pub fn with_config(config: MiningConfig) -> Self {
        Self {
            drain: DrainAlgorithm::new(config.drain_depth, config.similarity_threshold, config.max_children),
            sequence_miner: SequenceMiner::new(
                config.min_sequence_length,
                config.max_sequence_length,
                config.min_support,
            ),
            clustering_engine: ClusteringEngine::new(config.cluster_threshold, config.max_clusters),
            anomaly_detector: AnomalyDetector::new(config.anomaly_threshold, Duration::minutes(config.time_window_minutes as i64)),
            config,
        }
    }

    /// Mine patterns from a collection of log entries
    pub fn mine_patterns(&mut self, entries: &[LogEntry]) -> Result<MiningResults> {
        let start_time = std::time::Instant::now();
        
        println!("🔍 Starting pattern mining on {} entries...", entries.len());

        // Step 1: Extract templates using Drain algorithm
        println!("📋 Extracting log templates...");
        for entry in entries {
            self.drain.add_log_message(&entry.message)?;
        }
        let templates = self.drain.get_clusters();
        println!("✅ Found {} unique log templates", templates.len());

        // Step 2: Mine behavioral sequences
        println!("🔗 Mining behavioral sequences...");
        let template_sequence = self.build_template_sequence(entries, &templates)?;
        self.sequence_miner.mine_sequences(&template_sequence)?;
        let sequences = self.sequence_miner.get_frequent_sequences();
        println!("✅ Found {} frequent sequences", sequences.len());

        // Step 3: Cluster log entries
        println!("🎯 Clustering log entries...");
        self.clustering_engine.cluster_entries(entries)?;
        let clusters = self.clustering_engine.get_clusters();
        println!("✅ Created {} clusters", clusters.len());

        // Step 4: Detect anomalies
        println!("⚠️  Detecting anomalies...");
        self.anomaly_detector.build_baseline(entries)?;
        self.anomaly_detector.detect_anomalies(entries)?;
        let anomalies = self.anomaly_detector.get_anomalies();
        println!("✅ Detected {} anomalies", anomalies.len());

        // Step 5: Generate insights
        println!("💡 Generating insights...");
        let insights = self.generate_insights(&templates, &sequences, &clusters, &anomalies)?;
        println!("✅ Generated {} insights", insights.len());

        let processing_time = start_time.elapsed();
        
        Ok(MiningResults {
            templates,
            sequences,
            clusters,
            anomalies,
            insights,
            metadata: MiningMetadata {
                total_entries: entries.len(),
                processing_time_ms: processing_time.as_millis() as u64,
                time_range: Self::get_time_range(entries),
                algorithm_versions: Self::get_algorithm_versions(),
            },
        })
    }

    /// Build a sequence of templates from log entries
    fn build_template_sequence(&self, entries: &[LogEntry], templates: &[LogCluster]) -> Result<Vec<String>> {
        let mut sequence = Vec::new();
        
        for entry in entries {
            // Find the best matching template for this entry
            if let Some(template_id) = self.find_matching_template(&entry.message, templates) {
                sequence.push(format!("T{}", template_id));
            }
        }
        
        Ok(sequence)
    }

    /// Find the template that best matches a log message
    fn find_matching_template(&self, message: &str, templates: &[LogCluster]) -> Option<u32> {
        let mut best_match = None;
        let mut best_similarity = 0.0;
        
        for template in templates {
            let similarity = calculate_template_similarity(message, &template.template);
            if similarity > best_similarity && similarity > self.config.similarity_threshold {
                best_similarity = similarity;
                best_match = Some(template.id);
            }
        }
        
        best_match
    }

    /// Generate insights from mining results
    fn generate_insights(
        &self,
        templates: &[LogCluster],
        sequences: &[LogSequence],
        clusters: &[LogClusterGroup],
        anomalies: &[Anomaly],
    ) -> Result<Vec<MiningInsight>> {
        let mut insights = Vec::new();

        // Generate template-based insights
        insights.extend(self.generate_template_insights(templates)?);
        
        // Generate sequence-based insights
        insights.extend(self.generate_sequence_insights(sequences)?);
        
        // Generate cluster-based insights
        insights.extend(self.generate_cluster_insights(clusters)?);
        
        // Generate anomaly-based insights
        insights.extend(self.generate_anomaly_insights(anomalies)?);

        Ok(insights)
    }

    fn generate_template_insights(&self, templates: &[LogCluster]) -> Result<Vec<MiningInsight>> {
        let mut insights = Vec::new();
        
        // Find most common templates
        let mut sorted_templates = templates.to_vec();
        sorted_templates.sort_by(|a, b| b.count.cmp(&a.count));
        
        if let Some(most_common) = sorted_templates.first() {
            if most_common.count > templates.len() / 10 {
                insights.push(MiningInsight {
                    insight_type: InsightType::OperationalInsight {
                        category: "Log Volume".to_string(),
                        observation: format!("Template '{}' accounts for {}% of all log entries", 
                            most_common.template, 
                            (most_common.count * 100) / templates.iter().map(|t| t.count).sum::<usize>()
                        ),
                        impact: "Consider log level optimization or rate limiting".to_string(),
                    },
                    confidence: 0.9,
                    description: "High-frequency log template detected".to_string(),
                    evidence: vec![format!("Template occurs {} times", most_common.count)],
                    recommendations: vec!["Review log levels".to_string(), "Consider sampling".to_string()],
                });
            }
        }

        // Look for error templates
        let error_templates: Vec<_> = templates.iter()
            .filter(|t| t.template.to_lowercase().contains("error") || 
                       t.template.to_lowercase().contains("failed") ||
                       t.template.to_lowercase().contains("exception"))
            .collect();

        if !error_templates.is_empty() {
            let total_error_count: usize = error_templates.iter().map(|t| t.count).sum();
            insights.push(MiningInsight {
                insight_type: InsightType::ErrorPattern {
                    pattern: format!("{} error templates", error_templates.len()),
                    frequency: total_error_count,
                    trend: "stable".to_string(), // Would need historical data
                },
                confidence: 0.8,
                description: format!("Found {} distinct error patterns", error_templates.len()),
                evidence: error_templates.iter().map(|t| t.template.clone()).collect(),
                recommendations: vec![
                    "Review error handling".to_string(),
                    "Implement error monitoring".to_string(),
                ],
            });
        }

        Ok(insights)
    }

    fn generate_sequence_insights(&self, sequences: &[LogSequence]) -> Result<Vec<MiningInsight>> {
        let mut insights = Vec::new();
        
        // Look for common behavioral patterns
        for sequence in sequences.iter().take(5) { // Top 5 sequences
            if sequence.confidence > 0.8 {
                insights.push(MiningInsight {
                    insight_type: InsightType::OperationalInsight {
                        category: "Behavioral Pattern".to_string(),
                        observation: format!("Common sequence: {} (occurs {} times)", 
                            sequence.sequence.join(" → "), sequence.support),
                        impact: "Normal system behavior".to_string(),
                    },
                    confidence: sequence.confidence,
                    description: "Frequent behavioral sequence identified".to_string(),
                    evidence: vec![format!("Support: {}, Confidence: {:.2}", sequence.support, sequence.confidence)],
                    recommendations: vec!["Monitor for deviations".to_string()],
                });
            }
        }

        Ok(insights)
    }

    fn generate_cluster_insights(&self, clusters: &[LogClusterGroup]) -> Result<Vec<MiningInsight>> {
        let mut insights = Vec::new();
        
        // Find clusters with high anomaly scores
        for cluster in clusters {
            if cluster.characteristics.anomaly_score > 0.7 {
                insights.push(MiningInsight {
                    insight_type: InsightType::OperationalInsight {
                        category: "Unusual Activity".to_string(),
                        observation: format!("Cluster {} shows unusual patterns (anomaly score: {:.2})", 
                            cluster.id, cluster.characteristics.anomaly_score),
                        impact: "Potential system issue or new behavior".to_string(),
                    },
                    confidence: cluster.characteristics.anomaly_score,
                    description: "High-anomaly cluster detected".to_string(),
                    evidence: cluster.characteristics.keywords.clone(),
                    recommendations: vec!["Investigate cluster contents".to_string(), "Check for system changes".to_string()],
                });
            }
        }

        Ok(insights)
    }

    fn generate_anomaly_insights(&self, anomalies: &[Anomaly]) -> Result<Vec<MiningInsight>> {
        let mut insights = Vec::new();
        
        // Group anomalies by type
        let mut type_counts: HashMap<String, usize> = HashMap::new();
        for anomaly in anomalies {
            let type_name = match &anomaly.anomaly_type {
                AnomalyType::FrequencyAnomaly { .. } => "Frequency",
                AnomalyType::TimingAnomaly { .. } => "Timing",
                AnomalyType::NovelPattern { .. } => "Novel Pattern",
                AnomalyType::SequenceAnomaly { .. } => "Sequence",
                AnomalyType::ClusterOutlier { .. } => "Outlier",
            };
            *type_counts.entry(type_name.to_string()).or_insert(0) += 1;
        }

        for (anomaly_type, count) in type_counts {
            insights.push(MiningInsight {
                insight_type: InsightType::HealthTrend {
                    trend: "anomalous".to_string(),
                    indicators: vec![format!("{} {} anomalies", count, anomaly_type)],
                },
                confidence: 0.85,
                description: format!("Detected {} {} anomalies", count, anomaly_type),
                evidence: vec![format!("{} occurrences", count)],
                recommendations: vec![
                    "Investigate anomaly causes".to_string(),
                    "Check system health".to_string(),
                ],
            });
        }

        Ok(insights)
    }

    fn get_time_range(entries: &[LogEntry]) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        let timestamps: Vec<_> = entries.iter()
            .filter_map(|e| e.timestamp)
            .collect();
        
        if timestamps.is_empty() {
            None
        } else {
            let min_time = *timestamps.iter().min()?;
            let max_time = *timestamps.iter().max()?;
            Some((min_time, max_time))
        }
    }

    fn get_algorithm_versions() -> HashMap<String, String> {
        let mut versions = HashMap::new();
        versions.insert("drain".to_string(), "1.0".to_string());
        versions.insert("sequence_mining".to_string(), "1.0".to_string());
        versions.insert("clustering".to_string(), "1.0".to_string());
        versions.insert("anomaly_detection".to_string(), "1.0".to_string());
        versions
    }
}

// === DRAIN ALGORITHM IMPLEMENTATION ===

impl DrainAlgorithm {
    fn new(depth: usize, similarity_threshold: f64, max_children: usize) -> Self {
        Self {
            root_node: DrainNode::new(DrainNodeType::Root),
            clusters: HashMap::new(),
            depth,
            similarity_threshold,
            max_children,
            next_cluster_id: 1,
        }
    }

    fn add_log_message(&mut self, message: &str) -> Result<()> {
        let tokens = tokenize_message(message);
        let length = tokens.len();
        
        // Build path through the tree
        let length_key = if length > 0 { length.to_string() } else { "0".to_string() };
        let first_token = if !tokens.is_empty() { 
            tokens[0].clone() 
        } else { 
            "*".to_string() 
        };
        
        // Ensure path exists and get the cluster IDs to check
        self.ensure_path_exists(length_key.clone(), first_token.clone(), length);
        
        // Now handle cluster creation separately
        self.handle_cluster_creation(length_key, first_token, &tokens, message)?;
        
        Ok(())
    }
    
    fn ensure_path_exists(&mut self, length_key: String, first_token: String, length: usize) {
        // Ensure length node exists
        if !self.root_node.children.contains_key(&length_key) {
            self.root_node.children.insert(length_key.clone(), DrainNode::new(DrainNodeType::Length(length)));
        }
        
        // Ensure first token node exists
        if let Some(length_node) = self.root_node.children.get_mut(&length_key) {
            if !length_node.children.contains_key(&first_token) {
                length_node.children.insert(first_token.clone(), DrainNode::new(DrainNodeType::FirstToken(first_token)));
            }
        }
    }
    
    fn handle_cluster_creation(&mut self, length_key: String, first_token: String, tokens: &[String], message: &str) -> Result<()> {
        // Get the existing cluster IDs for this leaf
        let existing_cluster_ids = self.get_cluster_ids(&length_key, &first_token);
        
        // Try to find an existing cluster with sufficient similarity
        let mut best_cluster_id = None;
        let mut best_similarity = 0.0;
        
        for cluster_id in &existing_cluster_ids {
            if let Some(cluster) = self.clusters.get(cluster_id) {
                let similarity = calculate_token_similarity(tokens, &cluster.template_tokens);
                if similarity > best_similarity && similarity >= self.similarity_threshold {
                    best_similarity = similarity;
                    best_cluster_id = Some(*cluster_id);
                }
            }
        }
        
        if let Some(cluster_id) = best_cluster_id {
            // Update existing cluster
            if let Some(cluster) = self.clusters.get_mut(&cluster_id) {
                cluster.count += 1;
                if cluster.examples.len() < 10 {
                    cluster.examples.push(message.to_string());
                }
                cluster.template_tokens = merge_tokens(&cluster.template_tokens, tokens);
                cluster.template = cluster.template_tokens.join(" ");
            }
        } else {
            // Create new cluster
            let cluster_id = self.next_cluster_id;
            self.next_cluster_id += 1;
            
            let cluster = LogCluster {
                id: cluster_id,
                template: tokens.join(" "),
                examples: vec![message.to_string()],
                count: 1,
                template_tokens: tokens.to_vec(),
            };
            
            self.clusters.insert(cluster_id, cluster);
            
            // Add cluster ID to the leaf node
            self.add_cluster_id_to_leaf(length_key, first_token, cluster_id);
        }
        
        Ok(())
    }
    
    fn get_cluster_ids(&self, length_key: &str, first_token: &str) -> Vec<u32> {
        self.root_node.children.get(length_key)
            .and_then(|length_node| length_node.children.get(first_token))
            .map(|leaf_node| leaf_node.cluster_ids.clone())
            .unwrap_or_else(Vec::new)
    }
    
    fn add_cluster_id_to_leaf(&mut self, length_key: String, first_token: String, cluster_id: u32) {
        if let Some(length_node) = self.root_node.children.get_mut(&length_key) {
            if let Some(leaf_node) = length_node.children.get_mut(&first_token) {
                leaf_node.cluster_ids.push(cluster_id);
                
                // Enforce max children limit
                if leaf_node.cluster_ids.len() > self.max_children {
                    leaf_node.cluster_ids.remove(0);
                }
            }
        }
    }


    fn get_clusters(&self) -> Vec<LogCluster> {
        self.clusters.values().cloned().collect()
    }
}

impl DrainNode {
    fn new(node_type: DrainNodeType) -> Self {
        Self {
            node_type,
            children: HashMap::new(),
            cluster_ids: Vec::new(),
        }
    }
}

// === SEQUENCE MINING IMPLEMENTATION ===

impl SequenceMiner {
    fn new(min_length: usize, max_length: usize, min_support: f64) -> Self {
        Self {
            frequent_sequences: Vec::new(),
            sequence_counts: HashMap::new(),
            min_length,
            max_length,
            min_support,
        }
    }

    fn mine_sequences(&mut self, template_sequence: &[String]) -> Result<()> {
        // Extract all subsequences of different lengths
        for length in self.min_length..=self.max_length {
            for window in template_sequence.windows(length) {
                let sequence = window.to_vec();
                *self.sequence_counts.entry(sequence).or_insert(0) += 1;
            }
        }

        // Filter by minimum support
        let total_possible = template_sequence.len();
        let min_count = ((total_possible as f64) * self.min_support) as usize;
        
        self.frequent_sequences = self.sequence_counts
            .iter()
            .filter(|(_, &count)| count >= min_count)
            .map(|(sequence, &count)| {
                LogSequence {
                    sequence: sequence.clone(),
                    support: count,
                    confidence: count as f64 / total_possible as f64,
                    examples: Vec::new(), // Would need timestamp data to populate
                }
            })
            .collect();

        // Sort by support (descending)
        self.frequent_sequences.sort_by(|a, b| b.support.cmp(&a.support));

        Ok(())
    }

    fn get_frequent_sequences(&self) -> Vec<LogSequence> {
        self.frequent_sequences.clone()
    }
}

// === CLUSTERING IMPLEMENTATION ===

impl ClusteringEngine {
    fn new(threshold: f64, max_clusters: usize) -> Self {
        Self {
            clusters: Vec::new(),
            centroids: Vec::new(),
            _threshold: threshold,
            max_clusters,
        }
    }

    fn cluster_entries(&mut self, entries: &[LogEntry]) -> Result<()> {
        // Simple k-means style clustering based on message features
        let features = self.extract_features(entries)?;
        
        // Initialize centroids
        self.initialize_centroids(&features)?;
        
        // Iterative clustering
        for _iteration in 0..10 { // Max 10 iterations
            let assignments = self.assign_to_clusters(&features)?;
            let converged = self.update_centroids(&features, &assignments)?;
            if converged {
                break;
            }
        }

        // Build final clusters
        self.build_final_clusters(entries, &features)?;

        Ok(())
    }

    fn extract_features(&self, entries: &[LogEntry]) -> Result<Vec<HashMap<String, f64>>> {
        let mut features = Vec::new();
        
        for entry in entries {
            let mut feature_map = HashMap::new();
            
            // Message length feature
            feature_map.insert("length".to_string(), entry.message.len() as f64);
            
            // Log level feature
            if let Some(ref level) = entry.level {
                feature_map.insert("level_error".to_string(), if matches!(level, LogLevel::Error | LogLevel::Fatal) { 1.0 } else { 0.0 });
                feature_map.insert("level_warn".to_string(), if matches!(level, LogLevel::Warn) { 1.0 } else { 0.0 });
                feature_map.insert("level_info".to_string(), if matches!(level, LogLevel::Info) { 1.0 } else { 0.0 });
            }
            
            // Source feature
            if let Some(ref source) = entry.source {
                feature_map.insert(format!("source_{}", source), 1.0);
            }
            
            // Keyword features
            let keywords = extract_keywords(&entry.message);
            for keyword in keywords {
                feature_map.insert(format!("keyword_{}", keyword), 1.0);
            }
            
            features.push(feature_map);
        }
        
        Ok(features)
    }

    fn initialize_centroids(&mut self, features: &[HashMap<String, f64>]) -> Result<()> {
        if features.is_empty() {
            return Ok(());
        }
        
        // Use k-means++ initialization
        self.centroids.clear();
        
        // First centroid: random selection
        let first_idx = 0; // Simple: take first entry
        self.centroids.push(LogCentroid {
            features: features[first_idx].clone(),
            _representative_message: format!("Cluster {}", self.centroids.len()),
        });
        
        // Subsequent centroids: maximize distance
        while self.centroids.len() < self.max_clusters && self.centroids.len() < features.len() {
            let mut max_distance = 0.0;
            let mut best_idx = 0;
            
            for (idx, feature) in features.iter().enumerate() {
                let min_dist_to_centroids = self.centroids
                    .iter()
                    .map(|c| calculate_feature_distance(feature, &c.features))
                    .fold(f64::INFINITY, f64::min);
                
                if min_dist_to_centroids > max_distance {
                    max_distance = min_dist_to_centroids;
                    best_idx = idx;
                }
            }
            
            self.centroids.push(LogCentroid {
                features: features[best_idx].clone(),
                _representative_message: format!("Cluster {}", self.centroids.len()),
            });
        }
        
        Ok(())
    }

    fn assign_to_clusters(&self, features: &[HashMap<String, f64>]) -> Result<Vec<usize>> {
        let mut assignments = Vec::new();
        
        for feature in features {
            let mut best_cluster = 0;
            let mut min_distance = f64::INFINITY;
            
            for (idx, centroid) in self.centroids.iter().enumerate() {
                let distance = calculate_feature_distance(feature, &centroid.features);
                if distance < min_distance {
                    min_distance = distance;
                    best_cluster = idx;
                }
            }
            
            assignments.push(best_cluster);
        }
        
        Ok(assignments)
    }

    fn update_centroids(&mut self, features: &[HashMap<String, f64>], assignments: &[usize]) -> Result<bool> {
        let mut new_centroids = vec![HashMap::new(); self.centroids.len()];
        let mut cluster_counts = vec![0; self.centroids.len()];
        
        // Accumulate features for each cluster
        for (feature, &cluster_id) in features.iter().zip(assignments.iter()) {
            cluster_counts[cluster_id] += 1;
            for (key, value) in feature {
                *new_centroids[cluster_id].entry(key.clone()).or_insert(0.0) += value;
            }
        }
        
        // Average the features
        for (centroid_features, count) in new_centroids.iter_mut().zip(cluster_counts.iter()) {
            if *count > 0 {
                for value in centroid_features.values_mut() {
                    *value /= *count as f64;
                }
            }
        }
        
        // Check for convergence
        let mut converged = true;
        for (old_centroid, new_features) in self.centroids.iter().zip(new_centroids.iter()) {
            let distance = calculate_feature_distance(&old_centroid.features, new_features);
            if distance > 0.01 { // Convergence threshold
                converged = false;
                break;
            }
        }
        
        // Update centroids
        for (centroid, new_features) in self.centroids.iter_mut().zip(new_centroids.into_iter()) {
            centroid.features = new_features;
        }
        
        Ok(converged)
    }

    fn build_final_clusters(&mut self, entries: &[LogEntry], features: &[HashMap<String, f64>]) -> Result<()> {
        self.clusters.clear();
        
        let assignments = self.assign_to_clusters(features)?;
        
        for cluster_id in 0..self.centroids.len() {
            let cluster_entries: Vec<LogEntry> = entries.iter()
                .enumerate()
                .filter(|(idx, _)| assignments[*idx] == cluster_id)
                .map(|(_, entry)| entry.clone())
                .collect();
            
            if cluster_entries.is_empty() {
                continue;
            }
            
            let stats = self.calculate_cluster_stats(&cluster_entries);
            let characteristics = self.calculate_cluster_characteristics(&cluster_entries);
            
            let cluster = LogClusterGroup {
                id: cluster_id,
                representatives: cluster_entries.into_iter().take(5).collect(), // Keep 5 representatives
                stats,
                characteristics,
            };
            
            self.clusters.push(cluster);
        }
        
        Ok(())
    }

    fn calculate_cluster_stats(&self, entries: &[LogEntry]) -> ClusterStats {
        let size = entries.len();
        
        let timestamps: Vec<_> = entries.iter().filter_map(|e| e.timestamp).collect();
        let time_range = if timestamps.is_empty() {
            None
        } else {
            Some((*timestamps.iter().min().unwrap(), *timestamps.iter().max().unwrap()))
        };
        
        let mut level_distribution = HashMap::new();
        let mut source_distribution = HashMap::new();
        
        for entry in entries {
            if let Some(ref level) = entry.level {
                *level_distribution.entry(level.clone()).or_insert(0) += 1;
            }
            if let Some(ref source) = entry.source {
                *source_distribution.entry(source.clone()).or_insert(0) += 1;
            }
        }
        
        ClusterStats {
            size,
            time_range,
            level_distribution,
            source_distribution,
        }
    }

    fn calculate_cluster_characteristics(&self, entries: &[LogEntry]) -> ClusterCharacteristics {
        // Find dominant log level
        let mut level_counts = HashMap::new();
        for entry in entries {
            if let Some(ref level) = entry.level {
                *level_counts.entry(level.clone()).or_insert(0) += 1;
            }
        }
        let dominant_level = level_counts.into_iter()
            .max_by_key(|(_, count)| *count)
            .map(|(level, _)| level);
        
        // Extract common keywords
        let mut keyword_counts = HashMap::new();
        for entry in entries {
            let keywords = extract_keywords(&entry.message);
            for keyword in keywords {
                *keyword_counts.entry(keyword).or_insert(0) += 1;
            }
        }
        let keywords: Vec<String> = keyword_counts.into_iter()
            .filter(|(_, count)| *count > entries.len() / 4) // Appear in >25% of entries
            .map(|(keyword, _)| keyword)
            .take(10)
            .collect();
        
        // Calculate anomaly score (simplified)
        let anomaly_score = if entries.len() < 5 {
            0.8 // Small clusters are potentially anomalous
        } else if keywords.iter().any(|k| k.contains("error") || k.contains("failed")) {
            0.6 // Error-related clusters
        } else {
            0.2 // Normal clusters
        };
        
        ClusterCharacteristics {
            dominant_level,
            keywords,
            anomaly_score,
        }
    }

    fn get_clusters(&self) -> Vec<LogClusterGroup> {
        self.clusters.clone()
    }
}

// === ANOMALY DETECTION IMPLEMENTATION ===

impl AnomalyDetector {
    fn new(threshold: f64, time_window: Duration) -> Self {
        Self {
            baseline: BaselineModel {
                frequency_patterns: HashMap::new(),
                timing_patterns: HashMap::new(),
                sequence_patterns: HashMap::new(),
            },
            anomalies: Vec::new(),
            threshold,
            time_window,
        }
    }

    fn build_baseline(&mut self, entries: &[LogEntry]) -> Result<()> {
        // Build frequency patterns
        let mut pattern_counts = HashMap::new();
        for entry in entries {
            let pattern = self.extract_pattern(&entry.message);
            *pattern_counts.entry(pattern).or_insert(0) += 1;
        }
        
        for (pattern, count) in pattern_counts {
            let frequency = count as f64 / entries.len() as f64;
            self.baseline.frequency_patterns.insert(pattern, FrequencyProfile {
                expected_frequency: frequency,
                std_deviation: frequency * 0.1, // Simple estimate
                confidence_interval: (frequency * 0.8, frequency * 1.2),
            });
        }
        
        Ok(())
    }

    fn detect_anomalies(&mut self, entries: &[LogEntry]) -> Result<()> {
        self.anomalies.clear();
        
        // Detect frequency anomalies
        self.detect_frequency_anomalies(entries)?;
        
        // Detect novel patterns
        self.detect_novel_patterns(entries)?;
        
        // Detect cluster outliers (simplified)
        self.detect_cluster_outliers(entries)?;
        
        Ok(())
    }

    fn detect_frequency_anomalies(&mut self, entries: &[LogEntry]) -> Result<()> {
        let mut current_counts = HashMap::new();
        for entry in entries {
            let pattern = self.extract_pattern(&entry.message);
            *current_counts.entry(pattern).or_insert(0) += 1;
        }
        
        for (pattern, count) in current_counts {
            if let Some(baseline) = self.baseline.frequency_patterns.get(&pattern) {
                let current_frequency = count as f64 / entries.len() as f64;
                let deviation = (current_frequency - baseline.expected_frequency).abs() / baseline.std_deviation;
                
                if deviation > self.threshold {
                    self.anomalies.push(Anomaly {
                        anomaly_type: AnomalyType::FrequencyAnomaly {
                            pattern: pattern.clone(),
                            expected: baseline.expected_frequency,
                            actual: current_frequency,
                            deviation,
                        },
                        severity: (deviation / self.threshold).min(1.0),
                        description: format!("Unusual frequency for pattern: {}", pattern),
                        evidence: entries.iter()
                            .filter(|e| self.extract_pattern(&e.message) == pattern)
                            .take(3)
                            .cloned()
                            .collect(),
                        detected_at: Utc::now(),
                        confidence: 0.8,
                    });
                }
            }
        }
        
        Ok(())
    }

    fn detect_novel_patterns(&mut self, entries: &[LogEntry]) -> Result<()> {
        for entry in entries {
            let pattern = self.extract_pattern(&entry.message);
            
            if !self.baseline.frequency_patterns.contains_key(&pattern) {
                // This is a novel pattern
                let similarity_to_known = self.calculate_similarity_to_known_patterns(&pattern);
                
                if similarity_to_known < 0.7 { // Sufficiently different
                    self.anomalies.push(Anomaly {
                        anomaly_type: AnomalyType::NovelPattern {
                            pattern: pattern.clone(),
                            similarity_to_known,
                        },
                        severity: 1.0 - similarity_to_known,
                        description: format!("Novel log pattern detected: {}", pattern),
                        evidence: vec![entry.clone()],
                        detected_at: Utc::now(),
                        confidence: 0.7,
                    });
                }
            }
        }
        
        Ok(())
    }

    fn detect_cluster_outliers(&mut self, entries: &[LogEntry]) -> Result<()> {
        // Simplified outlier detection
        for entry in entries {
            if entry.message.len() > 1000 || entry.message.len() < 10 {
                self.anomalies.push(Anomaly {
                    anomaly_type: AnomalyType::ClusterOutlier {
                        entry: entry.clone(),
                        distance_to_nearest: entry.message.len() as f64,
                        cluster_id: None,
                    },
                    severity: 0.5,
                    description: "Log entry with unusual length".to_string(),
                    evidence: vec![entry.clone()],
                    detected_at: Utc::now(),
                    confidence: 0.6,
                });
            }
        }
        
        Ok(())
    }

    fn extract_pattern(&self, message: &str) -> String {
        // Simplified pattern extraction - replace numbers with wildcards
        let re = Regex::new(r"\d+").unwrap();
        re.replace_all(message, "*").to_string()
    }

    fn calculate_similarity_to_known_patterns(&self, pattern: &str) -> f64 {
        let mut max_similarity: f64 = 0.0;
        
        for known_pattern in self.baseline.frequency_patterns.keys() {
            let similarity = calculate_string_similarity(pattern, known_pattern);
            max_similarity = max_similarity.max(similarity);
        }
        
        max_similarity
    }

    fn get_anomalies(&self) -> Vec<Anomaly> {
        self.anomalies.clone()
    }
}

// === UTILITY FUNCTIONS ===

fn tokenize_message(message: &str) -> Vec<String> {
    message
        .split_whitespace()
        .map(|s| s.to_string())
        .collect()
}

fn calculate_template_similarity(message: &str, template: &str) -> f64 {
    let message_tokens = tokenize_message(message);
    let template_tokens = tokenize_message(template);
    calculate_token_similarity(&message_tokens, &template_tokens)
}

fn calculate_token_similarity(tokens1: &[String], tokens2: &[String]) -> f64 {
    if tokens1.len() != tokens2.len() {
        return 0.0;
    }
    
    let matches = tokens1.iter()
        .zip(tokens2.iter())
        .filter(|(t1, t2)| t1 == t2 || *t2 == "*")
        .count();
    
    matches as f64 / tokens1.len() as f64
}

fn merge_tokens(tokens1: &[String], tokens2: &[String]) -> Vec<String> {
    if tokens1.len() != tokens2.len() {
        return tokens1.to_vec();
    }
    
    tokens1.iter()
        .zip(tokens2.iter())
        .map(|(t1, t2)| {
            if t1 == t2 {
                t1.clone()
            } else {
                "*".to_string()
            }
        })
        .collect()
}

fn extract_keywords(message: &str) -> Vec<String> {
    let stop_words: HashSet<&str> = ["the", "and", "or", "but", "in", "on", "at", "to", "for", "of", "with", "by", "a", "an", "is", "are", "was", "were"].iter().cloned().collect();
    
    message
        .split_whitespace()
        .map(|word| word.to_lowercase().trim_matches(|c: char| !c.is_alphanumeric()).to_string())
        .filter(|word| !word.is_empty() && !stop_words.contains(word.as_str()) && word.len() > 2)
        .take(10)
        .collect()
}

fn calculate_feature_distance(features1: &HashMap<String, f64>, features2: &HashMap<String, f64>) -> f64 {
    let mut all_keys: HashSet<String> = features1.keys().cloned().collect();
    all_keys.extend(features2.keys().cloned());
    
    let mut distance = 0.0;
    for key in all_keys {
        let val1 = features1.get(&key).unwrap_or(&0.0);
        let val2 = features2.get(&key).unwrap_or(&0.0);
        distance += (val1 - val2).powi(2);
    }
    
    distance.sqrt()
}

fn calculate_string_similarity(s1: &str, s2: &str) -> f64 {
    // Simple Jaccard similarity
    let words1: HashSet<&str> = s1.split_whitespace().collect();
    let words2: HashSet<&str> = s2.split_whitespace().collect();
    
    let intersection = words1.intersection(&words2).count();
    let union = words1.union(&words2).count();
    
    if union == 0 {
        0.0
    } else {
        intersection as f64 / union as f64
    }
}

impl Default for PatternMiner {
    fn default() -> Self {
        Self::new()
    }
}