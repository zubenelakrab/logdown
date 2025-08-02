# 📚 LogDown API Reference

Complete command-line interface documentation for LogDown log analysis tool.

## 🎯 Command Line Interface

### Basic Usage
```bash
logdown <INPUT_FILE> [OPTIONS]
```

### 🔧 Core Options

| Flag | Description | Example |
|------|-------------|---------|
| `-o, --output <FILE>` | Output file path | `-o analysis.md` |
| `-v, --verbose` | Verbose output with debugging info | `--verbose` |
| `--errors-only` | Show only errors and warnings | `--errors-only` |
| `--limit <N>` | Process only first N lines | `--limit 1000` |

### 📊 Output Formats

| Flag | Format | Description |
|------|--------|-------------|
| (default) | Markdown | Beautiful dashboard-style reports |
| `--html` | Interactive HTML | Charts and interactive elements |
| `--json-export` | JSON | Machine-readable data export |

### 🔗 Analysis Features

| Flag | Feature | Description |
|------|---------|-------------|
| `--correlate` | Cross-system correlation | Link requests across services |
| `--show-threads` | Thread visualization | Display request flows |
| `--mine-patterns` | Pattern mining | Extract log templates using Drain algorithm |
| `--detect-anomalies` | Anomaly detection | Identify statistical outliers |

#### Example: Advanced Analysis
```bash
logdown app.log --correlate --mine-patterns --detect-anomalies --verbose
```

### 🛡️ Security Analysis

| Flag | Feature | Description |
|------|---------|-------------|
| `--analyze-security` | Threat detection | SQL injection, XSS, directory traversal |
| `--threat-threshold <LEVEL>` | Threat sensitivity | low, medium, high |
| `--export-security <FILE>` | Security report | JSON export of threats |

#### Example: Security Analysis
```bash
logdown security.log --analyze-security --threat-threshold medium --export-security threats.json
```

### 📈 Performance Profiling

| Flag | Feature | Description |
|------|---------|-------------|
| `--profile-performance` | Performance analysis | Response time, bottlenecks |
| `--export-performance <FILE>` | Performance report | JSON export of metrics |
| `--perf-window <SECONDS>` | Analysis window | Time window for calculations |

#### Example: Performance Analysis
```bash
logdown api.log --profile-performance --export-performance perf.json --correlate
```

### 🔒 Privacy Protection

| Flag | Feature | Description |
|------|---------|-------------|
| `--anonymize` | PII anonymization | Mask sensitive data |
| `--gdpr-mode` | GDPR compliance | Enable privacy controls |
| `--export-anonymized <FILE>` | Anonymized export | Safe data export |

#### Example: Privacy-Safe Analysis
```bash
logdown user-logs.log --anonymize --gdpr-mode --export-anonymized safe-data.json
```

### 🔥 Multi-line Processing

LogDown automatically detects and processes multi-line log entries:

- **Stack Traces**: Java exceptions with full call stacks
- **JSON Objects**: Multi-line JSON structures in logs
- **SQL Queries**: Multi-line database queries
- **Error Blocks**: Indented error information

#### Example: Multi-line Analysis
```bash
logdown application.log --correlate --verbose
# Automatically handles stack traces and JSON objects
```

## 📄 Supported Log Formats

LogDown automatically detects and parses multiple log formats:

- **Apache Common/Combined Log Format**
- **Nginx Access Logs**
- **JSON Structured Logs**
- **Syslog Format**
- **Windows Event Logs**
- **Application Logs** (custom formats)
- **Multi-line Logs** (stack traces, JSON)

## 🚀 Usage Examples

### Basic Analysis
```bash
# Simple log analysis with beautiful markdown output
logdown /var/log/apache2/access.log --verbose

# Generate interactive HTML dashboard
logdown app.log --html -o dashboard.html

# Export data as JSON for further processing
logdown system.log --json-export -o data.json
```

### Security Monitoring
```bash
# Comprehensive security analysis
logdown web-logs.log --analyze-security --threat-threshold medium

# Export security findings
logdown security.log --analyze-security --export-security threats.json
```

### Performance Analysis
```bash
# Analyze API performance
logdown api.log --profile-performance --correlate

# Export performance metrics
logdown slow-queries.log --profile-performance --export-performance metrics.json
```

### Privacy-Safe Processing
```bash
# Anonymize sensitive data
logdown user-data.log --anonymize --gdpr-mode

# Export anonymized dataset
logdown personal.log --anonymize --export-anonymized safe-export.json
```

### Advanced Correlation
```bash
# Cross-system request tracking
logdown distributed-logs.log --correlate --show-threads

# Pattern mining with anomaly detection
logdown large-dataset.log --mine-patterns --detect-anomalies
```

## ⚙️ Output Structure

### Markdown Report
- 📊 **Overview**: Summary statistics and health status
- 📈 **Log Level Distribution**: Visual breakdown of log levels
- 🚨 **Common Issues**: Detected problems and patterns
- 📜 **Detailed Entries**: Complete log analysis with insights
- 🔗 **Correlation**: Request flows and threading

### JSON Export
```json
{
  "summary": {
    "total_entries": 1000,
    "error_count": 15,
    "warning_count": 32,
    "processing_time_ms": 45
  },
  "entries": [...],
  "patterns": [...],
  "security": {...},
  "performance": {...}
}
```

### HTML Dashboard
- Interactive charts and visualizations
- Filterable log entries
- Performance metrics graphs
- Security threat timeline
- Export capabilities

## 📈 Performance Notes

- **Processing Speed**: 25,000+ lines per second
- **Memory Usage**: Ultra-efficient with zero-allocation parsing
- **File Size**: Handles multi-GB log files efficiently
- **Parallel Processing**: Automatic CPU utilization
- **Format Detection**: Automatic with minimal overhead

---

*For more examples and advanced usage, see the [README](README.md) and [Deployment Guide](DEPLOYMENT_GUIDE.md).*