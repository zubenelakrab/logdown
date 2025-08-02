# 🚀 LogDown Deployment Guide

Complete setup and deployment instructions for LogDown log analysis tool.

## 📋 Prerequisites

### System Requirements
- **Rust 1.70+** (for building from source)
- **Linux/macOS/Windows** (cross-platform support)
- **Memory**: Minimum 256MB RAM, recommended 1GB+ for large files
- **Storage**: 100MB for binary, additional space for log files

### Dependencies
- Git (for cloning repository)
- Build tools (gcc/clang for compilation)

## 🛠️ Installation

### Method 1: Build from Source
```bash
# Clone repository
git clone https://github.com/your-username/logdown.git
cd logdown

# Build optimized release
cargo build --release

# The binary will be available at ./target/release/logdown
```

### Method 2: Install via Cargo
```bash
# Install globally via Cargo
cargo install --path .

# Or install from crates.io (when published)
cargo install logdown
```

### Method 3: Download Pre-built Binary
```bash
# Download from GitHub releases (when available)
wget https://github.com/your-username/logdown/releases/latest/download/logdown-linux
chmod +x logdown-linux
sudo mv logdown-linux /usr/local/bin/logdown
```

## 🚀 Quick Start

### Basic Usage
```bash
# Simple log analysis
./target/release/logdown /var/log/apache2/access.log --verbose

# Generate HTML dashboard
./target/release/logdown app.log --html -o dashboard.html

# Security analysis
./target/release/logdown security.log --analyze-security --threat-threshold medium
```

## 🏗️ Production Deployment Scenarios

### 1. 🖥️ **Single Server Setup**

Perfect for small to medium applications with centralized logging.

```bash
# Create logdown user and directories
sudo useradd -r -s /bin/false logdown
sudo mkdir -p /opt/logdown/{bin,config,logs,reports}
sudo chown -R logdown:logdown /opt/logdown

# Copy binary
sudo cp ./target/release/logdown /opt/logdown/bin/
sudo chown logdown:logdown /opt/logdown/bin/logdown
sudo chmod +x /opt/logdown/bin/logdown
```

#### Systemd Service
```ini
# /etc/systemd/system/logdown.service
[Unit]
Description=LogDown Log Analysis Service
After=network.target

[Service]
Type=simple
User=logdown
Group=logdown
WorkingDirectory=/opt/logdown
ExecStart=/opt/logdown/bin/logdown /var/log/application.log \
  --output /opt/logdown/reports/analysis.md \
  --analyze-security \
  --profile-performance \
  --correlate \
  --verbose
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl enable logdown
sudo systemctl start logdown
sudo systemctl status logdown
```

### 2. 🌐 **Multi-Server Environment**

For distributed applications with multiple log sources.

#### Log Forwarding Setup
```bash
# On each application server, forward logs to central LogDown server
rsyslog.conf:
*.* @@logdown-server:5140

# Or use filebeat/fluentd to forward logs
```

#### Central Analysis Server
```bash
# Run LogDown in distributed mode
./target/release/logdown /dev/null \
  --distributed \
  --tcp-port 5140 \
  --http-port 8080 \
  --correlate \
  --analyze-security \
  --profile-performance \
  --verbose
```

### 3. 🔒 **Security-Focused Deployment**

For environments requiring security monitoring and compliance.

```bash
# Security analysis with alerts
./target/release/logdown /var/log/security.log \
  --analyze-security \
  --threat-threshold low \
  --export-security /secure/threats-$(date +%Y%m%d-%H%M).json \
  --anonymize \
  --gdpr-mode \
  --verbose
```

#### Security Monitoring Script
```bash
#!/bin/bash
# /opt/logdown/scripts/security-monitor.sh

LOGFILE="/var/log/security.log"
REPORT_DIR="/secure/reports"
DATE=$(date +%Y%m%d-%H%M)

/opt/logdown/bin/logdown "$LOGFILE" \
  --analyze-security \
  --threat-threshold medium \
  --export-security "$REPORT_DIR/threats-$DATE.json" \
  --output "$REPORT_DIR/security-analysis-$DATE.md" \
  --verbose

# Send alert if threats detected
if [ -s "$REPORT_DIR/threats-$DATE.json" ]; then
  # Send notification (email, Slack, etc.)
  echo "Security threats detected - check $REPORT_DIR/threats-$DATE.json"
fi
```

### 4. 📊 **Performance Monitoring**

For application performance analysis and optimization.

```bash
# Performance monitoring with correlation
./target/release/logdown /var/log/api.log \
  --profile-performance \
  --correlate \
  --show-threads \
  --export-performance /monitoring/perf-$(date +%H%M).json \
  --html \
  --output /var/www/html/performance-dashboard.html
```

## 🐳 Docker Deployment

### Dockerfile
```dockerfile
FROM rust:1.70-alpine AS builder

WORKDIR /app
COPY . .
RUN apk add --no-cache musl-dev
RUN cargo build --release

FROM alpine:latest
RUN apk --no-cache add ca-certificates
WORKDIR /root/

COPY --from=builder /app/target/release/logdown .
EXPOSE 8080

CMD ["./logdown", "--distributed", "--http-port", "8080"]
```

### Docker Compose
```yaml
version: '3.8'
services:
  logdown:
    build: .
    ports:
      - "8080:8080"
      - "5140:5140"
    volumes:
      - ./logs:/logs:ro
      - ./reports:/reports
    environment:
      - RUST_LOG=info
    command: >
      ./logdown /logs/app.log
      --analyze-security
      --profile-performance
      --correlate
      --output /reports/analysis.html
      --html
```

### Kubernetes Deployment
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: logdown
spec:
  replicas: 2
  selector:
    matchLabels:
      app: logdown
  template:
    metadata:
      labels:
        app: logdown
    spec:
      containers:
      - name: logdown
        image: logdown:latest
        ports:
        - containerPort: 8080
        volumeMounts:
        - name: logs
          mountPath: /logs
          readOnly: true
        - name: reports
          mountPath: /reports
        args:
        - "/logs/app.log"
        - "--analyze-security"
        - "--profile-performance"
        - "--correlate"
        - "--html"
        - "--output"
        - "/reports/analysis.html"
      volumes:
      - name: logs
        persistentVolumeClaim:
          claimName: logs-pvc
      - name: reports
        persistentVolumeClaim:
          claimName: reports-pvc
```

## 🔧 Configuration

### Environment Variables
```bash
# Performance tuning
export RUST_LOG=info                    # Logging level
export RAYON_NUM_THREADS=4              # Parallel processing threads

# Memory optimization
export LOGDOWN_BUFFER_SIZE=1048576      # 1MB buffer for large files
export LOGDOWN_MAX_LINE_LENGTH=65536    # Maximum line length

# Security settings
export LOGDOWN_THREAT_THRESHOLD=medium   # Default threat threshold
export LOGDOWN_ENABLE_GDPR=true         # Enable GDPR compliance
```

### Configuration File (Optional)
```toml
# /opt/logdown/config/logdown.toml
[general]
buffer_size = 1048576
max_line_length = 65536
parallel_threads = 4

[security]
threat_threshold = "medium"
enable_gdpr = true
anonymize_pii = true

[performance]
enable_profiling = true
correlation_window = 60

[output]
default_format = "markdown"
include_debug_info = false
```

## 📈 Performance Tuning

### Large File Processing
```bash
# For files > 1GB
export LOGDOWN_BUFFER_SIZE=4194304      # 4MB buffer
export RAYON_NUM_THREADS=8              # More parallel threads

# Use memory mapping for very large files
./target/release/logdown huge-file.log --limit 1000000 --verbose
```

### Memory Optimization
```bash
# Process in chunks for memory-constrained environments
./target/release/logdown large-file.log \
  --limit 100000 \
  --output chunk-1.md

# Use errors-only mode for quick scans
./target/release/logdown app.log --errors-only --verbose
```

## 🔍 Monitoring and Maintenance

### Health Checks
```bash
#!/bin/bash
# Health check script
LOGDOWN_PID=$(pgrep -f logdown)
if [ -z "$LOGDOWN_PID" ]; then
  echo "LogDown is not running"
  exit 1
else
  echo "LogDown is running (PID: $LOGDOWN_PID)"
  exit 0
fi
```

### Log Rotation
```bash
# Rotate LogDown's own logs
/etc/logrotate.d/logdown:
/opt/logdown/logs/*.log {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    postrotate
        systemctl reload logdown
    endscript
}
```

## 🚨 Troubleshooting

### Common Issues

#### Permission Denied
```bash
# Fix file permissions
sudo chown -R logdown:logdown /opt/logdown
sudo chmod +x /opt/logdown/bin/logdown
```

#### High Memory Usage
```bash
# Reduce buffer size
export LOGDOWN_BUFFER_SIZE=262144       # 256KB

# Process in smaller chunks
./target/release/logdown large.log --limit 50000
```

#### Slow Processing
```bash
# Increase parallel threads
export RAYON_NUM_THREADS=8

# Disable heavy analysis for speed
./target/release/logdown app.log --errors-only
```

### Debug Mode
```bash
# Enable detailed logging
export RUST_LOG=debug
./target/release/logdown app.log --verbose
```

## 📚 Integration Examples

### Grafana Dashboard
```bash
# Export metrics for Grafana
./target/release/logdown api.log \
  --profile-performance \
  --json-export \
  --output metrics.json

# Use jq to format for Prometheus
cat metrics.json | jq '.performance.response_times[]'
```

### Slack Notifications
```bash
# Send analysis results to Slack
ANALYSIS=$(./target/release/logdown app.log --errors-only --json-export)
curl -X POST -H 'Content-type: application/json' \
  --data "{\"text\":\"Log Analysis Complete: $ANALYSIS\"}" \
  YOUR_SLACK_WEBHOOK_URL
```

## 🔐 Security Considerations

### File Permissions
- Run LogDown as dedicated user with minimal privileges
- Ensure log files are readable but not writable by LogDown user
- Store reports in secure location with appropriate permissions

### Network Security
- Use TLS for distributed mode communications
- Implement firewall rules for LogDown ports
- Regularly update LogDown binary for security patches

### Data Privacy
- Always use `--anonymize` flag for sensitive data
- Enable `--gdpr-mode` for compliance requirements
- Regularly audit exported data for privacy compliance

---

*For detailed command-line options, see the [API Reference](API_REFERENCE.md).*
*For feature overview, see the [README](README.md).*