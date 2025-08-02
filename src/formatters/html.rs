use crate::{LogEntry, LogLevel};
use chrono::Timelike;
use std::collections::HashMap;

pub struct HtmlFormatter;

impl HtmlFormatter {
    pub fn format_entries(entries: &[LogEntry]) -> String {
        let mut html = String::from(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Log Analysis Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            margin: 0;
            padding: 20px;
            background: #0a0a0a;
            color: #e0e0e0;
        }
        .container { max-width: 1400px; margin: 0 auto; }
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 30px;
            border-radius: 15px;
            margin-bottom: 30px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.3);
        }
        h1 { margin: 0; font-size: 2.5em; color: white; }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin: 30px 0;
        }
        .stat-card {
            background: #1a1a1a;
            padding: 25px;
            border-radius: 12px;
            border: 1px solid #333;
            transition: transform 0.2s, box-shadow 0.2s;
        }
        .stat-card:hover {
            transform: translateY(-5px);
            box-shadow: 0 10px 25px rgba(102, 126, 234, 0.2);
        }
        .stat-value {
            font-size: 2.5em;
            font-weight: bold;
            margin: 10px 0;
        }
        .stat-label {
            color: #888;
            text-transform: uppercase;
            font-size: 0.9em;
        }
        .chart-container {
            background: #1a1a1a;
            padding: 25px;
            border-radius: 12px;
            margin: 20px 0;
            border: 1px solid #333;
        }
        .health-indicator {
            display: inline-flex;
            align-items: center;
            gap: 10px;
            padding: 10px 20px;
            border-radius: 50px;
            font-weight: bold;
        }
        .health-good { background: #10b981; color: white; }
        .health-warning { background: #f59e0b; color: white; }
        .health-critical { background: #ef4444; color: white; }
        .log-entry {
            background: #1a1a1a;
            border: 1px solid #333;
            border-radius: 8px;
            padding: 20px;
            margin: 15px 0;
            transition: all 0.2s;
        }
        .log-entry:hover {
            border-color: #667eea;
            box-shadow: 0 5px 15px rgba(102, 126, 234, 0.1);
        }
        .log-level {
            display: inline-block;
            padding: 5px 15px;
            border-radius: 20px;
            font-weight: bold;
            font-size: 0.9em;
        }
        .level-fatal { background: #991b1b; color: white; }
        .level-error { background: #dc2626; color: white; }
        .level-warn { background: #d97706; color: white; }
        .level-info { background: #0891b2; color: white; }
        .level-debug { background: #6b7280; color: white; }
        .level-trace { background: #4b5563; color: white; }
        .timeline {
            height: 300px;
            margin: 30px 0;
        }
        #searchBox {
            width: 100%;
            padding: 15px;
            background: #1a1a1a;
            border: 2px solid #333;
            border-radius: 8px;
            color: white;
            font-size: 16px;
            margin: 20px 0;
        }
        #searchBox:focus {
            outline: none;
            border-color: #667eea;
        }
        .filter-buttons {
            display: flex;
            gap: 10px;
            margin: 20px 0;
            flex-wrap: wrap;
        }
        .filter-btn {
            padding: 10px 20px;
            border-radius: 25px;
            border: 2px solid #333;
            background: transparent;
            color: #e0e0e0;
            cursor: pointer;
            transition: all 0.2s;
        }
        .filter-btn:hover {
            border-color: #667eea;
            background: #667eea;
            color: white;
        }
        .filter-btn.active {
            background: #667eea;
            border-color: #667eea;
            color: white;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔍 Log Analysis Dashboard</h1>
            <p style="margin: 10px 0 0 0; opacity: 0.9;">Interactive log visualization and analysis</p>
        </div>
"#);

        // Calculate statistics
        let stats = Self::calculate_stats(entries);
        
        // Add health indicator
        let health = if stats.error_count > 0 { 
            ("health-critical", "⚠️ Critical Issues Detected")
        } else if stats.warn_count > 0 {
            ("health-warning", "⚠️ Warnings Present")
        } else {
            ("health-good", "✅ All Systems Operational")
        };
        
        html.push_str(&format!(r#"
        <div class="health-indicator {}">{}</div>
        
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-label">Total Entries</div>
                <div class="stat-value">{}</div>
            </div>
            <div class="stat-card" style="border-color: #ef4444;">
                <div class="stat-label">Errors</div>
                <div class="stat-value" style="color: #ef4444;">{}</div>
            </div>
            <div class="stat-card" style="border-color: #f59e0b;">
                <div class="stat-label">Warnings</div>
                <div class="stat-value" style="color: #f59e0b;">{}</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Time Range</div>
                <div class="stat-value" style="font-size: 1.2em;">{}</div>
            </div>
        </div>

        <input type="text" id="searchBox" placeholder="🔍 Search logs..." onkeyup="filterLogs()">
        
        <div class="filter-buttons">
            <button class="filter-btn active" onclick="filterByLevel('all')">All Levels</button>
            <button class="filter-btn" onclick="filterByLevel('error')">Errors Only</button>
            <button class="filter-btn" onclick="filterByLevel('warn')">Warnings</button>
            <button class="filter-btn" onclick="filterByLevel('info')">Info</button>
        </div>

        <div class="chart-container">
            <h2>📊 Log Level Distribution</h2>
            <canvas id="levelChart"></canvas>
        </div>

        <div class="chart-container">
            <h2>📈 Activity Timeline</h2>
            <canvas id="timelineChart"></canvas>
        </div>

        <h2>📜 Log Entries</h2>
        <div id="logEntries">
"#, health.0, health.1, stats.total, stats.error_count, stats.warn_count, stats.time_range));

        // Add log entries
        for (i, entry) in entries.iter().enumerate() {
            let level_class = match &entry.level {
                Some(LogLevel::Fatal) => "level-fatal",
                Some(LogLevel::Error) => "level-error",
                Some(LogLevel::Warn) => "level-warn",
                Some(LogLevel::Info) => "level-info",
                Some(LogLevel::Debug) => "level-debug",
                Some(LogLevel::Trace) => "level-trace",
                _ => "level-info",
            };
            
            let level_text = match &entry.level {
                Some(l) => format!("{:?}", l).to_uppercase(),
                None => "UNKNOWN".to_string(),
            };

            let timestamp = entry.timestamp
                .map(|ts| ts.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_else(|| "Unknown".to_string());

            html.push_str(&format!(r#"
            <div class="log-entry" data-level="{}" data-index="{}">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
                    <span class="log-level {}">{}</span>
                    <span style="color: #888;">#{} • {}</span>
                </div>
                <div style="font-family: monospace; white-space: pre-wrap; margin-top: 15px;">{}</div>
            </div>
"#, level_text.to_lowercase(), i, level_class, level_text, i + 1, timestamp, 
    html_escape::encode_text(&entry.message)));
        }

        // Add JavaScript for interactivity
        html.push_str(&Self::generate_javascript(entries));
        
        html.push_str(r#"
        </div>
    </div>
</body>
</html>"#);

        html
    }

    fn calculate_stats(entries: &[LogEntry]) -> Stats {
        let total = entries.len();
        let error_count = entries.iter()
            .filter(|e| matches!(e.level, Some(LogLevel::Error) | Some(LogLevel::Fatal)))
            .count();
        let warn_count = entries.iter()
            .filter(|e| matches!(e.level, Some(LogLevel::Warn)))
            .count();
        
        let time_range = if let (Some(first), Some(last)) = (
            entries.first().and_then(|e| e.timestamp),
            entries.last().and_then(|e| e.timestamp)
        ) {
            let _duration = last.signed_duration_since(first);
            format!("{} - {}", 
                first.format("%H:%M:%S"),
                last.format("%H:%M:%S"))
        } else {
            "Unknown".to_string()
        };

        Stats { total, error_count, warn_count, time_range }
    }

    fn generate_javascript(entries: &[LogEntry]) -> String {
        // Calculate data for charts
        let mut level_counts: HashMap<String, usize> = HashMap::new();
        let mut hourly_counts: HashMap<u32, usize> = HashMap::new();

        for entry in entries {
            let level = match &entry.level {
                Some(l) => format!("{:?}", l),
                None => "Unknown".to_string(),
            };
            *level_counts.entry(level).or_insert(0) += 1;

            if let Some(ts) = entry.timestamp {
                *hourly_counts.entry(ts.hour()).or_insert(0) += 1;
            }
        }

        format!(r#"
        <script>
        // Level distribution chart
        const levelCtx = document.getElementById('levelChart').getContext('2d');
        new Chart(levelCtx, {{
            type: 'doughnut',
            data: {{
                labels: {:?},
                datasets: [{{
                    data: {:?},
                    backgroundColor: [
                        '#991b1b', // Fatal
                        '#dc2626', // Error
                        '#d97706', // Warn
                        '#0891b2', // Info
                        '#6b7280', // Debug
                        '#4b5563'  // Trace
                    ]
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {{
                    legend: {{
                        position: 'right',
                        labels: {{ color: '#e0e0e0' }}
                    }}
                }}
            }}
        }});

        // Timeline chart
        const timelineCtx = document.getElementById('timelineChart').getContext('2d');
        const hours = Array.from({{length: 24}}, (_, i) => i);
        const hourlyCounts = {:?};
        
        new Chart(timelineCtx, {{
            type: 'line',
            data: {{
                labels: hours.map(h => `${{h}}:00`),
                datasets: [{{
                    label: 'Log Entries',
                    data: hours.map(h => hourlyCounts[h] || 0),
                    borderColor: '#667eea',
                    backgroundColor: 'rgba(102, 126, 234, 0.1)',
                    tension: 0.3
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                scales: {{
                    y: {{ 
                        beginAtZero: true,
                        ticks: {{ color: '#888' }}
                    }},
                    x: {{ ticks: {{ color: '#888' }} }}
                }},
                plugins: {{
                    legend: {{ display: false }}
                }}
            }}
        }});

        // Search functionality
        function filterLogs() {{
            const searchTerm = document.getElementById('searchBox').value.toLowerCase();
            const entries = document.querySelectorAll('.log-entry');
            
            entries.forEach(entry => {{
                const text = entry.textContent.toLowerCase();
                entry.style.display = text.includes(searchTerm) ? 'block' : 'none';
            }});
        }}

        // Filter by level
        function filterByLevel(level) {{
            const entries = document.querySelectorAll('.log-entry');
            const buttons = document.querySelectorAll('.filter-btn');
            
            buttons.forEach(btn => btn.classList.remove('active'));
            event.target.classList.add('active');
            
            entries.forEach(entry => {{
                if (level === 'all') {{
                    entry.style.display = 'block';
                }} else {{
                    const entryLevel = entry.dataset.level;
                    entry.style.display = entryLevel === level ? 'block' : 'none';
                }}
            }});
        }}
        </script>
"#, 
            level_counts.keys().collect::<Vec<_>>(),
            level_counts.values().collect::<Vec<_>>(),
            hourly_counts
        )
    }
}

struct Stats {
    total: usize,
    error_count: usize,
    warn_count: usize,
    time_range: String,
}