use std::cmp::Ordering;

use cpui::Bitmap;

/// Windows Efficiency Mode (EcoQoS) state for a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum EfficiencyMode {
    /// Efficiency Mode (EcoQoS) is active on this process.
    Active,
    /// Normal scheduling mode.
    #[default]
    Normal,
    /// Unable to query (protected/system process or insufficient privileges).
    Unavailable,
}

impl EfficiencyMode {
    pub fn sort_rank(self) -> u8 {
        match self {
            EfficiencyMode::Active => 2,
            EfficiencyMode::Normal => 1,
            EfficiencyMode::Unavailable => 0,
        }
    }
}

/// Snapshot of a single Windows process.
#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub name_lower: String,
    pub exe_path: Option<String>,
    pub icon: Option<Bitmap>,
    pub efficiency: EfficiencyMode,
    /// CPU usage percentage (0.0 ..= 100.0).
    pub cpu_percent: f32,
    /// Memory usage in bytes (Private Working Set, matching Task Manager).
    pub memory_bytes: u64,
    /// Disk I/O throughput in bytes/sec (read + write).
    pub disk_bytes_per_sec: f64,
    /// Network throughput in bytes/sec (TCP in + out when available).
    pub network_bytes_per_sec: f64,
    /// Active TCP connection count for this process.
    pub tcp_connections: u32,
    pub threads: u32,
    pub handles: u32,
}

/// System-wide resource summary shown in the top bar.
#[derive(Debug, Clone, Default)]
pub struct SystemSummary {
    pub total_cpu_percent: f32,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub memory_load_percent: u32,
    pub total_disk_bytes_per_sec: f64,
    pub total_network_bytes_per_sec: f64,
    pub process_count: usize,
    pub efficiency_count: usize,
    pub is_elevated: bool,
    pub network_stats_active: bool,
}

/// Complete periodic sample delivered from the background collector to the UI.
#[derive(Debug, Clone, Default)]
pub struct SnapshotData {
    pub processes: Vec<ProcessInfo>,
    pub summary: SystemSummary,
}

/// Format memory size (bytes) into human-readable MB / GB / KB.
pub fn format_memory(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Format throughput (bytes/sec) into B/s, KB/s, MB/s, GB/s.
pub fn format_rate(bytes_per_sec: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;

    if bytes_per_sec < 1.0 {
        "0 B/s".to_string()
    } else if bytes_per_sec >= GB {
        format!("{:.2} GB/s", bytes_per_sec / GB)
    } else if bytes_per_sec >= MB {
        format!("{:.2} MB/s", bytes_per_sec / MB)
    } else if bytes_per_sec >= KB {
        format!("{:.1} KB/s", bytes_per_sec / KB)
    } else {
        format!("{:.0} B/s", bytes_per_sec)
    }
}

/// Format network column cell: speed if > 0, otherwise show active connections when present.
pub fn format_network(bytes_per_sec: f64, tcp_connections: u32, stats_active: bool) -> String {
    if bytes_per_sec >= 1.0 {
        format_rate(bytes_per_sec)
    } else if !stats_active && tcp_connections > 0 {
        format!("0 B/s ({tcp_connections}连接)")
    } else {
        "0 B/s".to_string()
    }
}

/// Format CPU percentage cleanly.
pub fn format_cpu(percent: f32) -> String {
    if percent < 0.05 {
        "0.0%".to_string()
    } else {
        format!("{percent:.1}%")
    }
}

/// Compare two `ProcessInfo` entries by column index (ascending order).
/// Columns:
/// 0: 名称, 1: 效率模式, 2: CPU, 3: 内存, 4: 磁盘, 5: 网络, 6: PID
pub fn cmp_process_by_column(a: &ProcessInfo, b: &ProcessInfo, column: usize) -> Ordering {
    let primary = match column {
        0 => a.name_lower.cmp(&b.name_lower),
        1 => a.efficiency.sort_rank().cmp(&b.efficiency.sort_rank()),
        2 => a.cpu_percent.total_cmp(&b.cpu_percent),
        3 => a.memory_bytes.cmp(&b.memory_bytes),
        4 => a.disk_bytes_per_sec.total_cmp(&b.disk_bytes_per_sec),
        5 => a
            .network_bytes_per_sec
            .total_cmp(&b.network_bytes_per_sec)
            .then_with(|| a.tcp_connections.cmp(&b.tcp_connections)),
        6 => a.pid.cmp(&b.pid),
        _ => Ordering::Equal,
    };
    primary.then_with(|| a.pid.cmp(&b.pid))
}
