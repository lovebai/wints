use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use cpui::{Bitmap, Sort};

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

/// Aggregated Efficiency Mode state for a process group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupEfficiency {
    AllActive,
    Partial(usize),
    Normal,
    Unavailable,
}

impl GroupEfficiency {
    pub fn sort_rank(self) -> u8 {
        match self {
            GroupEfficiency::AllActive => 3,
            GroupEfficiency::Partial(_) => 2,
            GroupEfficiency::Normal => 1,
            GroupEfficiency::Unavailable => 0,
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
    pub is_system: bool,
}

/// Returns whether a process is considered a Windows system / Session-0 service process.
pub fn is_system_process(pid: u32, session_id: u32, name_lower: &str) -> bool {
    if pid <= 4 || session_id == 0 {
        return true;
    }
    matches!(
        name_lower,
        "system"
            | "registry"
            | "memory compression"
            | "secure system"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
            | "svchost.exe"
            | "dwm.exe"
            | "fontdrvhost.exe"
            | "sihost.exe"
            | "ctfmon.exe"
            | "taskhostw.exe"
            | "runtimebroker.exe"
            | "dllhost.exe"
            | "conhost.exe"
            | "audiodg.exe"
            | "spoolsv.exe"
            | "wudfhost.exe"
            | "searchindexer.exe"
            | "applicationframehost.exe"
            | "startmenuexperiencehost.exe"
            | "shellexperiencehost.exe"
            | "textinputhost.exe"
            | "widgetservice.exe"
            | "securityhealthservice.exe"
            | "securityhealthsystray.exe"
            | "msmpeng.exe"
            | "nissrv.exe"
    )
}

impl ProcessInfo {
    /// Stable grouping key matching Windows Task Manager style (same executable or same image name).
    pub fn group_key(&self) -> String {
        if let Some(path) = &self.exe_path {
            path.to_lowercase()
        } else {
            self.name_lower.clone()
        }
    }
}

/// Aggregated group of multiple processes belonging to the same application.
#[derive(Debug, Clone)]
pub struct ProcessGroup {
    pub key: String,
    pub name: String,
    pub name_lower: String,
    pub exe_path: Option<String>,
    pub icon: Option<Bitmap>,
    pub count: usize,
    pub pids: Vec<u32>,
    pub efficiency: GroupEfficiency,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub disk_bytes_per_sec: f64,
    pub network_bytes_per_sec: f64,
    pub tcp_connections: u32,
    pub min_pid: u32,
}

/// A row rendered in the process table (either standalone, collapsible group header, or expanded child).
#[derive(Debug, Clone)]
pub enum DisplayRow {
    Single(ProcessInfo),
    Group(ProcessGroup),
    Child { process: ProcessInfo },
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
        format!("0 B/s ({tcp_connections} conn)")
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

enum TopLevelEntry {
    Single(ProcessInfo),
    Group(ProcessGroup, Vec<ProcessInfo>),
}

impl TopLevelEntry {
    fn sort_key_name(&self) -> &str {
        match self {
            TopLevelEntry::Single(p) => &p.name_lower,
            TopLevelEntry::Group(g, _) => &g.name_lower,
        }
    }

    fn sort_key_eff(&self) -> u8 {
        match self {
            TopLevelEntry::Single(p) => match p.efficiency {
                EfficiencyMode::Active => 3,
                EfficiencyMode::Normal => 1,
                EfficiencyMode::Unavailable => 0,
            },
            TopLevelEntry::Group(g, _) => g.efficiency.sort_rank(),
        }
    }

    fn sort_key_cpu(&self) -> f32 {
        match self {
            TopLevelEntry::Single(p) => p.cpu_percent,
            TopLevelEntry::Group(g, _) => g.cpu_percent,
        }
    }

    fn sort_key_mem(&self) -> u64 {
        match self {
            TopLevelEntry::Single(p) => p.memory_bytes,
            TopLevelEntry::Group(g, _) => g.memory_bytes,
        }
    }

    fn sort_key_disk(&self) -> f64 {
        match self {
            TopLevelEntry::Single(p) => p.disk_bytes_per_sec,
            TopLevelEntry::Group(g, _) => g.disk_bytes_per_sec,
        }
    }

    fn sort_key_net(&self) -> (f64, u32) {
        match self {
            TopLevelEntry::Single(p) => (p.network_bytes_per_sec, p.tcp_connections),
            TopLevelEntry::Group(g, _) => (g.network_bytes_per_sec, g.tcp_connections),
        }
    }

    fn sort_key_pid(&self) -> u32 {
        match self {
            TopLevelEntry::Single(p) => p.pid,
            TopLevelEntry::Group(g, _) => g.min_pid,
        }
    }
}

fn cmp_top_level(a: &TopLevelEntry, b: &TopLevelEntry, column: usize) -> Ordering {
    let primary = match column {
        0 => a.sort_key_name().cmp(b.sort_key_name()),
        1 => a.sort_key_eff().cmp(&b.sort_key_eff()),
        2 => a.sort_key_cpu().total_cmp(&b.sort_key_cpu()),
        3 => a.sort_key_mem().cmp(&b.sort_key_mem()),
        4 => a.sort_key_disk().total_cmp(&b.sort_key_disk()),
        5 => {
            let (an, ac) = a.sort_key_net();
            let (bn, bc) = b.sort_key_net();
            an.total_cmp(&bn).then_with(|| ac.cmp(&bc))
        }
        6 => a.sort_key_pid().cmp(&b.sort_key_pid()),
        _ => Ordering::Equal,
    };
    primary.then_with(|| a.sort_key_pid().cmp(&b.sort_key_pid()))
}

/// Build the sorted list of table rows, optionally collapsing multi-instance apps into groups.
pub fn build_display_rows(
    mut filtered: Vec<ProcessInfo>,
    grouped: bool,
    expanded_groups: &HashSet<String>,
    sort: Option<Sort>,
) -> Vec<DisplayRow> {
    if !grouped {
        if let Some(sort) = sort {
            filtered.sort_by(|a, b| sort.order(cmp_process_by_column(a, b, sort.column)));
        } else {
            filtered.sort_by(|a, b| a.pid.cmp(&b.pid));
        }
        return filtered.into_iter().map(DisplayRow::Single).collect();
    }

    let mut buckets: HashMap<String, Vec<ProcessInfo>> = HashMap::new();
    for p in filtered {
        buckets.entry(p.group_key()).or_default().push(p);
    }

    let mut entries: Vec<TopLevelEntry> = Vec::with_capacity(buckets.len());
    for (key, mut members) in buckets {
        if members.len() == 1 {
            entries.push(TopLevelEntry::Single(members.pop().unwrap()));
            continue;
        }

        if let Some(sort) = sort {
            members.sort_by(|a, b| sort.order(cmp_process_by_column(a, b, sort.column)));
        } else {
            members.sort_by(|a, b| a.pid.cmp(&b.pid));
        }

        let first = &members[0];
        let count = members.len();
        let pids: Vec<u32> = members.iter().map(|p| p.pid).collect();
        let min_pid = members.iter().map(|p| p.pid).min().unwrap_or(0);
        let cpu_percent = members
            .iter()
            .map(|p| p.cpu_percent)
            .sum::<f32>()
            .clamp(0.0, 100.0);
        let memory_bytes = members
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.memory_bytes));
        let disk_bytes_per_sec = members.iter().map(|p| p.disk_bytes_per_sec).sum();
        let network_bytes_per_sec = members.iter().map(|p| p.network_bytes_per_sec).sum();
        let tcp_connections = members
            .iter()
            .fold(0u32, |acc, p| acc.saturating_add(p.tcp_connections));

        let active_eff = members
            .iter()
            .filter(|p| p.efficiency == EfficiencyMode::Active)
            .count();
        let normal_eff = members
            .iter()
            .filter(|p| p.efficiency == EfficiencyMode::Normal)
            .count();
        let efficiency = if active_eff == count {
            GroupEfficiency::AllActive
        } else if active_eff > 0 {
            GroupEfficiency::Partial(active_eff)
        } else if normal_eff > 0 {
            GroupEfficiency::Normal
        } else {
            GroupEfficiency::Unavailable
        };

        let group = ProcessGroup {
            key,
            name: first.name.clone(),
            name_lower: first.name_lower.clone(),
            exe_path: first.exe_path.clone(),
            icon: first.icon.clone(),
            count,
            pids,
            efficiency,
            cpu_percent,
            memory_bytes,
            disk_bytes_per_sec,
            network_bytes_per_sec,
            tcp_connections,
            min_pid,
        };
        entries.push(TopLevelEntry::Group(group, members));
    }

    if let Some(sort) = sort {
        entries.sort_by(|a, b| sort.order(cmp_top_level(a, b, sort.column)));
    } else {
        entries.sort_by(|a, b| a.sort_key_pid().cmp(&b.sort_key_pid()));
    }

    let mut rows = Vec::with_capacity(entries.len() + 32);
    for entry in entries {
        match entry {
            TopLevelEntry::Single(p) => rows.push(DisplayRow::Single(p)),
            TopLevelEntry::Group(g, members) => {
                let is_expanded = expanded_groups.contains(&g.key);
                rows.push(DisplayRow::Group(g));
                if is_expanded {
                    for p in members {
                        rows.push(DisplayRow::Child { process: p });
                    }
                }
            }
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_proc(pid: u32, name: &str, cpu: f32, mem: u64, eff: EfficiencyMode) -> ProcessInfo {
        ProcessInfo {
            pid,
            parent_pid: 1,
            name: name.to_string(),
            name_lower: name.to_lowercase(),
            exe_path: Some(format!(r"C:\Apps\{name}")),
            icon: None,
            efficiency: eff,
            cpu_percent: cpu,
            memory_bytes: mem,
            disk_bytes_per_sec: 100.0,
            network_bytes_per_sec: 50.0,
            tcp_connections: 1,
            threads: 4,
            handles: 50,
            is_system: false,
        }
    }

    #[test]
    fn groups_and_expands_multi_process_apps() {
        let procs = vec![
            mock_proc(10, "chrome.exe", 5.0, 200, EfficiencyMode::Active),
            mock_proc(11, "chrome.exe", 12.5, 300, EfficiencyMode::Normal),
            mock_proc(20, "notepad.exe", 1.0, 50, EfficiencyMode::Normal),
        ];

        // Collapsed
        let collapsed = build_display_rows(
            procs.clone(),
            true,
            &HashSet::new(),
            Some(Sort::descending(2)),
        );
        assert_eq!(collapsed.len(), 2);
        match &collapsed[0] {
            DisplayRow::Group(g) => {
                assert_eq!(g.name, "chrome.exe");
                assert_eq!(g.count, 2);
                assert_eq!(g.memory_bytes, 500);
                assert!((g.cpu_percent - 17.5).abs() < 0.01);
                assert_eq!(g.efficiency, GroupEfficiency::Partial(1));
            }
            _ => panic!("expected chrome group first"),
        }

        // Expanded
        let mut expanded_set = HashSet::new();
        expanded_set.insert(r"c:\apps\chrome.exe".to_string());
        let expanded = build_display_rows(procs, true, &expanded_set, Some(Sort::descending(2)));
        assert_eq!(expanded.len(), 4);
        assert!(matches!(expanded[0], DisplayRow::Group(_)));
        assert!(matches!(expanded[1], DisplayRow::Child { ref process } if process.pid == 11));
        assert!(matches!(expanded[2], DisplayRow::Child { ref process } if process.pid == 10));
        assert!(matches!(expanded[3], DisplayRow::Single(ref p) if p.pid == 20));
    }
}
