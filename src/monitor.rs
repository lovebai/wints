use std::collections::{HashMap, HashSet};
use std::time::Instant;

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetPerTcp6ConnectionEStats, GetPerTcpConnectionEStats,
    MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_LH, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, SetPerTcp6ConnectionEStats, SetPerTcpConnectionEStats,
    TCP_ESTATS_DATA_ROD_v0, TCP_ESTATS_DATA_RW_v0, TCP_TABLE_OWNER_PID_ALL, TcpConnectionEstatsData,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::SystemInformation::{
    GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO, GetSystemInfo,
};
use windows_sys::Win32::System::Threading::{
    GetPriorityClass, GetProcessInformation, GetSystemTimes, IDLE_PRIORITY_CLASS, OpenProcess,
    PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION, ProcessPowerThrottling,
    QueryFullProcessImageNameW,
};

use crate::actions::is_elevated;
use crate::icons::IconCache;
use crate::model::{
    EfficiencyMode, ProcessInfo, SnapshotData, SystemSummary, is_system_process,
};

const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC0000004u32 as i32;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

/// Native Windows x64/x86 `SYSTEM_PROCESS_INFORMATION` layout.
#[repr(C)]
struct SystemProcessInformation {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UnicodeString,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_page_count: usize,
    read_operation_count: i64,
    write_operation_count: i64,
    other_operation_count: i64,
    read_transfer_count: i64,
    write_transfer_count: i64,
    other_transfer_count: i64,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut u8,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[derive(Debug, Clone, Copy)]
struct PrevProcSample {
    cpu_time_100ns: u64,
    io_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TcpConnKey {
    V4 {
        pid: u32,
        local_addr: u32,
        local_port: u32,
        remote_addr: u32,
        remote_port: u32,
    },
    V6 {
        pid: u32,
        local_addr: [u8; 16],
        local_port: u32,
        remote_addr: [u8; 16],
        remote_port: u32,
    },
}

/// Stateful collector for Windows processes and system metrics.
pub struct ProcessMonitor {
    num_cpus: f64,
    is_elevated: bool,
    last_sample: Option<Instant>,
    prev_sys_times: Option<(u64, u64, u64)>,
    prev_procs: HashMap<u32, PrevProcSample>,
    prev_tcp_bytes: HashMap<TcpConnKey, u64>,
    exe_cache: HashMap<u32, Option<String>>,
    icon_cache: IconCache,
    raw_buf: Vec<u8>,
}

impl ProcessMonitor {
    pub fn new() -> Self {
        let num_cpus = unsafe {
            let mut info: SYSTEM_INFO = std::mem::zeroed();
            GetSystemInfo(&mut info);
            info.dwNumberOfProcessors.max(1) as f64
        };
        Self {
            num_cpus,
            is_elevated: is_elevated(),
            last_sample: None,
            prev_sys_times: None,
            prev_procs: HashMap::with_capacity(512),
            prev_tcp_bytes: HashMap::with_capacity(256),
            exe_cache: HashMap::with_capacity(512),
            icon_cache: IconCache::new(),
            raw_buf: vec![0u8; 512 * 1024],
        }
    }

    /// Collect a fresh snapshot of all processes and system summary metrics.
    pub fn sample(&mut self) -> SnapshotData {
        let now = Instant::now();
        let elapsed_secs = self
            .last_sample
            .map(|prev| now.duration_since(prev).as_secs_f64())
            .unwrap_or(0.0);
        self.last_sample = Some(now);

        let total_cpu_percent = self.sample_system_cpu();
        let (mem_used, mem_total, mem_load) = sample_system_memory();
        let (net_by_pid, tcp_counts, net_stats_active) =
            self.sample_network(elapsed_secs);

        let mut processes = Vec::with_capacity(self.prev_procs.len().max(256));
        let mut active_pids = HashSet::with_capacity(512);
        let mut new_prev_procs = HashMap::with_capacity(512);

        let mut total_disk_bps = 0.0f64;
        let mut total_net_bps = 0.0f64;
        let mut efficiency_count = 0usize;

        if self.query_system_processes() {
            let mut offset = 0usize;
            loop {
                if offset + std::mem::size_of::<SystemProcessInformation>() > self.raw_buf.len() {
                    break;
                }
                let entry = unsafe {
                    &*(self.raw_buf.as_ptr().add(offset) as *const SystemProcessInformation)
                };

                let pid = entry.unique_process_id as u32;
                let parent_pid = entry.inherited_from_unique_process_id as u32;

                // Skip System Idle Process (PID 0) from process table to keep CPU list clean like Task Manager.
                if pid != 0 {
                    active_pids.insert(pid);

                    let name = extract_image_name(entry, pid);
                    let name_lower = name.to_lowercase();

                    let cpu_time_100ns = entry
                        .kernel_time
                        .max(0)
                        .saturating_add(entry.user_time.max(0)) as u64;
                    let io_bytes = (entry.read_transfer_count.max(0) as u64)
                        .saturating_add(entry.write_transfer_count.max(0) as u64);

                    let (cpu_percent, disk_bytes_per_sec) = if elapsed_secs > 0.05 {
                        if let Some(prev) = self.prev_procs.get(&pid) {
                            let d_cpu = cpu_time_100ns.saturating_sub(prev.cpu_time_100ns) as f64;
                            // 100ns ticks per second = 10_000_000
                            let cpu = ((d_cpu / (elapsed_secs * 10_000_000.0 * self.num_cpus))
                                * 100.0)
                                .clamp(0.0, 100.0) as f32;
                            let d_io = io_bytes.saturating_sub(prev.io_bytes) as f64;
                            let disk = d_io / elapsed_secs;
                            (cpu, disk)
                        } else {
                            (0.0, 0.0)
                        }
                    } else {
                        (0.0, 0.0)
                    };

                    new_prev_procs.insert(
                        pid,
                        PrevProcSample {
                            cpu_time_100ns,
                            io_bytes,
                        },
                    );

                    // Private working set matches Windows Task Manager's Memory column;
                    // fallback to working_set_size if private size is 0.
                    let memory_bytes = if entry.working_set_private_size > 0 {
                        entry.working_set_private_size as u64
                    } else {
                        entry.working_set_size as u64
                    };

                    let (exe_path, efficiency) = self.query_process_details(pid);
                    let icon = exe_path
                        .as_deref()
                        .and_then(|path| self.icon_cache.get_or_load(path));
                    if efficiency == EfficiencyMode::Active {
                        efficiency_count += 1;
                    }

                    let network_bytes_per_sec = net_by_pid.get(&pid).copied().unwrap_or(0.0);
                    let tcp_connections = tcp_counts.get(&pid).copied().unwrap_or(0);

                    total_disk_bps += disk_bytes_per_sec;
                    total_net_bps += network_bytes_per_sec;

                    let is_system = is_system_process(pid, entry.session_id, &name_lower);

                    processes.push(ProcessInfo {
                        pid,
                        parent_pid,
                        name,
                        name_lower,
                        exe_path,
                        icon,
                        efficiency,
                        cpu_percent,
                        memory_bytes,
                        disk_bytes_per_sec,
                        network_bytes_per_sec,
                        tcp_connections,
                        threads: entry.number_of_threads,
                        handles: entry.handle_count,
                        is_system,
                    });
                }

                if entry.next_entry_offset == 0 {
                    break;
                }
                offset += entry.next_entry_offset as usize;
            }
        }

        self.prev_procs = new_prev_procs;
        self.exe_cache.retain(|pid, _| active_pids.contains(pid));

        let process_count = processes.len();
        SnapshotData {
            processes,
            summary: SystemSummary {
                total_cpu_percent,
                memory_used_bytes: mem_used,
                memory_total_bytes: mem_total,
                memory_load_percent: mem_load,
                total_disk_bytes_per_sec: total_disk_bps,
                total_network_bytes_per_sec: total_net_bps,
                process_count,
                efficiency_count,
                is_elevated: self.is_elevated,
                network_stats_active: net_stats_active,
            },
        }
    }

    fn query_system_processes(&mut self) -> bool {
        loop {
            let mut return_len: u32 = 0;
            let status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_PROCESS_INFORMATION_CLASS,
                    self.raw_buf.as_mut_ptr(),
                    self.raw_buf.len() as u32,
                    &mut return_len,
                )
            };
            if status == 0 {
                return true;
            }
            if status == STATUS_INFO_LENGTH_MISMATCH {
                let needed = (return_len as usize).max(self.raw_buf.len() * 2) + 64 * 1024;
                self.raw_buf.resize(needed, 0);
            } else {
                return false;
            }
        }
    }

    fn query_process_details(&mut self, pid: u32) -> (Option<String>, EfficiencyMode) {
        if pid == 4 {
            return (None, EfficiencyMode::Unavailable);
        }

        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            let cached_exe = self.exe_cache.get(&pid).cloned().flatten();
            return (cached_exe, EfficiencyMode::Unavailable);
        }

        let exe_path = if let Some(cached) = self.exe_cache.get(&pid) {
            cached.clone()
        } else {
            let path = query_exe_path(handle);
            self.exe_cache.insert(pid, path.clone());
            path
        };

        let efficiency = query_efficiency_mode(handle);
        unsafe {
            CloseHandle(handle);
        }
        (exe_path, efficiency)
    }

    fn sample_system_cpu(&mut self) -> f32 {
        unsafe {
            let mut idle = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let mut kernel = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let mut user = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            if GetSystemTimes(&mut idle, &mut kernel, &mut user) == 0 {
                return 0.0;
            }
            let cur = (
                filetime_to_u64(idle),
                filetime_to_u64(kernel),
                filetime_to_u64(user),
            );
            let pct = if let Some(prev) = self.prev_sys_times {
                let d_idle = cur.0.saturating_sub(prev.0);
                let d_kernel = cur.1.saturating_sub(prev.1);
                let d_user = cur.2.saturating_sub(prev.2);
                let total = d_kernel.saturating_add(d_user);
                if total > 0 {
                    let busy = total.saturating_sub(d_idle);
                    ((busy as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32
                } else {
                    0.0
                }
            } else {
                0.0
            };
            self.prev_sys_times = Some(cur);
            pct
        }
    }

    /// Collect per-process TCP connection counts and (when elevated/available) TCP byte rates.
    fn sample_network(
        &mut self,
        elapsed_secs: f64,
    ) -> (HashMap<u32, f64>, HashMap<u32, u32>, bool) {
        let mut net_bps: HashMap<u32, f64> = HashMap::new();
        let mut tcp_counts: HashMap<u32, u32> = HashMap::new();
        let mut next_tcp_bytes: HashMap<TcpConnKey, u64> = HashMap::new();
        let mut stats_active = false;

        // IPv4 TCP connections
        if let Some(rows) = get_tcp4_table() {
            for row in rows {
                let pid = row.dwOwningPid;
                *tcp_counts.entry(pid).or_insert(0) += 1;

                // MIB_TCP_STATE_ESTAB == 5
                if row.dwState == 5 {
                    let key = TcpConnKey::V4 {
                        pid,
                        local_addr: row.dwLocalAddr,
                        local_port: row.dwLocalPort,
                        remote_addr: row.dwRemoteAddr,
                        remote_port: row.dwRemotePort,
                    };
                    if let Some(total_bytes) = query_tcp4_bytes(&row, self.is_elevated) {
                        stats_active = true;
                        if elapsed_secs > 0.05
                            && let Some(&prev) = self.prev_tcp_bytes.get(&key)
                        {
                            let delta = total_bytes.saturating_sub(prev) as f64;
                            *net_bps.entry(pid).or_insert(0.0) += delta / elapsed_secs;
                        }
                        next_tcp_bytes.insert(key, total_bytes);
                    }
                }
            }
        }

        // IPv6 TCP connections
        if let Some(rows) = get_tcp6_table() {
            for row in rows {
                let pid = row.dwOwningPid;
                *tcp_counts.entry(pid).or_insert(0) += 1;

                if row.dwState == 5 {
                    let key = TcpConnKey::V6 {
                        pid,
                        local_addr: row.ucLocalAddr,
                        local_port: row.dwLocalPort,
                        remote_addr: row.ucRemoteAddr,
                        remote_port: row.dwRemotePort,
                    };
                    if let Some(total_bytes) = query_tcp6_bytes(&row, self.is_elevated) {
                        stats_active = true;
                        if elapsed_secs > 0.05
                            && let Some(&prev) = self.prev_tcp_bytes.get(&key)
                        {
                            let delta = total_bytes.saturating_sub(prev) as f64;
                            *net_bps.entry(pid).or_insert(0.0) += delta / elapsed_secs;
                        }
                        next_tcp_bytes.insert(key, total_bytes);
                    }
                }
            }
        }

        self.prev_tcp_bytes = next_tcp_bytes;
        (net_bps, tcp_counts, stats_active)
    }
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

fn extract_image_name(entry: &SystemProcessInformation, pid: u32) -> String {
    if pid == 4 {
        return "System".to_string();
    }
    let len_u16 = (entry.image_name.length / 2) as usize;
    if len_u16 == 0 || entry.image_name.buffer.is_null() {
        return format!("PID {pid}");
    }
    let slice = unsafe { std::slice::from_raw_parts(entry.image_name.buffer, len_u16) };
    String::from_utf16_lossy(slice)
}

fn query_exe_path(handle: HANDLE) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut size = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };
    if ok != 0 && size > 0 {
        Some(String::from_utf16_lossy(&buf[..size as usize]))
    } else {
        None
    }
}

fn query_efficiency_mode(handle: HANDLE) -> EfficiencyMode {
    unsafe {
        let mut state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: 0,
            StateMask: 0,
        };
        let ok = GetProcessInformation(
            handle,
            ProcessPowerThrottling,
            (&mut state as *mut PROCESS_POWER_THROTTLING_STATE).cast(),
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
        if ok != 0 {
            let eco_enabled = (state.ControlMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0
                && (state.StateMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0;
            if eco_enabled {
                return EfficiencyMode::Active;
            }
            return EfficiencyMode::Normal;
        }
        // Fallback: check if process priority is IDLE_PRIORITY_CLASS
        let prio = GetPriorityClass(handle);
        if prio == IDLE_PRIORITY_CLASS {
            EfficiencyMode::Active
        } else if prio != 0 {
            EfficiencyMode::Normal
        } else {
            EfficiencyMode::Unavailable
        }
    }
}

fn sample_system_memory() -> (u64, u64, u32) {
    unsafe {
        let mut status: MEMORYSTATUSEX = std::mem::zeroed();
        status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut status) != 0 {
            let total = status.ullTotalPhys;
            let used = total.saturating_sub(status.ullAvailPhys);
            (used, total, status.dwMemoryLoad)
        } else {
            (0, 0, 0)
        }
    }
}

fn get_tcp4_table() -> Option<Vec<MIB_TCPROW_OWNER_PID>> {
    unsafe {
        let mut size: u32 = 0;
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        size = buf.len() as u32;
        let res = GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if res != NO_ERROR {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let first = table.table.as_ptr();
        let mut rows = Vec::with_capacity(count);
        for i in 0..count {
            rows.push(*first.add(i));
        }
        Some(rows)
    }
}

fn get_tcp6_table() -> Option<Vec<MIB_TCP6ROW_OWNER_PID>> {
    unsafe {
        let mut size: u32 = 0;
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        size = buf.len() as u32;
        let res = GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if res != NO_ERROR {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let first = table.table.as_ptr();
        let mut rows = Vec::with_capacity(count);
        for i in 0..count {
            rows.push(*first.add(i));
        }
        Some(rows)
    }
}

fn query_tcp4_bytes(row: &MIB_TCPROW_OWNER_PID, try_enable: bool) -> Option<u64> {
    unsafe {
        let mut tcp_row: MIB_TCPROW_LH = std::mem::zeroed();
        tcp_row.Anonymous.dwState = row.dwState;
        tcp_row.dwLocalAddr = row.dwLocalAddr;
        tcp_row.dwLocalPort = row.dwLocalPort;
        tcp_row.dwRemoteAddr = row.dwRemoteAddr;
        tcp_row.dwRemotePort = row.dwRemotePort;

        let mut rw = TCP_ESTATS_DATA_RW_v0 { EnableCollection: 0 };
        let mut rod: TCP_ESTATS_DATA_ROD_v0 = std::mem::zeroed();

        let status = GetPerTcpConnectionEStats(
            &tcp_row,
            TcpConnectionEstatsData,
            (&mut rw as *mut TCP_ESTATS_DATA_RW_v0).cast(),
            0,
            std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
            std::ptr::null_mut(),
            0,
            0,
            (&mut rod as *mut TCP_ESTATS_DATA_ROD_v0).cast(),
            0,
            std::mem::size_of::<TCP_ESTATS_DATA_ROD_v0>() as u32,
        );
        if status == NO_ERROR && rw.EnableCollection != 0 {
            return Some(rod.DataBytesIn.saturating_add(rod.DataBytesOut));
        }
        if try_enable {
            let enable = TCP_ESTATS_DATA_RW_v0 { EnableCollection: 1 };
            let _ = SetPerTcpConnectionEStats(
                &tcp_row,
                TcpConnectionEstatsData,
                (&enable as *const TCP_ESTATS_DATA_RW_v0).cast(),
                0,
                std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
                0,
            );
        }
        None
    }
}

fn query_tcp6_bytes(row: &MIB_TCP6ROW_OWNER_PID, try_enable: bool) -> Option<u64> {
    unsafe {
        use windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCP6ROW;
        let mut tcp_row: MIB_TCP6ROW = std::mem::zeroed();
        tcp_row.State = row.dwState as i32;
        tcp_row.LocalAddr.u.Byte = row.ucLocalAddr;
        tcp_row.dwLocalScopeId = row.dwLocalScopeId;
        tcp_row.dwLocalPort = row.dwLocalPort;
        tcp_row.RemoteAddr.u.Byte = row.ucRemoteAddr;
        tcp_row.dwRemoteScopeId = row.dwRemoteScopeId;
        tcp_row.dwRemotePort = row.dwRemotePort;

        let mut rw = TCP_ESTATS_DATA_RW_v0 { EnableCollection: 0 };
        let mut rod: TCP_ESTATS_DATA_ROD_v0 = std::mem::zeroed();

        let status = GetPerTcp6ConnectionEStats(
            &tcp_row,
            TcpConnectionEstatsData,
            (&mut rw as *mut TCP_ESTATS_DATA_RW_v0).cast(),
            0,
            std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
            std::ptr::null_mut(),
            0,
            0,
            (&mut rod as *mut TCP_ESTATS_DATA_ROD_v0).cast(),
            0,
            std::mem::size_of::<TCP_ESTATS_DATA_ROD_v0>() as u32,
        );
        if status == NO_ERROR && rw.EnableCollection != 0 {
            return Some(rod.DataBytesIn.saturating_add(rod.DataBytesOut));
        }
        if try_enable {
            let enable = TCP_ESTATS_DATA_RW_v0 { EnableCollection: 1 };
            let _ = SetPerTcp6ConnectionEStats(
                &tcp_row,
                TcpConnectionEstatsData,
                (&enable as *const TCP_ESTATS_DATA_RW_v0).cast(),
                0,
                std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
                0,
            );
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_current_process_and_system_metrics() {
        let mut monitor = ProcessMonitor::new();
        let snap1 = monitor.sample();
        std::thread::sleep(std::time::Duration::from_millis(120));
        let snap2 = monitor.sample();

        assert!(snap2.processes.len() > 10, "expected active Windows processes");
        assert!(snap2.summary.memory_total_bytes > 0);
        assert!(snap1.summary.process_count > 0);

        let my_pid = std::process::id();
        let me = snap2
            .processes
            .iter()
            .find(|p| p.pid == my_pid)
            .expect("current test process must be present");
        assert!(!me.name.is_empty());
        assert!(me.memory_bytes > 0);
        assert!(me.threads >= 1);
        assert!(me.exe_path.is_some());
    }
}
