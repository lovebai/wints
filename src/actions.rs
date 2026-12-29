use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Threading::{
    ABOVE_NORMAL_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcess, GetPriorityClass,
    HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, OpenProcess, OpenProcessToken,
    PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
    PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, ProcessPowerThrottling, SetPriorityClass,
    SetProcessInformation, TerminateProcess,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_INVOKEIDLIST, SHELLEXECUTEINFOW, ShellExecuteExW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::model::ProcessInfo;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC0000004u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC0000023u32 as i32;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSuspendProcess(process_handle: HANDLE) -> i32;
    fn NtResumeProcess(process_handle: HANDLE) -> i32;
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut u8,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

/// Windows process scheduling priority levels exposed in the context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessPriority {
    High,
    AboveNormal,
    Normal,
    BelowNormal,
    Low,
}

impl ProcessPriority {
    pub const ALL: [ProcessPriority; 5] = [
        ProcessPriority::High,
        ProcessPriority::AboveNormal,
        ProcessPriority::Normal,
        ProcessPriority::BelowNormal,
        ProcessPriority::Low,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ProcessPriority::High => "High",
            ProcessPriority::AboveNormal => "Above Normal",
            ProcessPriority::Normal => "Normal",
            ProcessPriority::BelowNormal => "Below Normal",
            ProcessPriority::Low => "Low",
        }
    }

    pub fn to_win32(self) -> u32 {
        match self {
            ProcessPriority::High => HIGH_PRIORITY_CLASS,
            ProcessPriority::AboveNormal => ABOVE_NORMAL_PRIORITY_CLASS,
            ProcessPriority::Normal => NORMAL_PRIORITY_CLASS,
            ProcessPriority::BelowNormal => BELOW_NORMAL_PRIORITY_CLASS,
            ProcessPriority::Low => IDLE_PRIORITY_CLASS,
        }
    }

    pub fn from_win32(raw: u32) -> Option<Self> {
        match raw {
            HIGH_PRIORITY_CLASS => Some(ProcessPriority::High),
            ABOVE_NORMAL_PRIORITY_CLASS => Some(ProcessPriority::AboveNormal),
            NORMAL_PRIORITY_CLASS => Some(ProcessPriority::Normal),
            BELOW_NORMAL_PRIORITY_CLASS => Some(ProcessPriority::BelowNormal),
            IDLE_PRIORITY_CLASS => Some(ProcessPriority::Low),
            _ => None,
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Returns whether the current process is running with administrator privileges.
pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size,
            &mut size,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Query the current priority class of a process.
pub fn get_process_priority(pid: u32) -> Option<ProcessPriority> {
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let raw = GetPriorityClass(handle);
        CloseHandle(handle);
        ProcessPriority::from_win32(raw)
    }
}

/// Set the scheduling priority class of a process.
pub fn set_process_priority(pid: u32, priority: ProcessPriority) -> Result<(), String> {
    if pid == 0 || pid == 4 {
        return Err("Cannot change priority of protected system process".to_string());
    }
    unsafe {
        let handle = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
        if handle.is_null() {
            let err = GetLastError();
            return Err(format_win32_error("Cannot open process", err));
        }
        let ok = SetPriorityClass(handle, priority.to_win32());
        let err = GetLastError();
        CloseHandle(handle);
        if ok == 0 {
            return Err(format_win32_error("Failed to set priority", err));
        }
    }
    Ok(())
}

/// Suspend all threads of a process.
pub fn suspend_process(pid: u32) -> Result<(), String> {
    if pid == 0 || pid == 4 {
        return Err("Cannot suspend protected system process".to_string());
    }
    if pid == std::process::id() {
        return Err("Cannot suspend WinTS itself".to_string());
    }
    unsafe {
        let handle = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if handle.is_null() {
            let err = GetLastError();
            return Err(format_win32_error("Cannot suspend process", err));
        }
        let status = NtSuspendProcess(handle);
        CloseHandle(handle);
        if status != 0 {
            return Err(format!("Failed to suspend process (NTSTATUS 0x{:08X})", status as u32));
        }
    }
    Ok(())
}

/// Resume all threads of a suspended process.
pub fn resume_process(pid: u32) -> Result<(), String> {
    if pid == 0 || pid == 4 {
        return Err("Cannot modify protected system process".to_string());
    }
    unsafe {
        let handle = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if handle.is_null() {
            let err = GetLastError();
            return Err(format_win32_error("Cannot resume process", err));
        }
        let status = NtResumeProcess(handle);
        CloseHandle(handle);
        if status != 0 {
            return Err(format!("Failed to resume process (NTSTATUS 0x{:08X})", status as u32));
        }
    }
    Ok(())
}

/// Query a process's command line via `NtQueryInformationProcess(ProcessCommandLineInformation)`.
pub fn query_command_line(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }

        let mut buf = vec![0u8; 2048];
        let mut return_len: u32 = 0;
        let mut status = NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut return_len,
        );
        if (status == STATUS_INFO_LENGTH_MISMATCH || status == STATUS_BUFFER_TOO_SMALL)
            && return_len > 0
        {
            buf.resize(return_len as usize + 64, 0);
            status = NtQueryInformationProcess(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut return_len,
            );
        }
        CloseHandle(handle);

        if status != 0 || buf.len() < std::mem::size_of::<UnicodeString>() {
            return None;
        }

        let us = std::ptr::read_unaligned(buf.as_ptr() as *const UnicodeString);
        let len_u16 = (us.length / 2) as usize;
        if len_u16 == 0 || us.buffer.is_null() {
            return None;
        }
        let buf_start = buf.as_ptr() as usize;
        let ptr_addr = us.buffer as usize;
        let offset = ptr_addr.checked_sub(buf_start)?;
        let byte_len = len_u16.checked_mul(2)?;
        let end = offset.checked_add(byte_len)?;
        let bytes = buf.get(offset..end)?;
        let utf16: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
            .collect();
        let text = String::from_utf16_lossy(&utf16).trim().to_string();
        (!text.is_empty()).then_some(text)
    }
}

/// Search for a process name in the default web browser.
pub fn search_process_online(name: &str) -> Result<(), String> {
    let mut encoded = String::with_capacity(name.len() * 3);
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    let url = format!("https://www.bing.com/search?q={encoded}+windows+process");
    let verb = to_wide_null("open");
    let target = to_wide_null(&url);
    unsafe {
        let res = ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        ) as isize;
        if res <= 32 {
            return Err("Failed to open default browser".to_string());
        }
    }
    Ok(())
}

/// Terminate a single process by PID.
pub fn terminate_process(pid: u32) -> Result<(), String> {
    if pid == 0 || pid == 4 {
        return Err("Cannot terminate protected system process".to_string());
    }
    if pid == std::process::id() {
        return Err("Cannot terminate WinTS itself".to_string());
    }
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            let err = GetLastError();
            return Err(format_win32_error("Cannot open process", err));
        }
        let ok = TerminateProcess(handle, 1);
        let err = GetLastError();
        CloseHandle(handle);
        if ok == 0 {
            return Err(format_win32_error("Failed to terminate process", err));
        }
    }
    Ok(())
}

/// Terminate a list of processes (used for ending an entire process group).
pub fn terminate_processes(pids: &[u32]) -> Result<usize, String> {
    let mut terminated = 0usize;
    let mut last_err = None;
    for &pid in pids {
        match terminate_process(pid) {
            Ok(()) => terminated += 1,
            Err(e) => last_err = Some(e),
        }
    }
    if terminated == 0 {
        Err(last_err.unwrap_or_else(|| "Failed to terminate any process in group".to_string()))
    } else {
        Ok(terminated)
    }
}

/// Enable or disable Efficiency Mode for a batch of processes.
pub fn set_efficiency_mode_batch(pids: &[u32], enable: bool) -> Result<usize, String> {
    let mut updated = 0usize;
    let mut last_err = None;
    for &pid in pids {
        match set_efficiency_mode(pid, enable) {
            Ok(()) => updated += 1,
            Err(e) => last_err = Some(e),
        }
    }
    if updated == 0 {
        Err(last_err.unwrap_or_else(|| "Failed to update Efficiency Mode for group".to_string()))
    } else {
        Ok(updated)
    }
}

/// Terminate a process and all of its descendant processes.
pub fn terminate_process_tree(root_pid: u32, snapshot: &[ProcessInfo]) -> Result<usize, String> {
    if root_pid == 0 || root_pid == 4 {
        return Err("Cannot terminate protected system process".to_string());
    }
    let self_pid = std::process::id();
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for p in snapshot {
        children_map.entry(p.parent_pid).or_default().push(p.pid);
    }

    // Collect descendants bottom-up so children are terminated before parents.
    let mut order = Vec::new();
    let mut visited = HashSet::new();
    let mut stack = vec![root_pid];
    while let Some(pid) = stack.pop() {
        if !visited.insert(pid) || pid == self_pid {
            continue;
        }
        order.push(pid);
        if let Some(kids) = children_map.get(&pid) {
            for &kid in kids {
                stack.push(kid);
            }
        }
    }
    order.reverse();

    let mut terminated = 0usize;
    let mut last_err = None;
    for pid in order {
        match terminate_process(pid) {
            Ok(()) => terminated += 1,
            Err(e) => last_err = Some(e),
        }
    }

    if terminated == 0 {
        Err(last_err.unwrap_or_else(|| "Failed to terminate any process in tree".to_string()))
    } else {
        Ok(terminated)
    }
}

/// Enable or disable Windows Efficiency Mode (EcoQoS + Idle priority) for a process.
pub fn set_efficiency_mode(pid: u32, enable: bool) -> Result<(), String> {
    if pid == 0 || pid == 4 {
        return Err("Cannot change Efficiency Mode of system process".to_string());
    }
    unsafe {
        let handle = OpenProcess(
            PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        );
        if handle.is_null() {
            let err = GetLastError();
            return Err(format_win32_error("Cannot modify Efficiency Mode", err));
        }

        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            StateMask: if enable {
                PROCESS_POWER_THROTTLING_EXECUTION_SPEED
            } else {
                0
            },
        };

        let ok_throttle = SetProcessInformation(
            handle,
            ProcessPowerThrottling,
            (&state as *const PROCESS_POWER_THROTTLING_STATE).cast(),
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
        let err_throttle = GetLastError();

        let priority = if enable {
            IDLE_PRIORITY_CLASS
        } else {
            NORMAL_PRIORITY_CLASS
        };
        let _ = SetPriorityClass(handle, priority);

        CloseHandle(handle);

        if ok_throttle == 0 {
            return Err(format_win32_error("Failed to set Efficiency Mode", err_throttle));
        }
    }
    Ok(())
}

fn format_explorer_select_arg(exe_path: &str) -> String {
    let sanitized = exe_path.replace('"', "");
    format!("/select,\"{sanitized}\"")
}

/// Open Windows Explorer and select the process executable file.
pub fn open_file_location(exe_path: &str) -> Result<(), String> {
    let path = Path::new(exe_path);
    if !path.exists() {
        return Err("Executable file path does not exist or is inaccessible".to_string());
    }
    Command::new("explorer.exe")
        .raw_arg(format_explorer_select_arg(exe_path))
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("Failed to open Explorer: {e}"))?;
    Ok(())
}

/// Open the native Windows file properties dialog for the process executable.
pub fn show_file_properties(exe_path: &str) -> Result<(), String> {
    let path = Path::new(exe_path);
    if !path.exists() {
        return Err("Executable file path does not exist or is inaccessible".to_string());
    }
    let verb = to_wide_null("properties");
    let file = to_wide_null(exe_path);
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_INVOKEIDLIST;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        if ShellExecuteExW(&mut info) == 0 {
            let err = GetLastError();
            return Err(format_win32_error("Failed to open file properties", err));
        }
    }
    Ok(())
}

/// Relaunch the current executable with UAC elevation ("runas").
pub fn restart_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Cannot resolve executable path: {e}"))?;
    let exe_str = exe.to_string_lossy();
    let verb = to_wide_null("runas");
    let file = to_wide_null(&exe_str);
    unsafe {
        let res = ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        ) as isize;
        if res <= 32 {
            return Err("Elevation cancelled or failed".to_string());
        }
    }
    Ok(())
}

fn format_win32_error(prefix: &str, code: u32) -> String {
    match code {
        5 => format!("{prefix}: Access denied (try running as Administrator)"),
        87 => format!("{prefix}: Process has exited or invalid parameter"),
        _ => format!("{prefix} (Win32 error {code})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_current_process_command_line_and_priority() {
        let pid = std::process::id();
        let cmdline = query_command_line(pid).expect("current process should have a command line");
        assert!(!cmdline.is_empty());
        assert!(get_process_priority(pid).is_some());
    }

    #[test]
    fn formats_explorer_select_arg_with_special_chars() {
        assert_eq!(
            format_explorer_select_arg(r"C:\Apps\a, b & (1)\app.exe"),
            r#"/select,"C:\Apps\a, b & (1)\app.exe""#
        );
        assert_eq!(
            format_explorer_select_arg("C:\\bad\"quote\\app.exe"),
            r#"/select,"C:\badquote\app.exe""#
        );
    }
}
