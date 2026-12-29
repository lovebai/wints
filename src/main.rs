#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod icons;
mod model;
mod monitor;
mod settings;
mod single_instance;

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use cpui::{
    Align, App, AppControl, Appearance, Bitmap, Color, IconName, Key, Locale, Options, Response,
    Scrollbar, Shortcut, Sort, Style, TableColumn, Ui, Waker, Window,
};

use crate::actions::ProcessPriority;
use crate::model::{
    DisplayRow, EfficiencyMode, GroupEfficiency, ProcessGroup, ProcessInfo, SnapshotData,
    build_display_rows, format_cpu, format_memory, format_network, format_rate,
};
use crate::monitor::ProcessMonitor;
use crate::settings::{APPEARANCE_OPTIONS, REFRESH_OPTIONS, Settings};
use crate::single_instance::SingleInstanceGuard;

const WINDOW_TITLE: &str = "WinTS 进程管理器";

struct CollectorHandle {
    rx: Receiver<SnapshotData>,
    paused: Arc<AtomicBool>,
    refresh_now: Arc<AtomicBool>,
    refresh_interval_ms: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

impl Drop for CollectorHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone)]
enum PendingConfirm {
    EndProcess { pid: u32, name: String },
    EndProcessTree { pid: u32, name: String },
    EndGroup { name: String, pids: Vec<u32> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SelectedTarget {
    Process(u32),
    Group(String),
}

#[derive(Debug, Clone)]
struct ProcessDetailsModal {
    name: String,
    pid: u32,
    parent_pid: u32,
    threads: u32,
    handles: u32,
    priority: Option<ProcessPriority>,
    exe_path: Option<String>,
    command_line: Option<String>,
}

struct TaskManagerApp {
    collector: Option<CollectorHandle>,
    snapshot: SnapshotData,
    displayed: Vec<DisplayRow>,
    search: String,
    only_efficiency: bool,
    group_processes: bool,
    show_system_processes: bool,
    expanded_groups: HashSet<String>,
    paused: bool,
    refresh_interval_ms: u64,
    appearance: Appearance,
    sort: Option<Sort>,
    window_size: (f32, f32),
    column_widths: Vec<f32>,
    last_saved_widths: Vec<f32>,
    selected_target: Option<SelectedTarget>,
    pending_confirm: Option<PendingConfirm>,
    details_modal: Option<ProcessDetailsModal>,
    last_search: String,
    last_only_efficiency: bool,
    dirty_view: bool,
}

impl TaskManagerApp {
    fn new(saved: Settings) -> Self {
        let last_saved_widths = saved.column_widths.clone();
        Self {
            collector: None,
            snapshot: SnapshotData::default(),
            displayed: Vec::new(),
            search: String::new(),
            only_efficiency: false,
            group_processes: saved.group_processes,
            show_system_processes: saved.show_system_processes,
            expanded_groups: HashSet::new(),
            paused: false,
            refresh_interval_ms: saved.refresh_interval_ms,
            appearance: saved.appearance,
            sort: saved.sort,
            window_size: saved.window_size,
            column_widths: saved.column_widths,
            last_saved_widths,
            selected_target: None,
            pending_confirm: None,
            details_modal: None,
            last_search: String::new(),
            last_only_efficiency: false,
            dirty_view: true,
        }
    }

    fn persist_settings(&self) {
        let s = Settings {
            refresh_interval_ms: self.refresh_interval_ms,
            sort: self.sort,
            window_size: self.window_size,
            column_widths: self.column_widths.clone(),
            appearance: self.appearance,
            group_processes: self.group_processes,
            show_system_processes: self.show_system_processes,
        };
        let _ = s.save();
    }

    fn ensure_collector(&mut self, waker: Waker) {
        if self.collector.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let paused = Arc::new(AtomicBool::new(self.paused));
        let refresh_now = Arc::new(AtomicBool::new(true));
        let refresh_interval_ms = Arc::new(AtomicU64::new(self.refresh_interval_ms));
        let stop = Arc::new(AtomicBool::new(false));

        let paused_bg = Arc::clone(&paused);
        let refresh_bg = Arc::clone(&refresh_now);
        let interval_bg = Arc::clone(&refresh_interval_ms);
        let stop_bg = Arc::clone(&stop);

        thread::Builder::new()
            .name("wints-monitor".into())
            .spawn(move || {
                let mut monitor = ProcessMonitor::new();
                // Prime baseline counters so the first visible sample has meaningful CPU/Disk deltas.
                let first = monitor.sample();
                let _ = tx.send(first);
                waker.wake();

                thread::sleep(Duration::from_millis(250));
                if !stop_bg.load(Ordering::Relaxed) {
                    let second = monitor.sample();
                    let _ = tx.send(second);
                    waker.wake();
                }

                let mut elapsed_ms = 0u64;
                while !stop_bg.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(100));
                    elapsed_ms += 100;

                    let forced = refresh_bg.swap(false, Ordering::Relaxed);
                    let is_paused = paused_bg.load(Ordering::Relaxed);
                    let target_ms = interval_bg.load(Ordering::Relaxed).max(500);

                    if forced || (!is_paused && elapsed_ms >= target_ms) {
                        elapsed_ms = 0;
                        let sample = monitor.sample();
                        if tx.send(sample).is_err() {
                            break;
                        }
                        waker.wake();
                    }
                }
            })
            .expect("failed to spawn process monitor thread");

        self.collector = Some(CollectorHandle {
            rx,
            paused,
            refresh_now,
            refresh_interval_ms,
            stop,
        });
    }

    fn set_refresh_interval(&mut self, ms: u64) {
        self.refresh_interval_ms = ms;
        if let Some(c) = &self.collector {
            c.refresh_interval_ms.store(ms, Ordering::Relaxed);
        }
        self.persist_settings();
    }

    fn request_refresh(&self) {
        if let Some(c) = &self.collector {
            c.refresh_now.store(true, Ordering::Relaxed);
        }
    }

    fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
        if let Some(c) = &self.collector {
            c.paused.store(paused, Ordering::Relaxed);
        }
    }

    fn rebuild_view(&mut self) {
        let query = self.search.trim().to_lowercase();
        let filtered: Vec<ProcessInfo> = self
            .snapshot
            .processes
            .iter()
            .filter(|p| {
                if !self.show_system_processes && p.is_system {
                    return false;
                }
                if self.only_efficiency && p.efficiency != EfficiencyMode::Active {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                if p.name_lower.contains(&query) {
                    return true;
                }
                if p.pid.to_string().contains(&query) {
                    return true;
                }
                if let Some(path) = &p.exe_path
                    && path.to_lowercase().contains(&query)
                {
                    return true;
                }
                false
            })
            .cloned()
            .collect();

        self.displayed = build_display_rows(
            filtered,
            self.group_processes,
            &self.expanded_groups,
            self.sort,
        );
        self.last_search = self.search.clone();
        self.last_only_efficiency = self.only_efficiency;
        self.dirty_view = false;
    }

    fn toggle_group(&mut self, key: &str) {
        if !self.expanded_groups.remove(key) {
            self.expanded_groups.insert(key.to_string());
        }
        self.dirty_view = true;
    }

    fn selected_row(&self) -> Option<&DisplayRow> {
        let target = self.selected_target.as_ref()?;
        self.displayed.iter().find(|row| match (target, row) {
            (SelectedTarget::Process(pid), DisplayRow::Single(p))
            | (SelectedTarget::Process(pid), DisplayRow::Child { process: p }) => p.pid == *pid,
            (SelectedTarget::Group(key), DisplayRow::Group(g)) => g.key == *key,
            _ => false,
        })
    }

    fn open_confirm_for_selected(&mut self, ui: &mut Ui<'_>) {
        match self.selected_row().cloned() {
            Some(DisplayRow::Single(proc)) | Some(DisplayRow::Child { process: proc }) => {
                self.pending_confirm = Some(PendingConfirm::EndProcess {
                    pid: proc.pid,
                    name: proc.name,
                });
                ui.open_dialog("confirm_end");
            }
            Some(DisplayRow::Group(group)) => {
                self.pending_confirm = Some(PendingConfirm::EndGroup {
                    name: group.name,
                    pids: group.pids,
                });
                ui.open_dialog("confirm_end");
            }
            None => {}
        }
    }

    fn render_summary_bar(&self, ui: &mut Ui<'_>) {
        let theme = ui.theme();
        let s = &self.snapshot.summary;

        let cpu_color = if s.total_cpu_percent >= 85.0 {
            theme.danger
        } else if s.total_cpu_percent >= 60.0 {
            theme.warning
        } else {
            theme.accent
        };

        let mem_color = if s.memory_load_percent >= 85 {
            theme.danger
        } else if s.memory_load_percent >= 70 {
            theme.warning
        } else {
            theme.success
        };

        ui.row().w_fill().gap(10).children(|ui| {
            summary_card(
                ui,
                IconName::Cpu,
                "CPU",
                &format_cpu(s.total_cpu_percent),
                &format!("{} 个进程", s.process_count),
                cpu_color,
            );
            summary_card(
                ui,
                IconName::Server,
                "内存",
                &format!("{}%", s.memory_load_percent),
                &format!(
                    "{} / {}",
                    format_memory(s.memory_used_bytes),
                    format_memory(s.memory_total_bytes)
                ),
                mem_color,
            );
            summary_card(
                ui,
                IconName::HardDrive,
                "磁盘 I/O",
                &format_rate(s.total_disk_bytes_per_sec),
                "进程读写总吞吐",
                theme.accent,
            );
            summary_card(
                ui,
                IconName::Wifi,
                "网络",
                &format_rate(s.total_network_bytes_per_sec),
                if s.network_stats_active {
                    "TCP 实时流量"
                } else {
                    "需管理员权限统计速率"
                },
                theme.accent,
            );
        });
    }

    fn render_toolbar(&mut self, ui: &mut Ui<'_>) -> Response {
        let has_selection = self.selected_row().is_some();
        let is_elevated = self.snapshot.summary.is_elevated;
        let eff_count = self.snapshot.summary.efficiency_count;

        let mut search_resp = None;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            let resp = ui
                .text_input(&mut self.search)
                .icon(IconName::Search)
                .clearable()
                .placeholder("搜索进程名称、PID 或路径... (Ctrl+F)")
                .w(240)
                .response();
            search_resp = Some(resp);

            if ui
                .button(if self.group_processes {
                    "分组: 开"
                } else {
                    "分组: 关"
                })
                .icon(IconName::Layers)
                .outline()
                .tooltip("按应用折叠同类子进程（类似 Windows 任务管理器）")
                .clicked()
            {
                self.group_processes = !self.group_processes;
                self.dirty_view = true;
                self.persist_settings();
            }

            if ui
                .button(if self.show_system_processes {
                    "系统进程: 显"
                } else {
                    "系统进程: 隐"
                })
                .icon(if self.show_system_processes {
                    IconName::Eye
                } else {
                    IconName::EyeOff
                })
                .outline()
                .tooltip("显示或隐藏 Windows 系统进程与 Session 0 后台服务")
                .clicked()
            {
                self.show_system_processes = !self.show_system_processes;
                self.dirty_view = true;
                self.persist_settings();
            }

            if ui
                .button(format!("效率模式 ({eff_count})"))
                .icon(IconName::Leaf)
                .outline()
                .clicked()
            {
                self.only_efficiency = !self.only_efficiency;
                self.dirty_view = true;
            }
            if self.only_efficiency {
                ui.badge("已筛选").success();
            }

            if ui
                .button(if self.paused { "继续" } else { "暂停" })
                .icon(if self.paused {
                    IconName::Play
                } else {
                    IconName::Pause
                })
                .outline()
                .clicked()
            {
                let next = !self.paused;
                self.set_paused(next);
            }

            if ui
                .button("刷新")
                .icon(IconName::Refresh)
                .outline()
                .tooltip("立即刷新 (F5)")
                .clicked()
            {
                self.request_refresh();
            }

            if ui
                .select(&mut self.refresh_interval_ms, &REFRESH_OPTIONS)
                .w(112)
                .changed()
            {
                let ms = self.refresh_interval_ms;
                self.set_refresh_interval(ms);
            }

            if ui
                .select(&mut self.appearance, &APPEARANCE_OPTIONS)
                .w(112)
                .changed()
            {
                ui.set_appearance(self.appearance);
                self.persist_settings();
            }

            if !is_elevated
                && ui
                    .button("管理员")
                    .icon(IconName::Shield)
                    .outline()
                    .tooltip("以管理员身份重启，以解锁完整网络速率统计与高权限进程操作")
                    .clicked()
            {
                match actions::restart_as_admin() {
                    Ok(()) => ui.quit(),
                    Err(e) => {
                        ui.toast("提权失败").description(e).warning();
                    }
                }
            }

            ui.spacer();

            if has_selection {
                if ui
                    .button("结束任务")
                    .icon(IconName::Close)
                    .danger()
                    .tooltip("结束选中进程或进程组 (Delete)")
                    .clicked()
                {
                    self.open_confirm_for_selected(ui);
                }
            } else {
                ui.button("结束任务")
                    .icon(IconName::Close)
                    .outline()
                    .disabled(true);
            }
        });
        search_resp.expect("search input rendered")
    }

    fn render_table(&mut self, ui: &mut Ui<'_>) {
        let theme = ui.theme();
        let net_stats_active = self.snapshot.summary.network_stats_active;

        let columns = [
            TableColumn::new("名称").w_fill().sortable().resizable(),
            TableColumn::new("效率模式")
                .w(112)
                .align(Align::Center)
                .sortable()
                .resizable(),
            TableColumn::new("CPU")
                .w(88)
                .align(Align::End)
                .sortable()
                .resizable(),
            TableColumn::new("内存")
                .w(110)
                .align(Align::End)
                .sortable()
                .resizable(),
            TableColumn::new("磁盘")
                .w(112)
                .align(Align::End)
                .sortable()
                .resizable(),
            TableColumn::new("网络")
                .w(124)
                .align(Align::End)
                .sortable()
                .resizable(),
            TableColumn::new("PID")
                .w(82)
                .align(Align::End)
                .sortable()
                .resizable(),
        ];

        // Map stable selected_target to current row index before declaring the table.
        let mut selected_idx = self.selected_target.as_ref().and_then(|target| {
            self.displayed.iter().position(|row| match (target, row) {
                (SelectedTarget::Process(pid), DisplayRow::Single(p))
                | (SelectedTarget::Process(pid), DisplayRow::Child { process: p }) => {
                    p.pid == *pid
                }
                (SelectedTarget::Group(key), DisplayRow::Group(g)) => g.key == *key,
                _ => false,
            })
        });

        let mut toggle_group_key: Option<String> = None;

        let table = ui
            .table(&columns, self.displayed.len())
            .h_fill()
            .row_height(30)
            .scrollbar(Scrollbar::Auto)
            .scrollbar_gutter()
            .selected(&mut selected_idx)
            .sort(&mut self.sort)
            .column_widths(&mut self.column_widths)
            .show(|row, i| match &self.displayed[i] {
                DisplayRow::Single(p) => {
                    render_process_cells(row, p, false, net_stats_active, &theme);
                }
                DisplayRow::Child { process: p } => {
                    render_process_cells(row, p, true, net_stats_active, &theme);
                }
                DisplayRow::Group(g) => {
                    let expanded = self.expanded_groups.contains(&g.key);
                    let chevron = if expanded {
                        IconName::ChevronDown
                    } else {
                        IconName::ChevronRight
                    };

                    // 0: 名称（折叠按钮 + 应用图标 + 名称 + 数量）
                    row.cell(|ui| {
                        ui.row().w_fill().gap(6).items_center().children(|ui| {
                            if ui
                                .button("")
                                .icon(chevron)
                                .ghost()
                                .small()
                                .clicked()
                            {
                                toggle_group_key = Some(g.key.clone());
                            }
                            if let Some(bmp) = &g.icon {
                                ui.image(bmp).size(16, 16);
                            } else {
                                ui.icon(IconName::FileBinary)
                                    .size(15)
                                    .text_color(theme.muted_foreground);
                            }
                            ui.text(&g.name).font_bold().truncate();
                            ui.text(format!("({})", g.count)).text_sm().muted();
                        });
                    });

                    // 1: 效率模式状态（聚合）
                    row.cell(|ui| match g.efficiency {
                        GroupEfficiency::AllActive => {
                            ui.row().gap(4).items_center().children(|ui| {
                                ui.icon(IconName::Leaf)
                                    .size(13)
                                    .text_color(theme.success);
                                ui.text("效率模式")
                                    .text_sm()
                                    .text_color(theme.success);
                            });
                        }
                        GroupEfficiency::Partial(n) => {
                            ui.row().gap(4).items_center().children(|ui| {
                                ui.icon(IconName::Leaf)
                                    .size(13)
                                    .text_color(theme.success);
                                ui.text(format!("效率 ({n})"))
                                    .text_sm()
                                    .text_color(theme.success);
                            });
                        }
                        GroupEfficiency::Normal => {
                            ui.text("正常").text_sm().muted();
                        }
                        GroupEfficiency::Unavailable => {
                            ui.text("-").text_sm().muted();
                        }
                    });

                    // 2: CPU（聚合）
                    let cpu_str = format_cpu(g.cpu_percent);
                    if g.cpu_percent >= 50.0 {
                        row.text(cpu_str).mono().text_color(theme.danger);
                    } else if g.cpu_percent >= 15.0 {
                        row.text(cpu_str).mono().text_color(theme.warning);
                    } else if g.cpu_percent >= 0.1 {
                        row.text(cpu_str).mono();
                    } else {
                        row.text(cpu_str).mono().muted();
                    }

                    // 3: 内存（聚合）
                    let mem_str = format_memory(g.memory_bytes);
                    if g.memory_bytes >= 1024 * 1024 * 1024 {
                        row.text(mem_str).mono().text_color(theme.warning);
                    } else {
                        row.text(mem_str).mono();
                    }

                    // 4: 磁盘（聚合）
                    let disk_str = format_rate(g.disk_bytes_per_sec);
                    if g.disk_bytes_per_sec >= 10.0 * 1024.0 * 1024.0 {
                        row.text(disk_str).mono().text_color(theme.warning);
                    } else if g.disk_bytes_per_sec >= 1.0 {
                        row.text(disk_str).mono();
                    } else {
                        row.text(disk_str).mono().muted();
                    }

                    // 5: 网络（聚合）
                    let net_str = format_network(
                        g.network_bytes_per_sec,
                        g.tcp_connections,
                        net_stats_active,
                    );
                    if g.network_bytes_per_sec >= 1024.0 * 1024.0 {
                        row.text(net_str).mono().text_color(theme.accent);
                    } else if g.network_bytes_per_sec >= 1.0 {
                        row.text(net_str).mono();
                    } else {
                        row.text(net_str).mono().muted();
                    }

                    // 6: PID
                    row.text("-").mono().muted();
                }
            });

        if table.changed() {
            self.selected_target = selected_idx.and_then(|i| match self.displayed.get(i)? {
                DisplayRow::Single(p) | DisplayRow::Child { process: p } => {
                    Some(SelectedTarget::Process(p.pid))
                }
                DisplayRow::Group(g) => Some(SelectedTarget::Group(g.key.clone())),
            });
        }
        if let Some(key) = toggle_group_key {
            self.toggle_group(&key);
        }
        if table.sort_changed() {
            self.dirty_view = true;
            self.persist_settings();
        }
        if self.column_widths != self.last_saved_widths {
            self.last_saved_widths = self.column_widths.clone();
            self.persist_settings();
        }
        if let Some(i) = table.activated() {
            match self.displayed.get(i).cloned() {
                Some(DisplayRow::Group(g)) => {
                    self.toggle_group(&g.key);
                }
                Some(DisplayRow::Single(p)) | Some(DisplayRow::Child { process: p }) => {
                    if let Some(path) = &p.exe_path
                        && let Err(e) = actions::open_file_location(path)
                    {
                        ui.toast("无法打开位置").description(e).warning();
                    }
                }
                None => {}
            }
        }

        // Right-click context menu for the selected process or group.
        let ctx_row = self.selected_row().cloned();
        ui.context_menu(&table.response()).children(|ui| match ctx_row {
            Some(DisplayRow::Group(group)) => {
                self.render_group_context_menu(ui, &group);
            }
            Some(DisplayRow::Single(proc)) | Some(DisplayRow::Child { process: proc }) => {
                self.render_process_context_menu(ui, &proc);
            }
            None => {
                ui.menu_item("请先右键点击一个进程").disabled(true);
            }
        });
    }

    fn render_group_context_menu(&mut self, ui: &mut Ui<'_>, group: &ProcessGroup) {
        let expanded = self.expanded_groups.contains(&group.key);
        ui.menu_item(format!("{} ({} 个进程)", group.name, group.count))
            .disabled(true);
        ui.menu_separator();

        if ui
            .menu_item(if expanded {
                "折叠子进程"
            } else {
                "展开子进程"
            })
            .icon(if expanded {
                IconName::ChevronUp
            } else {
                IconName::ChevronDown
            })
            .clicked()
        {
            self.toggle_group(&group.key);
        }

        ui.menu_separator();

        if ui
            .menu_item(format!("结束全部进程 ({} 个)", group.count))
            .icon(IconName::Close)
            .danger()
            .clicked()
        {
            self.pending_confirm = Some(PendingConfirm::EndGroup {
                name: group.name.clone(),
                pids: group.pids.clone(),
            });
            ui.open_dialog("confirm_end");
        }

        let enable_eff = group.efficiency != GroupEfficiency::AllActive;
        let can_eff = group.efficiency != GroupEfficiency::Unavailable;
        if ui
            .menu_item(if enable_eff {
                "全部开启效率模式"
            } else {
                "全部关闭效率模式"
            })
            .icon(IconName::Leaf)
            .disabled(!can_eff)
            .clicked()
        {
            match actions::set_efficiency_mode_batch(&group.pids, enable_eff) {
                Ok(n) => {
                    let state_txt = if enable_eff { "已开启" } else { "已关闭" };
                    ui.toast(format!("{state_txt}效率模式"))
                        .description(format!("{} ({n} 个进程)", group.name))
                        .success();
                    self.request_refresh();
                }
                Err(e) => {
                    ui.toast("批量切换效率模式失败").description(e).danger();
                }
            }
        }

        ui.menu_separator();

        let has_path = group.exe_path.is_some();
        if ui
            .menu_item("打开文件所在位置")
            .icon(IconName::FolderOpen)
            .disabled(!has_path)
            .clicked()
            && let Some(path) = &group.exe_path
            && let Err(e) = actions::open_file_location(path)
        {
            ui.toast("打开失败").description(e).danger();
        }

        if ui
            .menu_item("属性")
            .icon(IconName::Info)
            .disabled(!has_path)
            .clicked()
            && let Some(path) = &group.exe_path
            && let Err(e) = actions::show_file_properties(path)
        {
            ui.toast("打开属性失败").description(e).danger();
        }

        if ui
            .menu_item("在线搜索进程")
            .icon(IconName::Globe)
            .clicked()
            && let Err(e) = actions::search_process_online(&group.name)
        {
            ui.toast("打开浏览器失败").description(e).danger();
        }

        ui.menu_separator();

        if ui.menu_item("复制进程名").icon(IconName::Copy).clicked() {
            ui.copy_text(&group.name);
            ui.toast("已复制进程名").description(&group.name);
        }

        if ui
            .menu_item("复制文件路径")
            .icon(IconName::Copy)
            .disabled(!has_path)
            .clicked()
            && let Some(path) = &group.exe_path
        {
            ui.copy_text(path);
            ui.toast("已复制文件路径").description(path);
        }
    }

    fn render_process_context_menu(&mut self, ui: &mut Ui<'_>, proc: &ProcessInfo) {
        ui.menu_item(format!("{} (PID {})", proc.name, proc.pid))
            .disabled(true);
        ui.menu_separator();

        if ui
            .menu_item("结束进程")
            .icon(IconName::Close)
            .danger()
            .clicked()
        {
            self.pending_confirm = Some(PendingConfirm::EndProcess {
                pid: proc.pid,
                name: proc.name.clone(),
            });
            ui.open_dialog("confirm_end");
        }

        if ui
            .menu_item("结束进程树")
            .icon(IconName::ListTree)
            .danger()
            .clicked()
        {
            self.pending_confirm = Some(PendingConfirm::EndProcessTree {
                pid: proc.pid,
                name: proc.name.clone(),
            });
            ui.open_dialog("confirm_end");
        }

        ui.menu_separator();

        let can_toggle_eff = proc.efficiency != EfficiencyMode::Unavailable;
        let enable_eff = proc.efficiency != EfficiencyMode::Active;
        let eff_label = if enable_eff {
            "开启效率模式"
        } else {
            "关闭效率模式"
        };
        if ui
            .menu_item(eff_label)
            .icon(IconName::Leaf)
            .disabled(!can_toggle_eff)
            .clicked()
        {
            match actions::set_efficiency_mode(proc.pid, enable_eff) {
                Ok(()) => {
                    let state_txt = if enable_eff { "已开启" } else { "已关闭" };
                    ui.toast(format!("{state_txt}效率模式"))
                        .description(format!("{} (PID {})", proc.name, proc.pid))
                        .success();
                    self.request_refresh();
                }
                Err(e) => {
                    ui.toast("切换效率模式失败").description(e).danger();
                }
            }
        }

        let cur_prio = actions::get_process_priority(proc.pid);
        ui.submenu("设置优先级")
            .icon(IconName::Zap)
            .disabled(proc.pid == 4)
            .children(|ui| {
                for prio in ProcessPriority::ALL {
                    if ui
                        .menu_item(prio.label())
                        .checked(cur_prio == Some(prio))
                        .clicked()
                    {
                        match actions::set_process_priority(proc.pid, prio) {
                            Ok(()) => {
                                ui.toast(format!("优先级已设为「{}」", prio.label()))
                                    .description(format!("{} (PID {})", proc.name, proc.pid))
                                    .success();
                                self.request_refresh();
                            }
                            Err(e) => {
                                ui.toast("设置优先级失败").description(e).danger();
                            }
                        }
                    }
                }
            });

        if ui
            .menu_item("挂起进程")
            .icon(IconName::Pause)
            .disabled(proc.pid == 4)
            .clicked()
        {
            match actions::suspend_process(proc.pid) {
                Ok(()) => {
                    ui.toast("已挂起进程")
                        .description(format!("{} (PID {})", proc.name, proc.pid))
                        .warning();
                }
                Err(e) => {
                    ui.toast("挂起进程失败").description(e).danger();
                }
            }
        }

        if ui
            .menu_item("恢复进程")
            .icon(IconName::Play)
            .disabled(proc.pid == 4)
            .clicked()
        {
            match actions::resume_process(proc.pid) {
                Ok(()) => {
                    ui.toast("已恢复进程")
                        .description(format!("{} (PID {})", proc.name, proc.pid))
                        .success();
                }
                Err(e) => {
                    ui.toast("恢复进程失败").description(e).danger();
                }
            }
        }

        ui.menu_separator();

        let has_path = proc.exe_path.is_some();
        if ui
            .menu_item("查看详情 / 命令行")
            .icon(IconName::Terminal)
            .clicked()
        {
            let cmdline = actions::query_command_line(proc.pid);
            self.details_modal = Some(ProcessDetailsModal {
                name: proc.name.clone(),
                pid: proc.pid,
                parent_pid: proc.parent_pid,
                threads: proc.threads,
                handles: proc.handles,
                priority: cur_prio,
                exe_path: proc.exe_path.clone(),
                command_line: cmdline,
            });
            ui.open_dialog("proc_details");
        }

        if ui
            .menu_item("打开文件所在位置")
            .icon(IconName::FolderOpen)
            .disabled(!has_path)
            .clicked()
            && let Some(path) = &proc.exe_path
            && let Err(e) = actions::open_file_location(path)
        {
            ui.toast("打开失败").description(e).danger();
        }

        if ui
            .menu_item("属性")
            .icon(IconName::Info)
            .disabled(!has_path)
            .clicked()
            && let Some(path) = &proc.exe_path
            && let Err(e) = actions::show_file_properties(path)
        {
            ui.toast("打开属性失败").description(e).danger();
        }

        if ui
            .menu_item("在线搜索进程")
            .icon(IconName::Globe)
            .clicked()
            && let Err(e) = actions::search_process_online(&proc.name)
        {
            ui.toast("打开浏览器失败").description(e).danger();
        }

        ui.menu_separator();

        if ui.menu_item("复制进程名").icon(IconName::Copy).clicked() {
            ui.copy_text(&proc.name);
            ui.toast("已复制进程名").description(&proc.name);
        }

        if ui.menu_item("复制 PID").icon(IconName::Copy).clicked() {
            let pid_str = proc.pid.to_string();
            ui.copy_text(&pid_str);
            ui.toast("已复制 PID").description(&pid_str);
        }

        if ui.menu_item("复制命令行").icon(IconName::Copy).clicked() {
            if let Some(cmd) = actions::query_command_line(proc.pid) {
                ui.copy_text(&cmd);
                ui.toast("已复制命令行").description(cmd);
            } else {
                ui.toast("无法获取命令行")
                    .description("该进程无命令行信息或权限不足")
                    .warning();
            }
        }

        if ui
            .menu_item("复制文件路径")
            .icon(IconName::Copy)
            .disabled(!has_path)
            .clicked()
            && let Some(path) = &proc.exe_path
        {
            ui.copy_text(path);
            ui.toast("已复制文件路径").description(path);
        }
    }

    fn render_confirm_dialog(&mut self, ui: &mut Ui<'_>) {
        let (title, body, confirm_label) = match &self.pending_confirm {
            Some(PendingConfirm::EndProcess { pid, name }) => (
                "确认结束进程",
                format!("确定要结束进程 \"{name}\" (PID {pid}) 吗？未保存的数据可能会丢失。"),
                "结束进程",
            ),
            Some(PendingConfirm::EndProcessTree { pid, name }) => (
                "确认结束进程树",
                format!(
                    "确定要结束 \"{name}\" (PID {pid}) 及其所有子进程吗？未保存的数据可能会丢失。"
                ),
                "结束进程树",
            ),
            Some(PendingConfirm::EndGroup { name, pids }) => (
                "确认结束进程组",
                format!(
                    "确定要结束 \"{name}\" 的全部 {} 个进程吗？未保存的数据可能会丢失。",
                    pids.len()
                ),
                "结束全部",
            ),
            None => ("确认操作", String::new(), "确定"),
        };

        let dialog = ui
            .alert_dialog("confirm_end", title)
            .description(&body)
            .confirm(confirm_label)
            .cancel("取消")
            .danger();

        if dialog.confirmed()
            && let Some(action) = self.pending_confirm.take()
        {
            match action {
                PendingConfirm::EndProcess { pid, name } => match actions::terminate_process(pid) {
                    Ok(()) => {
                        ui.toast("已结束进程")
                            .description(format!("{name} (PID {pid})"))
                            .success();
                        if self.selected_target == Some(SelectedTarget::Process(pid)) {
                            self.selected_target = None;
                        }
                        self.request_refresh();
                    }
                    Err(e) => {
                        ui.toast("结束进程失败").description(e).danger();
                    }
                },
                PendingConfirm::EndProcessTree { pid, name } => {
                    match actions::terminate_process_tree(pid, &self.snapshot.processes) {
                        Ok(count) => {
                            ui.toast("已结束进程树")
                                .description(format!("{name} (共结束 {count} 个进程)"))
                                .success();
                            if self.selected_target == Some(SelectedTarget::Process(pid)) {
                                self.selected_target = None;
                            }
                            self.request_refresh();
                        }
                        Err(e) => {
                            ui.toast("结束进程树失败").description(e).danger();
                        }
                    }
                }
                PendingConfirm::EndGroup { name, pids } => match actions::terminate_processes(&pids)
                {
                    Ok(count) => {
                        ui.toast("已结束进程组")
                            .description(format!("{name} (共结束 {count} 个进程)"))
                            .success();
                        self.selected_target = None;
                        self.request_refresh();
                    }
                    Err(e) => {
                        ui.toast("结束进程组失败").description(e).danger();
                    }
                },
            }
        }
    }

    fn render_details_dialog(&mut self, ui: &mut Ui<'_>) {
        let Some(detail) = self.details_modal.clone() else {
            return;
        };
        let title = format!("进程详情 — {}", detail.name);
        let theme = ui.theme();
        ui.dialog("proc_details").title(title).children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                ui.row().w_fill().gap(16).children(|ui| {
                    ui.text(format!("PID: {}", detail.pid)).mono().text_sm();
                    ui.text(format!("父 PID: {}", detail.parent_pid))
                        .mono()
                        .text_sm()
                        .muted();
                    ui.text(format!("线程: {}", detail.threads))
                        .text_sm()
                        .muted();
                    ui.text(format!("句柄: {}", detail.handles))
                        .text_sm()
                        .muted();
                    if let Some(prio) = detail.priority {
                        ui.badge(format!("优先级: {}", prio.label()));
                    }
                });

                ui.text("可执行文件路径").text_sm().muted();
                ui.container(
                    Style::column()
                        .w_fill()
                        .p(8)
                        .bg(theme.muted)
                        .rounded(theme.radius_sm),
                )
                .children(|ui| {
                    ui.text(detail.exe_path.as_deref().unwrap_or("无路径信息或权限不足"))
                        .mono()
                        .text_sm()
                        .selectable();
                });

                ui.text("命令行参数").text_sm().muted();
                ui.container(
                    Style::column()
                        .w_fill()
                        .p(8)
                        .bg(theme.muted)
                        .rounded(theme.radius_sm),
                )
                .children(|ui| {
                    ui.text(
                        detail
                            .command_line
                            .as_deref()
                            .unwrap_or("无法读取命令行（可能需要管理员权限）"),
                    )
                    .mono()
                    .text_sm()
                    .selectable();
                });

                ui.row().w_fill().gap(8).justify_end().children(|ui| {
                    if let Some(cmd) = &detail.command_line
                        && ui.button("复制命令行").icon(IconName::Copy).outline().clicked()
                    {
                        ui.copy_text(cmd);
                        ui.toast("已复制命令行").success();
                    }
                    if ui.button("关闭").primary().clicked() {
                        ui.close_dialog("proc_details");
                    }
                });
            });
        });
    }

    fn render_status_bar(&self, ui: &mut Ui<'_>) {
        let theme = ui.theme();
        let s = &self.snapshot.summary;
        let selected_info = self.selected_row().map(|row| match row {
            DisplayRow::Single(p) | DisplayRow::Child { process: p } => {
                let path = p.exe_path.as_deref().unwrap_or("无路径信息");
                format!(
                    "已选: {} (PID {}, 线程 {}, 句柄 {}) · {}",
                    p.name, p.pid, p.threads, p.handles, path
                )
            }
            DisplayRow::Group(g) => {
                let path = g.exe_path.as_deref().unwrap_or("无路径信息");
                format!(
                    "已选分组: {} ({} 个进程, 总内存 {}) · {}",
                    g.name,
                    g.count,
                    format_memory(g.memory_bytes),
                    path
                )
            }
        });

        ui.container(
            Style::row()
                .w_fill()
                .px(10)
                .py(6)
                .gap(12)
                .bg(theme.surface)
                .border(1, theme.border)
                .rounded(theme.radius)
                .items_center(),
        )
        .children(|ui| {
            ui.text(format!(
                "显示 {} 项 / 共 {} 个进程",
                self.displayed.len(),
                s.process_count
            ))
            .text_sm()
            .muted();

            if let Some(info) = selected_info {
                ui.text("|").text_sm().muted();
                ui.text(info).text_sm().muted().truncate();
            }

            ui.spacer();

            if self.paused {
                ui.badge("已暂停").warning();
            }
            if s.is_elevated {
                ui.badge("管理员").primary();
            } else {
                ui.badge("标准权限");
            }
        });
    }
}

fn render_process_cells(
    row: &mut cpui::TableRow<'_, '_>,
    p: &ProcessInfo,
    indented: bool,
    net_stats_active: bool,
    theme: &cpui::Theme,
) {
    // 0: 名称（带应用图标，子进程缩进）
    row.cell(|ui| {
        let mut r = ui.row().w_fill().gap(8).items_center();
        if indented {
            r = r.pl(28);
        }
        r.children(|ui| {
            if let Some(bmp) = &p.icon {
                ui.image(bmp).size(16, 16);
            } else {
                ui.icon(IconName::FileBinary)
                    .size(15)
                    .text_color(theme.muted_foreground);
            }
            ui.text(&p.name).truncate();
        });
    });

    // 1: 效率模式状态
    row.cell(|ui| match p.efficiency {
        EfficiencyMode::Active => {
            ui.row().gap(4).items_center().children(|ui| {
                ui.icon(IconName::Leaf).size(13).text_color(theme.success);
                ui.text("效率模式").text_sm().text_color(theme.success);
            });
        }
        EfficiencyMode::Normal => {
            ui.text("正常").text_sm().muted();
        }
        EfficiencyMode::Unavailable => {
            ui.text("-").text_sm().muted();
        }
    });

    // 2: CPU
    let cpu_str = format_cpu(p.cpu_percent);
    if p.cpu_percent >= 50.0 {
        row.text(cpu_str).mono().text_color(theme.danger);
    } else if p.cpu_percent >= 15.0 {
        row.text(cpu_str).mono().text_color(theme.warning);
    } else if p.cpu_percent >= 0.1 {
        row.text(cpu_str).mono();
    } else {
        row.text(cpu_str).mono().muted();
    }

    // 3: 内存
    let mem_str = format_memory(p.memory_bytes);
    if p.memory_bytes >= 1024 * 1024 * 1024 {
        row.text(mem_str).mono().text_color(theme.warning);
    } else {
        row.text(mem_str).mono();
    }

    // 4: 磁盘
    let disk_str = format_rate(p.disk_bytes_per_sec);
    if p.disk_bytes_per_sec >= 10.0 * 1024.0 * 1024.0 {
        row.text(disk_str).mono().text_color(theme.warning);
    } else if p.disk_bytes_per_sec >= 1.0 {
        row.text(disk_str).mono();
    } else {
        row.text(disk_str).mono().muted();
    }

    // 5: 网络
    let net_str = format_network(p.network_bytes_per_sec, p.tcp_connections, net_stats_active);
    if p.network_bytes_per_sec >= 1024.0 * 1024.0 {
        row.text(net_str).mono().text_color(theme.accent);
    } else if p.network_bytes_per_sec >= 1.0 {
        row.text(net_str).mono();
    } else {
        row.text(net_str).mono().muted();
    }

    // 6: PID
    row.text(p.pid).mono().muted();
}

fn summary_card(
    ui: &mut Ui<'_>,
    icon: IconName,
    label: &str,
    value: &str,
    sub: &str,
    accent: Color,
) {
    let theme = ui.theme();
    ui.container(
        Style::column()
            .w_fill()
            .px(12)
            .py(10)
            .gap(4)
            .bg(theme.surface)
            .border(1, theme.border)
            .rounded(theme.radius),
    )
    .children(|ui| {
        ui.row().gap(6).items_center().children(|ui| {
            ui.icon(icon).size(14).text_color(accent);
            ui.text(label).text_sm().muted();
        });
        ui.heading(value).mono().text_color(accent);
        ui.text(sub).text_sm().muted().truncate();
    });
}

impl App for TaskManagerApp {
    fn update(&mut self, app: &mut AppControl<'_>) {
        if app.windows().is_empty() {
            app.quit();
            return;
        }
        self.ensure_collector(app.waker());
        if let Some(c) = &self.collector {
            let mut latest = None;
            while let Ok(sample) = c.rx.try_recv() {
                latest = Some(sample);
            }
            if let Some(sample) = latest {
                self.snapshot = sample;
                self.dirty_view = true;
            }
        }
    }

    fn close_requested(&mut self, _window: Window) -> bool {
        self.persist_settings();
        true
    }

    fn ui(&mut self, ui: &mut Ui<'_>) {
        self.ensure_collector(ui.waker());
        let cur_size = ui.window_size();
        if cur_size.0 >= 820.0 && cur_size.1 >= 480.0 {
            self.window_size = cur_size;
        }

        if self.search != self.last_search || self.only_efficiency != self.last_only_efficiency {
            self.dirty_view = true;
        }
        if self.dirty_view {
            self.rebuild_view();
        }

        let mut search_resp = None;
        ui.column().fill().p(12).gap(10).children(|ui| {
            self.render_summary_bar(ui);
            search_resp = Some(self.render_toolbar(ui));
            self.render_table(ui);
            self.render_status_bar(ui);
        });

        if let Some(search_resp) = search_resp {
            if ui.shortcut_pressed(Shortcut::command('f')) {
                ui.focus(&search_resp);
            }
            if ui.key_pressed(Key::F5) {
                self.request_refresh();
            }
            if ui.key_pressed(Key::Escape) && !self.search.is_empty() {
                self.search.clear();
                self.dirty_view = true;
            }
            if ui.key_pressed(Key::Delete) && !search_resp.focused() {
                self.open_confirm_for_selected(ui);
            }
            if !search_resp.focused()
                && let Some(SelectedTarget::Group(key)) = self.selected_target.clone()
            {
                if ui.key_pressed(Key::Right) && !self.expanded_groups.contains(&key) {
                    self.expanded_groups.insert(key);
                    self.dirty_view = true;
                } else if ui.key_pressed(Key::Left) && self.expanded_groups.remove(&key) {
                    self.dirty_view = true;
                }
            }
        }

        self.render_confirm_dialog(ui);
        self.render_details_dialog(ui);
    }
}

fn main() -> Result<(), cpui::Error> {
    let Some(_instance_guard) = SingleInstanceGuard::acquire(WINDOW_TITLE) else {
        return Ok(());
    };

    let saved = Settings::load();
    let (w, h) = saved.window_size;
    let mut options = Options::new(WINDOW_TITLE)
        .size(w, h)
        .min_size(820, 480)
        .centered()
        .appearance(saved.appearance)
        .locale(Locale::zh_cn());
    if let Ok(icon) = Bitmap::from_png(include_bytes!("../assets/icon.png")) {
        options = options.icon(icon);
    }
    cpui::run(options, TaskManagerApp::new(saved))
}
