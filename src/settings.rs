use std::fs;
use std::path::{Path, PathBuf};

use cpui::{Appearance, Sort, SortDirection};

/// Available refresh intervals in milliseconds.
pub const REFRESH_OPTIONS: [(u64, &str); 5] = [
    (1000, "1s"),
    (2000, "2s"),
    (3000, "3s"),
    (5000, "5s"),
    (10000, "10s"),
];

/// Available appearance themes.
pub const APPEARANCE_OPTIONS: [(Appearance, &str); 3] = [
    (Appearance::System, "System"),
    (Appearance::Light, "Light"),
    (Appearance::Dark, "Dark"),
];

pub const DEFAULT_REFRESH_MS: u64 = 2000;
pub const DEFAULT_WINDOW_SIZE: (f32, f32) = (1160.0, 740.0);
const MIN_WINDOW_W: f32 = 640.0;
const MIN_WINDOW_H: f32 = 440.0;
const MAX_WINDOW_W: f32 = 3840.0;
const MAX_WINDOW_H: f32 = 2160.0;
const COLUMN_COUNT: usize = 7;

/// Persisted user preferences for WinTS.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub refresh_interval_ms: u64,
    pub sort: Option<Sort>,
    pub window_size: (f32, f32),
    pub column_widths: Vec<f32>,
    pub appearance: Appearance,
    pub group_processes: bool,
    pub show_system_processes: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            refresh_interval_ms: DEFAULT_REFRESH_MS,
            sort: Some(Sort::descending(2)), // Default: CPU descending
            window_size: DEFAULT_WINDOW_SIZE,
            column_widths: Vec::new(),
            appearance: Appearance::System,
            group_processes: true,
            show_system_processes: true,
        }
    }
}

impl Settings {
    /// Returns the configuration file path (`%APPDATA%\wints\config.ini`).
    pub fn config_path() -> PathBuf {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("wints").join("config.ini");
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            return dir.join("wints.ini");
        }
        PathBuf::from("wints.ini")
    }

    /// Load settings from disk, falling back to defaults if missing or invalid.
    pub fn load() -> Self {
        Self::load_from(&Self::config_path())
    }

    /// Save current settings to disk. Errors are ignored gracefully if disk is read-only.
    pub fn save(&self) -> Result<(), String> {
        self.save_to(&Self::config_path())
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(content) = fs::read_to_string(path) else {
            return Self::default();
        };
        Self::parse(&content)
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create config directory: {e}"))?;
        }
        fs::write(path, self.serialize()).map_err(|e| format!("Failed to save config file: {e}"))
    }

    fn serialize(&self) -> String {
        let (col_str, dir_str) = match self.sort {
            Some(Sort { column, direction }) => (
                column.to_string(),
                match direction {
                    SortDirection::Ascending => "asc",
                    SortDirection::Descending => "desc",
                },
            ),
            None => ("none".to_string(), "desc"),
        };
        let widths_str = if self.column_widths.len() == COLUMN_COUNT {
            self.column_widths
                .iter()
                .map(|w| format!("{w:.1}"))
                .collect::<Vec<_>>()
                .join(",")
        } else {
            String::new()
        };
        let appearance_str = match self.appearance {
            Appearance::System => "system",
            Appearance::Light => "light",
            Appearance::Dark => "dark",
        };
        format!(
            "refresh_interval_ms={}\nsort_column={}\nsort_direction={}\nwindow_width={:.0}\nwindow_height={:.0}\ncolumn_widths={}\nappearance={}\ngroup_processes={}\nshow_system_processes={}\n",
            self.refresh_interval_ms,
            col_str,
            dir_str,
            self.window_size.0.clamp(MIN_WINDOW_W, MAX_WINDOW_W),
            self.window_size.1.clamp(MIN_WINDOW_H, MAX_WINDOW_H),
            widths_str,
            appearance_str,
            self.group_processes,
            self.show_system_processes,
        )
    }

    fn parse(input: &str) -> Self {
        let mut settings = Self::default();
        let mut sort_col: Option<Option<usize>> = None;
        let mut sort_dir: Option<SortDirection> = None;
        let mut win_w: Option<f32> = None;
        let mut win_h: Option<f32> = None;

        for line in input.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "refresh_interval_ms" => {
                    if let Ok(ms) = val.parse::<u64>()
                        && REFRESH_OPTIONS.iter().any(|&(opt, _)| opt == ms)
                    {
                        settings.refresh_interval_ms = ms;
                    }
                }
                "sort_column" => {
                    if val.eq_ignore_ascii_case("none") {
                        sort_col = Some(None);
                    } else if let Ok(col) = val.parse::<usize>()
                        && col < COLUMN_COUNT
                    {
                        sort_col = Some(Some(col));
                    }
                }
                "sort_direction" => match val.to_ascii_lowercase().as_str() {
                    "asc" => sort_dir = Some(SortDirection::Ascending),
                    "desc" => sort_dir = Some(SortDirection::Descending),
                    "appearance" => match val.to_ascii_lowercase().as_str() {
                    "system" => settings.appearance = Appearance::System,
                    "light" => settings.appearance = Appearance::Light,
                    "dark" => settings.appearance = Appearance::Dark,
                    _ => {}
                },
                "group_processes" => match val.to_ascii_lowercase().as_str() {
                    "true" | "1" => settings.group_processes = true,
                    "false" | "0" => settings.group_processes = false,
                    _ => {}
                },
                "show_system_processes" => match val.to_ascii_lowercase().as_str() {
                    "true" | "1" => settings.show_system_processes = true,
                    "false" | "0" => settings.show_system_processes = false,
                    _ => {}
                },
                _ => {}
                },
                "window_width" => {
                    if let Ok(w) = val.parse::<f32>()
                        && w.is_finite()
                        && (MIN_WINDOW_W..=MAX_WINDOW_W).contains(&w)
                    {
                        win_w = Some(w);
                    }
                }
                "window_height" => {
                    if let Ok(h) = val.parse::<f32>()
                        && h.is_finite()
                        && (MIN_WINDOW_H..=MAX_WINDOW_H).contains(&h)
                    {
                        win_h = Some(h);
                    }
                }
                "column_widths" => {
                    if !val.is_empty() {
                        let parsed: Option<Vec<f32>> = val
                            .split(',')
                            .map(|s| s.trim().parse::<f32>().ok())
                            .collect();
                        if let Some(widths) = parsed
                            && widths.len() == COLUMN_COUNT
                            && widths
                                .iter()
                                .all(|&w| w.is_finite() && (w < 0.0 || (40.0..=1200.0).contains(&w)))
                        {
                            settings.column_widths = widths;
                        }
                    }
                }
                "appearance" => match val.to_ascii_lowercase().as_str() {
                    "system" => settings.appearance = Appearance::System,
                    "light" => settings.appearance = Appearance::Light,
                    "dark" => settings.appearance = Appearance::Dark,
                    _ => {}
                },
                "group_processes" => match val.to_ascii_lowercase().as_str() {
                    "true" | "1" => settings.group_processes = true,
                    "false" | "0" => settings.group_processes = false,
                    _ => {}
                },
                "show_system_processes" => match val.to_ascii_lowercase().as_str() {
                    "true" | "1" => settings.show_system_processes = true,
                    "false" | "0" => settings.show_system_processes = false,
                    _ => {}
                },
                _ => {}
            }
        }

        if let Some(col_opt) = sort_col {
            settings.sort = col_opt.map(|col| match sort_dir.unwrap_or(SortDirection::Descending) {
                SortDirection::Ascending => Sort::ascending(col),
                SortDirection::Descending => Sort::descending(col),
            });
        }

        if let (Some(w), Some(h)) = (win_w, win_h) {
            settings.window_size = (w, h);
        }

        settings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_settings_persistence() {
        let cases = [
            Settings {
                refresh_interval_ms: 5000,
                sort: Some(Sort::ascending(3)),
                window_size: (1280.0, 800.0),
                column_widths: vec![-1.0, 120.0, 90.0, 115.0, 110.0, 130.0, 85.0],
                appearance: Appearance::Dark,
                group_processes: true,
                show_system_processes: false,
            },
            Settings {
                refresh_interval_ms: 1000,
                sort: Some(Sort::descending(0)),
                window_size: (960.0, 640.0),
                column_widths: Vec::new(),
                appearance: Appearance::Light,
                group_processes: false,
                show_system_processes: true,
            },
            Settings {
                refresh_interval_ms: 10000,
                sort: None,
                window_size: DEFAULT_WINDOW_SIZE,
                column_widths: vec![260.0, 112.0, 88.0, 110.0, 112.0, 124.0, 82.0],
                appearance: Appearance::System,
                group_processes: true,
                show_system_processes: true,
            },
        ];

        for expected in cases {
            let text = expected.serialize();
            let parsed = Settings::parse(&text);
            assert_eq!(parsed, expected);
        }
    }

    #[test]
    fn invalid_values_fall_back_safely() {
        let parsed = Settings::parse(
            "refresh_interval_ms=999\nsort_column=99\nsort_direction=bad\nwindow_width=100\nwindow_height=99999\ncolumn_widths=1,2\n",
        );
        assert_eq!(parsed, Settings::default());
    }
}
