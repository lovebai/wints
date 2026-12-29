use std::fs;
use std::path::{Path, PathBuf};

use cpui::{Sort, SortDirection};

/// Available refresh intervals in milliseconds.
pub const REFRESH_OPTIONS: [(u64, &str); 5] = [
    (1000, "刷新: 1秒"),
    (2000, "刷新: 2秒"),
    (3000, "刷新: 3秒"),
    (5000, "刷新: 5秒"),
    (10000, "刷新: 10秒"),
];

pub const DEFAULT_REFRESH_MS: u64 = 2000;
const MAX_COLUMN_INDEX: usize = 6;

/// Persisted user preferences for WinTS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub refresh_interval_ms: u64,
    pub sort: Option<Sort>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            refresh_interval_ms: DEFAULT_REFRESH_MS,
            sort: Some(Sort::descending(2)), // Default: CPU descending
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
            fs::create_dir_all(parent).map_err(|e| format!("无法创建配置目录: {e}"))?;
        }
        fs::write(path, self.serialize()).map_err(|e| format!("无法保存配置文件: {e}"))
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
        format!(
            "refresh_interval_ms={}\nsort_column={}\nsort_direction={}\n",
            self.refresh_interval_ms, col_str, dir_str
        )
    }

    fn parse(input: &str) -> Self {
        let mut settings = Self::default();
        let mut sort_col: Option<Option<usize>> = None;
        let mut sort_dir: Option<SortDirection> = None;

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
                        && col <= MAX_COLUMN_INDEX
                    {
                        sort_col = Some(Some(col));
                    }
                }
                "sort_direction" => match val.to_ascii_lowercase().as_str() {
                    "asc" => sort_dir = Some(SortDirection::Ascending),
                    "desc" => sort_dir = Some(SortDirection::Descending),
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
            },
            Settings {
                refresh_interval_ms: 1000,
                sort: Some(Sort::descending(0)),
            },
            Settings {
                refresh_interval_ms: 10000,
                sort: None,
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
        let parsed = Settings::parse("refresh_interval_ms=999\nsort_column=99\nsort_direction=bad\n");
        assert_eq!(parsed, Settings::default());
    }
}
