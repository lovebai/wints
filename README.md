<p align="center">
  <img src="assets/icon.png" alt="WinTS Icon" width="84" />
</p>

<h1 align="center">WinTS</h1>

<p align="center">
  A lightweight, fast, CPU-rendered Windows Process &amp; System Manager built with <strong>Rust</strong> and <strong><a href="https://cpui.io">CPUI</a></strong>.
</p>

<p align="center">
  <img src="assets/screenshot.png" alt="WinTS Screenshot" width="900" />
</p>

## Features

- **Real-Time Process Metrics**: Name (with native Windows executable icons), Efficiency Mode (EcoQoS), CPU %, Private Working Set Memory, Disk I/O throughput, TCP Network throughput / connections, and PID.
- **Task Manager-Style Grouping**: Collapse multi-process apps (e.g. Chrome, Edge, VS Code) with aggregated CPU, Memory, Disk, Network, and Efficiency Mode stats.
- **System Process Filter**: One-click toggle to show or hide Windows Session 0 services and core system processes.
- **Sorting & Column Resizing**: Sort ascending/descending on any column and drag to resize column widths.
- **Rich Context Menu**:
  - End Process / End Process Tree / End All Processes in Group
  - Enable / Disable Windows Efficiency Mode (single or batch)
  - Set Process Priority (`High`, `Above Normal`, `Normal`, `Below Normal`, `Low`)
  - Suspend / Resume Process
  - View Details & Full Command Line
  - Open File Location, Native File Properties, Search Online
  - Copy Name, PID, Command Line, or File Path
- **Persistent Settings**: Automatically saves sort order, refresh interval (`1s`–`10s`), theme (follows system by default, toggle Dark/Light), grouping mode, system-process visibility, window size, and column widths to `%APPDATA%\wints\config.ini`.
- **Standalone & Zero-GPU**: Pure CPU rendering with tiny memory footprint, single-instance guard, and no external runtime dependencies.

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl + F` | Focus search box |
| `F5` | Refresh immediately |
| `Delete` | End selected process or group |
| `Esc` | Clear search filter |
| `→` / `←` | Expand / collapse selected process group |
| `Enter` / Double-click | Toggle group or open executable location |

## Install

### Scoop (Recommended)

```powershell
scoop bucket add wints https://github.com/lovebai/wints
scoop install wints/wints
```

### Direct Download

Grab the latest standalone `wints-windows-x86_64.exe` or `.zip` from [GitHub Releases](https://github.com/lovebai/wints/releases).

## Build from Source

Requires Rust (stable) on Windows (`x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnu`):

```powershell
# MSVC toolchain
cargo build --release

# Or using the included GNU release helper script
.\build-release.ps1
```

Run tests:

```powershell
cargo test
```

## License

This project is licensed under the [GNU General Public License v3.0](LICENSE).
