use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::Once;

use cpui::Bitmap;
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits,
    GetObjectW, ReleaseDC,
};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx,
};
use windows_sys::Win32::UI::Shell::{
    ExtractIconExW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGetFileInfoW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

const DEFAULT_MAX_ICON_CACHE_ENTRIES: usize = 512;

/// Bounded LRU cache of extracted Windows executable icons keyed by normalized lowercase path.
pub struct IconCache {
    cache: HashMap<String, (Option<Bitmap>, u64)>,
    max_entries: usize,
    tick: u64,
}

impl IconCache {
    pub fn new() -> Self {
        Self::with_max_entries(DEFAULT_MAX_ICON_CACHE_ENTRIES)
    }

    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            cache: HashMap::with_capacity(max_entries.min(256)),
            max_entries,
            tick: 0,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn insert_entry(&mut self, key: String, bmp: Option<Bitmap>) {
        if self.max_entries == 0 {
            return;
        }
        if !self.cache.contains_key(&key) && self.cache.len() >= self.max_entries {
            if let Some(oldest_key) = self
                .cache
                .iter()
                .min_by_key(|(_, (_, last_used))| *last_used)
                .map(|(k, _)| k.clone())
            {
                self.cache.remove(&oldest_key);
            }
        }
        let tick = self.next_tick();
        self.cache.insert(key, (bmp, tick));
    }

    /// Returns a cached `Bitmap` for `exe_path`, extracting it from Windows Shell on first lookup.
    pub fn get_or_load(&mut self, exe_path: &str) -> Option<Bitmap> {
        let key = exe_path.to_lowercase();
        let tick = self.next_tick();
        if let Some((cached, last_used)) = self.cache.get_mut(&key) {
            *last_used = tick;
            return cached.clone();
        }
        let bmp = extract_exe_icon(exe_path);
        self.insert_entry(key, bmp.clone());
        bmp
    }
}

thread_local! {
    static COM_INIT: Once = const { Once::new() };
}

fn ensure_com_init() {
    COM_INIT.with(|once| {
        once.call_once(|| unsafe {
            let _ = CoInitializeEx(
                std::ptr::null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            );
        });
    });
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Extract a 32×32 (or native large) RGBA `Bitmap` from a Windows executable path.
pub fn extract_exe_icon(exe_path: &str) -> Option<Bitmap> {
    ensure_com_init();
    let wide = to_wide_null(exe_path);
    unsafe {
        let mut shfi: SHFILEINFOW = std::mem::zeroed();
        let ok = SHGetFileInfoW(
            wide.as_ptr(),
            0,
            &mut shfi,
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        if ok != 0 && !shfi.hIcon.is_null() {
            let result = hicon_to_bitmap(shfi.hIcon);
            DestroyIcon(shfi.hIcon);
            if result.is_some() {
                return result;
            }
        }

        let mut large_icon = std::ptr::null_mut();
        let mut small_icon = std::ptr::null_mut();
        let extracted = ExtractIconExW(wide.as_ptr(), 0, &mut large_icon, &mut small_icon, 1);
        if !small_icon.is_null() {
            DestroyIcon(small_icon);
        }
        if extracted == 0 || large_icon.is_null() {
            return None;
        }

        let result = hicon_to_bitmap(large_icon);
        DestroyIcon(large_icon);
        result
    }
}

unsafe fn hicon_to_bitmap(hicon: HICON) -> Option<Bitmap> {
    unsafe {
        let mut info: ICONINFO = std::mem::zeroed();
        if GetIconInfo(hicon, &mut info) == 0 {
            return None;
        }

        let res = (|| {
            if info.hbmColor.is_null() {
                return None;
            }

            let mut bm: BITMAP = std::mem::zeroed();
            if GetObjectW(
                info.hbmColor,
                std::mem::size_of::<BITMAP>() as i32,
                (&mut bm as *mut BITMAP).cast(),
            ) == 0
            {
                return None;
            }

            let width = bm.bmWidth.max(0) as u32;
            let height = bm.bmHeight.max(0) as u32;
            if width == 0 || height == 0 || width > 256 || height > 256 {
                return None;
            }

            let hdc = GetDC(std::ptr::null_mut());
            if hdc.is_null() {
                return None;
            }

            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width as i32,
                    biHeight: -(height as i32), // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    biSizeImage: 0,
                    biXPelsPerMeter: 0,
                    biYPelsPerMeter: 0,
                    biClrUsed: 0,
                    biClrImportant: 0,
                },
                bmiColors: [std::mem::zeroed()],
            };

            let pixel_count = (width as usize) * (height as usize);
            let mut bgra = vec![0u8; pixel_count * 4];
            let lines = GetDIBits(
                hdc,
                info.hbmColor,
                0,
                height,
                bgra.as_mut_ptr().cast(),
                &mut bmi,
                DIB_RGB_COLORS,
            );

            if lines == 0 {
                ReleaseDC(std::ptr::null_mut(), hdc);
                return None;
            }

            // Detect legacy icons that don't carry an alpha channel (all alpha bytes are 0).
            let has_alpha = bgra.chunks_exact(4).any(|px| px[3] != 0);
            if !has_alpha && !info.hbmMask.is_null() {
                let mut mask_bgra = vec![0u8; pixel_count * 4];
                let mask_lines = GetDIBits(
                    hdc,
                    info.hbmMask,
                    0,
                    height,
                    mask_bgra.as_mut_ptr().cast(),
                    &mut bmi,
                    DIB_RGB_COLORS,
                );
                if mask_lines > 0 {
                    for (px, mask_px) in bgra.chunks_exact_mut(4).zip(mask_bgra.chunks_exact(4)) {
                        // In AND masks, black (0) means opaque pixel, white (255) means transparent.
                        px[3] = if mask_px[0] == 0 { 255 } else { 0 };
                    }
                } else {
                    for px in bgra.chunks_exact_mut(4) {
                        px[3] = 255;
                    }
                }
            }

            ReleaseDC(std::ptr::null_mut(), hdc);

            // Convert BGRA -> RGBA in place.
            for px in bgra.chunks_exact_mut(4) {
                px.swap(0, 2);
            }

            Bitmap::from_rgba(width, height, bgra)
        })();

        if !info.hbmColor.is_null() {
            DeleteObject(info.hbmColor);
        }
        if !info.hbmMask.is_null() {
            DeleteObject(info.hbmMask);
        }

        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_explorer_icon() {
        let bmp =
            extract_exe_icon(r"C:\Windows\explorer.exe").expect("explorer.exe should have an icon");
        let (w, h) = bmp.size();
        assert!(w >= 16 && h >= 16, "unexpected icon size {w}x{h}");
        assert!(
            bmp.rgba().chunks_exact(4).any(|px| px[3] > 0),
            "extracted icon should have visible pixels"
        );
    }

    #[test]
    fn icon_cache_evicts_least_recently_used_entry() {
        let mut cache = IconCache::with_max_entries(2);
        cache.insert_entry("a.exe".into(), None);
        cache.insert_entry("b.exe".into(), None);
        // Touch a.exe so b.exe becomes least recently used.
        let _ = cache.get_or_load("A.EXE");
        cache.insert_entry("c.exe".into(), None);

        assert_eq!(cache.cache.len(), 2);
        assert!(cache.cache.contains_key("a.exe"));
        assert!(cache.cache.contains_key("c.exe"));
        assert!(!cache.cache.contains_key("b.exe"));
    }
}
