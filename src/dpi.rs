//! Zoomfaktor (DPI) je Monitor: passende Startgröße und Reaktion auf Änderungen.

use core::ffi::c_void;
use native_windows_gui as nwg;

pub type Hwnd = *mut c_void;

/// Zoomfaktor geändert oder Fenster auf einen anderen Monitor gezogen.
pub const WM_DPICHANGED: u32 = 0x02E0;

const WM_SETFONT: u32 = 0x0030;
const GWL_STYLE: i32 = -16;
const GWL_EXSTYLE: i32 = -20;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_FRAMECHANGED: u32 = 0x0020;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
#[derive(Default)]
struct MonitorInfo {
    size: u32,
    monitor: Rect,
    work: Rect,
    flags: u32,
}

#[link(name = "user32")]
extern "system" {
    fn GetDpiForWindow(hwnd: Hwnd) -> u32;
    fn GetWindowLongW(hwnd: Hwnd, index: i32) -> i32;
    fn AdjustWindowRectExForDpi(rect: *mut Rect, style: u32, menu: i32, ex_style: u32, dpi: u32) -> i32;
    fn MonitorFromWindow(hwnd: Hwnd, flags: u32) -> *mut c_void;
    fn GetMonitorInfoW(monitor: *mut c_void, info: *mut MonitorInfo) -> i32;
    fn SetWindowPos(hwnd: Hwnd, after: Hwnd, x: i32, y: i32, w: i32, h: i32, flags: u32) -> i32;
    fn EnumChildWindows(hwnd: Hwnd, callback: extern "system" fn(Hwnd, isize) -> i32, param: isize) -> i32;
    fn SendMessageW(hwnd: Hwnd, msg: u32, w: usize, l: isize) -> isize;
}

#[link(name = "gdi32")]
extern "system" {
    fn DeleteObject(obj: *mut c_void) -> i32;
}

/// DPI des Monitors, auf dem das Fenster liegt (96 = 100 %).
pub fn for_window(hwnd: Hwnd) -> i32 {
    match unsafe { GetDpiForWindow(hwnd) } {
        0 => 96,
        dpi => dpi as i32,
    }
}

/// Zentriert das Fenster. `size` ist die Innenfläche bei 100 % Zoom; passt das
/// nicht auf den Bildschirm (ohne Taskleiste), wird das Fenster kleiner.
pub fn center_window(hwnd: Hwnd, size: (i32, i32)) {
    let scale = nwg::scale_factor();
    let px = |v: i32| (f64::from(v) * scale).round() as i32;
    unsafe {
        let mut r = Rect { left: 0, top: 0, right: px(size.0), bottom: px(size.1) };
        let (style, ex_style) = (GetWindowLongW(hwnd, GWL_STYLE) as u32, GetWindowLongW(hwnd, GWL_EXSTYLE) as u32);
        AdjustWindowRectExForDpi(&mut r, style, 0, ex_style, for_window(hwnd) as u32);
        let (mut w, mut h) = (r.right - r.left, r.bottom - r.top);

        let mut info = MonitorInfo { size: core::mem::size_of::<MonitorInfo>() as u32, ..Default::default() };
        if GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut info) == 0 {
            return;
        }
        let work = info.work;
        w = w.min(work.right - work.left);
        h = h.min(work.bottom - work.top);
        let x = work.left + (work.right - work.left - w) / 2;
        let y = work.top + (work.bottom - work.top - h) / 2;
        SetWindowPos(hwnd, core::ptr::null_mut(), x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
    }
}

/// Übernimmt das Rechteck, das Windows bei `WM_DPICHANGED` in lParam vorschlägt.
pub fn move_to_suggested(hwnd: Hwnd, lparam: isize) {
    if lparam == 0 {
        return;
    }
    unsafe {
        let r = *(lparam as *const Rect);
        SetWindowPos(hwnd, core::ptr::null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
    }
}

/// Setzt die Schrift für alle Steuerelemente im Fenster.
pub fn set_child_fonts(hwnd: Hwnd, font: *mut c_void) {
    extern "system" fn set(child: Hwnd, font: isize) -> i32 {
        const FRAME_ONLY: u32 = SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED;
        unsafe {
            SendMessageW(child, WM_SETFONT, font as usize, 1);
            // Eingabefelder und Beschriftungen berechnen ihren Rand aus der Schrifthöhe.
            SetWindowPos(child, core::ptr::null_mut(), 0, 0, 0, 0, FRAME_ONLY);
        }
        1
    }
    unsafe { EnumChildWindows(hwnd, set, font as isize) };
}

/// Erst aufrufen, wenn kein Steuerelement die Schrift mehr benutzt.
pub fn delete_font(font: *mut c_void) {
    unsafe { DeleteObject(font) };
}
