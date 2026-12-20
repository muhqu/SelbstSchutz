//! Banner am oberen Fensterrand, skaliert mit der Fensterbreite.
//!
//! Das PNG steckt in der Exe. Windows (WIC) dekodiert und skaliert es auf der
//! CPU, gezeichnet wird mit GDI – auch hier keine Grafikkarte nötig.

use core::ffi::c_void;
use native_windows_gui as nwg;
use std::cell::RefCell;

const PNG: &[u8] = include_bytes!("../resources/banner-2000x160.png");
const PNG_W: i32 = 2000;
const PNG_H: i32 = 160;

/// Höhe, die der Banner bei dieser Breite braucht (Seitenverhältnis bleibt erhalten).
pub fn height_for(width: i32) -> i32 {
    (width * PNG_H + PNG_W / 2) / PNG_W
}

/// Lässt `frame` den Banner in seiner jeweils aktuellen Größe zeichnen.
pub fn attach(frame: &nwg::ImageFrame) -> Result<(), nwg::NwgError> {
    const HANDLER_ID: usize = 0x10001;
    const WM_PAINT: u32 = 0x000F;
    const WM_ERASEBKGND: u32 = 0x0014;

    let decoder = nwg::ImageDecoder::new()?;
    let image = decoder.from_stream(PNG)?.frame(0)?;
    // Zuletzt skaliertes Bild; neu berechnet wird nur bei geänderter Größe.
    let cache: RefCell<Option<([u32; 2], nwg::Bitmap)>> = RefCell::new(None);

    nwg::bind_raw_event_handler(&frame.handle, HANDLER_ID, move |hwnd, msg, _w, _l| match msg {
        // Der Banner füllt die ganze Fläche. Löschen würde nur flackern.
        WM_ERASEBKGND => Some(1),
        WM_PAINT => {
            let hwnd = hwnd as *mut c_void;
            let size = client_size(hwnd);
            let mut cache = cache.borrow_mut();
            if size[0] > 0 && size[1] > 0 && cache.as_ref().map(|(s, _)| *s) != Some(size) {
                *cache = decoder.resize_image(&image, size).and_then(|i| i.as_bitmap()).ok().map(|b| (size, b));
            }
            paint(hwnd, size, cache.as_ref().map(|(_, b)| b.handle as *mut c_void));
            Some(0)
        }
        _ => None,
    })?;
    Ok(())
}

// ----------------------------------------------------------------------
// Win32
// ----------------------------------------------------------------------

#[repr(C)]
#[derive(Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct PaintStruct {
    hdc: *mut c_void,
    erase: i32,
    rc: Rect,
    restore: i32,
    inc_update: i32,
    reserved: [u8; 32],
}

#[link(name = "user32")]
extern "system" {
    fn GetClientRect(hwnd: *mut c_void, rect: *mut Rect) -> i32;
    fn BeginPaint(hwnd: *mut c_void, ps: *mut PaintStruct) -> *mut c_void;
    fn EndPaint(hwnd: *mut c_void, ps: *const PaintStruct) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateCompatibleDC(hdc: *mut c_void) -> *mut c_void;
    fn DeleteDC(hdc: *mut c_void) -> i32;
    fn SelectObject(hdc: *mut c_void, obj: *mut c_void) -> *mut c_void;
    #[allow(clippy::too_many_arguments)]
    fn BitBlt(dst: *mut c_void, x: i32, y: i32, w: i32, h: i32, src: *mut c_void, sx: i32, sy: i32, rop: u32) -> i32;
}

/// Größe in echten Pixeln, damit der Banner auch bei 125 % oder 150 % scharf ist.
fn client_size(hwnd: *mut c_void) -> [u32; 2] {
    let mut r = Rect::default();
    unsafe { GetClientRect(hwnd, &mut r) };
    [r.right.max(0) as u32, r.bottom.max(0) as u32]
}

fn paint(hwnd: *mut c_void, [w, h]: [u32; 2], bitmap: Option<*mut c_void>) {
    const SRCCOPY: u32 = 0x00CC_0020;
    unsafe {
        let mut ps: PaintStruct = std::mem::zeroed();
        // BeginPaint/EndPaint immer aufrufen, sonst schickt Windows endlos WM_PAINT.
        let hdc = BeginPaint(hwnd, &mut ps);
        if let Some(bitmap) = bitmap {
            let mem = CreateCompatibleDC(hdc);
            let old = SelectObject(mem, bitmap);
            BitBlt(hdc, 0, 0, w as i32, h as i32, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteDC(mem);
        }
        EndPaint(hwnd, &ps);
    }
}
