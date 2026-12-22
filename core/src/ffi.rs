//! Interfejs C dla aplikacji iOS (patrz ios/winlite.h).

use std::ffi::{c_char, c_void, CStr, CString};
use std::path::PathBuf;
use std::sync::Mutex;

use crate::pe::MenuItem;
use crate::ui::{Dialog, Kind};
use crate::{Event, Host};

/// Ostatni wyrenderowany bufor klatki GDI32 (w, h, RGBA8) udostępniany iOS bez zmiany ABI `Callbacks`.
static FRAMEBUFFER: Mutex<(u32, u32, Vec<u8>)> = Mutex::new((0, 0, Vec::new()));

#[repr(C)]
pub struct Callbacks {
    ctx: *mut c_void,
    log: extern "C" fn(*mut c_void, *const c_char),
    update: extern "C" fn(*mut c_void, *const c_char),
    /// Blokuje do akcji użytkownika. Zwraca "click\n<id>\n<idPola>=<tekst>...", "menu\n<id>",
    /// "activate\n<id>\n<idx>", "select\n<id>\n<idx>", "close" lub "quit".
    wait_event: extern "C" fn(*mut c_void, *const c_char) -> *const c_char,
    message_box: extern "C" fn(*mut c_void, *const c_char, *const c_char, u32) -> u32,
}

fn c(s: &str) -> CString {
    CString::new(s.replace('\0', "")).unwrap_or_default()
}

fn clean(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}

fn kind_name(k: &Kind) -> &'static str {
    match k {
        Kind::Static => "static",
        Kind::Button => "button",
        Kind::Checkbox => "checkbox",
        Kind::Radio => "radio",
        Kind::GroupBox => "groupbox",
        Kind::Edit => "edit",
        Kind::ListBox => "listbox",
        Kind::ComboBox => "combobox",
        Kind::ListView => "listview",
        Kind::Toolbar => "toolbar",
        Kind::StatusBar => "statusbar",
        Kind::Progress => "progress",
        Kind::TreeView => "treeview",
        Kind::Tab => "tab",
        Kind::Other => "other",
    }
}

fn serialize_menu(out: &mut String, items: &[MenuItem], path: &str) {
    for (i, item) in items.iter().enumerate() {
        let p = if path.is_empty() { format!("{i}") } else { format!("{path}.{i}") };
        *out += &format!(
            "menu\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            p,
            item.id,
            item.is_popup as u8,
            item.is_separator as u8,
            item.enabled as u8,
            item.checked as u8,
            clean(&item.text)
        );
        if item.is_popup && !item.children.is_empty() {
            serialize_menu(out, &item.children, &p);
        }
    }
}

/// Okno jako tekst: pierwszy wiersz `tytuł\tszer\twys[\tpix\thas_gdi\tgdi_w\tgdi_h]`,
/// dalej kontrolki (9 pól) oraz opcjonalne wiersze `menu`, `tb`, `sb`, `col`, `item`, `prog`.
pub fn serialize(d: &Dialog) -> String {
    let mut s = if d.is_pixels || d.has_gdi {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            clean(&d.title), d.w, d.h, d.is_pixels as u8, d.has_gdi as u8, d.gdi_w, d.gdi_h
        )
    } else {
        format!("{}\t{}\t{}\n", clean(&d.title), d.w, d.h)
    };
    for k in &d.controls {
        s += &format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            k.id, kind_name(&k.kind), k.x, k.y, k.w, k.h, k.enabled as u8, k.visible as u8, clean(&k.text)
        );
        if k.kind == Kind::Checkbox || k.kind == Kind::Radio {
            if k.checked {
                s += &format!("chk\t{}\t1\n", k.id);
            }
        }
        if k.kind == Kind::Progress {
            s += &format!("prog\t{}\t{}\t{}\t{}\n", k.id, k.progress.0, k.progress.1, k.progress.2);
        }
        if k.selected_index >= 0 {
            s += &format!("sel\t{}\t{}\n", k.id, k.selected_index);
        }
        if k.multiline {
            s += &format!("multi\t{}\t1\n", k.id);
        }
        if k.readonly {
            s += &format!("ro\t{}\t1\n", k.id);
        }
        for tb in &k.toolbar_buttons {
            s += &format!("tb\t{}\t{}\t{}\t{}\t{}\n", k.id, tb.id, tb.enabled as u8, tb.is_separator as u8, clean(&tb.text));
        }
        for part in &k.status_parts {
            s += &format!("sb\t{}\t{}\n", k.id, clean(part));
        }
        for col in &k.list_columns {
            s += &format!("col\t{}\t{}\n", k.id, clean(col));
        }
        for item in &k.list_items {
            let joined = item.cols.iter().map(|c| clean(c)).collect::<Vec<_>>().join("\x1f");
            s += &format!("item\t{}\t{}\t{}\t{}\t{}\n", k.id, item.index, item.is_dir as u8, item.selected as u8, joined);
        }
    }
    if !d.menu.is_empty() {
        serialize_menu(&mut s, &d.menu, "");
    }
    s
}

fn parse_event(s: &str) -> Event {
    let mut lines = s.lines();
    match lines.next() {
        Some("close") => Event::Close,
        Some("menu") => {
            let id = lines.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            Event::Menu { id }
        }
        Some("select") => {
            let id = lines.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            let index = lines.next().and_then(|v| v.parse().ok()).unwrap_or(-1);
            Event::Select { id, index }
        }
        Some("activate") => {
            let id = lines.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            let index = lines.next().and_then(|v| v.parse().ok()).unwrap_or(-1);
            Event::Activate { id, index }
        }
        Some("key") => {
            let vk = lines.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            Event::Key { vk }
        }
        Some("click") => {
            let id = lines.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            let edits = lines
                .filter_map(|l| l.split_once('=').and_then(|(k, v)| Some((k.parse().ok()?, v.to_string()))))
                .collect();
            Event::Click { id, edits }
        }
        _ => Event::Quit,
    }
}

struct CHost<'a>(&'a Callbacks);

impl Host for CHost<'_> {
    fn log(&mut self, line: &str) {
        (self.0.log)(self.0.ctx, c(line).as_ptr())
    }
    fn update(&mut self, d: &Dialog) {
        (self.0.update)(self.0.ctx, c(&serialize(d)).as_ptr())
    }
    fn wait_event(&mut self, d: &Dialog) -> Event {
        let p = (self.0.wait_event)(self.0.ctx, c(&serialize(d)).as_ptr());
        if p.is_null() { return Event::Quit; }
        // SAFETY: kontrakt `Callbacks::wait_event` gwarantuje ważny napis C.
        parse_event(&unsafe { CStr::from_ptr(p) }.to_string_lossy())
    }
    fn message_box(&mut self, text: &str, caption: &str, flags: u32) -> u32 {
        (self.0.message_box)(self.0.ctx, c(text).as_ptr(), c(caption).as_ptr(), flags)
    }
    fn framebuffer(&mut self, w: u32, h: u32, rgba: &[u8]) {
        if let Ok(mut fb) = FRAMEBUFFER.lock() {
            if fb.0 != w || fb.1 != h || fb.2.len() != rgba.len() {
                fb.0 = w;
                fb.1 = h;
                fb.2 = rgba.to_vec();
            } else {
                fb.2.copy_from_slice(rgba);
            }
        }
    }
}

/// Kopiuje ostatnią klatkę GDI32 (RGBA8) do bufora dostarczonego przez Swift.
/// Zwraca liczbę skopiowanych bajtów; jeśli `out` jest NULL, zwraca wymagany rozmiar i wpisuje wymiary.
///
/// # Safety
/// Jeśli `out` != NULL, musi wskazywać na bufor o rozmiarze co najmniej `cap` bajtów.
#[no_mangle]
pub unsafe extern "C" fn winlite_framebuffer(
    w_out: *mut u32,
    h_out: *mut u32,
    out: *mut u8,
    cap: usize,
) -> usize {
    let Ok(fb) = FRAMEBUFFER.lock() else { return 0 };
    if !w_out.is_null() { *w_out = fb.0; }
    if !h_out.is_null() { *h_out = fb.1; }
    if out.is_null() || cap < fb.2.len() { return fb.2.len(); }
    if !fb.2.is_empty() {
        std::ptr::copy_nonoverlapping(fb.2.as_ptr(), out, fb.2.len());
    }
    fb.2.len()
}

/// Czy JIT jest dostępny (1) czy nie (0).
#[no_mangle]
pub extern "C" fn winlite_jit_available() -> i32 {
    crate::jit::available() as i32
}

/// Uruchamia program z pustymi argumentami. Zwraca kod wyjścia albo -1.
///
/// # Safety
/// Wskaźniki muszą być ważnymi napisami C, a `cb` musi żyć przez całe wywołanie.
#[no_mangle]
pub unsafe extern "C" fn winlite_run(
    exe: *const c_char,
    drive: *const c_char,
    use_jit: i32,
    cb: *const Callbacks,
) -> i32 {
    winlite_run_args(exe, drive, std::ptr::null(), use_jit, cb)
}

/// Uruchamia program z argumentami wiersza poleceń.
///
/// # Safety
/// Wskaźniki muszą być ważnymi napisami C, a `cb` musi żyć przez całe wywołanie.
#[no_mangle]
pub unsafe extern "C" fn winlite_run_args(
    exe: *const c_char,
    drive: *const c_char,
    args: *const c_char,
    use_jit: i32,
    cb: *const Callbacks,
) -> i32 {
    winlite_run_with_arch(exe, drive, args, std::ptr::null(), use_jit, cb)
}

/// Uruchamia program z argumentami i wybraną przez użytkownika architekturą środowiska.
///
/// # Safety
/// Wskaźniki muszą być ważnymi napisami C, a `cb` musi żyć przez całe wywołanie.
#[no_mangle]
pub unsafe extern "C" fn winlite_run_with_arch(
    exe: *const c_char,
    drive: *const c_char,
    args: *const c_char,
    arch: *const c_char,
    use_jit: i32,
    cb: *const Callbacks,
) -> i32 {
    if let Ok(mut fb) = FRAMEBUFFER.lock() {
        fb.0 = 0; fb.1 = 0; fb.2.clear();
    }
    let path = |p: *const c_char| PathBuf::from(CStr::from_ptr(p).to_string_lossy().into_owned());
    let args_s = if args.is_null() { String::new() } else { CStr::from_ptr(args).to_string_lossy().into_owned() };
    let arch_s = if arch.is_null() {
        None
    } else {
        let v = CStr::from_ptr(arch).to_string_lossy().into_owned();
        if v.is_empty() { None } else { Some(v) }
    };
    let (exe, drive, cb) = (path(exe), path(drive), &*cb);
    let result = std::panic::catch_unwind(|| {
        crate::run_with_arch(exe, drive, &args_s, arch_s.as_deref(), use_jit != 0, &mut CHost(cb))
    });
    match result {
        Ok(Ok(code)) => code as i32,
        Ok(Err(e)) => {
            CHost(cb).log(&e);
            -1
        }
        Err(_) => {
            CHost(cb).log("wewnętrzny błąd środowiska");
            -1
        }
    }
}
