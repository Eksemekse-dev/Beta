//! Interfejs C dla aplikacji iOS (patrz ios/winlite.h).

use std::ffi::{c_char, c_void, CStr, CString};
use std::path::PathBuf;

use crate::ui::{Dialog, Kind};
use crate::{Event, Host};

#[repr(C)]
pub struct Callbacks {
    ctx: *mut c_void,
    log: extern "C" fn(*mut c_void, *const c_char),
    update: extern "C" fn(*mut c_void, *const c_char),
    /// Blokuje do akcji użytkownika. Zwraca "click\n<id>\n<idPola>=<tekst>..." , "close" lub "quit";
    /// napis musi pozostać ważny do następnego wywołania.
    wait_event: extern "C" fn(*mut c_void, *const c_char) -> *const c_char,
    message_box: extern "C" fn(*mut c_void, *const c_char, *const c_char, u32) -> u32,
}

fn c(s: &str) -> CString {
    CString::new(s.replace('\0', "")).unwrap_or_default()
}

fn clean(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}

/// Okno jako tekst: pierwszy wiersz `tytuł, szer, wys`, dalej kontrolki (pola rozdzielone tabulatorem).
pub fn serialize(d: &Dialog) -> String {
    let mut s = format!("{}\t{}\t{}\n", clean(&d.title), d.w, d.h);
    for k in &d.controls {
        let kind = match k.kind { Kind::Static => "static", Kind::Button => "button", Kind::Edit => "edit", Kind::Other => "other" };
        s += &format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            k.id, kind, k.x, k.y, k.w, k.h, k.enabled as u8, k.visible as u8, clean(&k.text));
    }
    s
}

fn parse_event(s: &str) -> Event {
    let mut lines = s.lines();
    match lines.next() {
        Some("close") => Event::Close,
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
}

/// Czy JIT jest dostępny (1) czy nie (0).
#[no_mangle]
pub extern "C" fn winlite_jit_available() -> i32 {
    crate::jit::available() as i32
}

/// Uruchamia program. Zwraca kod wyjścia albo -1 (szczegóły trafiają do `log`).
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
    let path = |p: *const c_char| PathBuf::from(CStr::from_ptr(p).to_string_lossy().into_owned());
    let (exe, drive, cb) = (path(exe), path(drive), &*cb);
    let result = std::panic::catch_unwind(|| crate::run(exe, drive, "", use_jit != 0, &mut CHost(cb)));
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
