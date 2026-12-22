//! winlite: lekkie środowisko do uruchamiania programów Windows ARM64.

pub mod cpu;
pub mod ffi;
pub mod fs;
pub mod gdi32;
pub mod jit;
pub mod mem;
pub mod pe;
pub mod ui;
pub mod user32;
pub mod win;
pub mod x86;

use std::path::PathBuf;

pub enum Event {
    /// Kliknięty przycisk lub element menu oraz aktualna zawartość pól tekstowych.
    Click { id: u32, edits: Vec<(u32, String)> },
    /// Wybrana pozycja z paska menu (`WM_COMMAND` z `LOWORD(wParam) = id`).
    Menu { id: u32 },
    /// Wybrany element listy (`LB_*`, `LVM_*`).
    Select { id: u32, index: i32 },
    /// Dwuklik elementu listy (np. otwarcie folderu w 7zFM).
    Activate { id: u32, index: i32 },
    /// Wysłanie zdarzenia klawisza (`WM_KEYDOWN`).
    Key { vk: u32 },
    Close,
    Quit,
}

/// To, co dostarcza platforma (terminal, aplikacja iOS).
pub trait Host {
    fn log(&mut self, line: &str);
    fn update(&mut self, dialog: &ui::Dialog);
    fn wait_event(&mut self, dialog: &ui::Dialog) -> Event;
    fn message_box(&mut self, text: &str, caption: &str, flags: u32) -> u32;
    /// Przekazuje bufor klatki RGBA8 wyrenderowany przez `gdi32` (jeśli program rysuje własne okno).
    fn framebuffer(&mut self, _w: u32, _h: u32, _rgba: &[u8]) {}
}

/// Uruchamia `exe` z dyskiem `C:` w katalogu `drive`.
/// `use_jit` włącza JIT, o ile system na to pozwala; inaczej działa interpreter.
pub fn run(exe: PathBuf, drive: PathBuf, args: &str, use_jit: bool, host: &mut dyn Host) -> Result<u32, String> {
    run_with_arch(exe, drive, args, None, use_jit, host)
}

/// Uruchamia `exe` z wybraną architekturą docelową środowiska (`"x86"`, `"x64"`, `"arm64"`).
/// Wybór użytkownika jest bezwzględny — środowisko go respektuje bez odrzucania pliku.
pub fn run_with_arch(
    exe: PathBuf,
    drive: PathBuf,
    args: &str,
    preferred_arch: Option<&str>,
    use_jit: bool,
    host: &mut dyn Host,
) -> Result<u32, String> {
    let mut m = win::Machine::new_with_arch(exe, drive, args, preferred_arch, host)?;
    let jit = use_jit && m.enable_jit();
    m.log_mode(jit);
    m.run()
}
