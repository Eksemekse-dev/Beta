//! winlite: lekkie środowisko do uruchamiania programów Windows ARM64.

pub mod cpu;
pub mod ffi;
pub mod fs;
pub mod jit;
pub mod mem;
pub mod pe;
pub mod ui;
pub mod win;

use std::path::PathBuf;

pub enum Event {
    /// Kliknięty przycisk oraz aktualna zawartość pól tekstowych.
    Click { id: u32, edits: Vec<(u32, String)> },
    Close,
    Quit,
}

/// To, co dostarcza platforma (terminal, aplikacja iOS).
pub trait Host {
    fn log(&mut self, line: &str);
    fn update(&mut self, dialog: &ui::Dialog);
    fn wait_event(&mut self, dialog: &ui::Dialog) -> Event;
    fn message_box(&mut self, text: &str, caption: &str, flags: u32) -> u32;
}

/// Uruchamia `exe` z dyskiem `C:` w katalogu `drive`.
/// `use_jit` włącza JIT, o ile system na to pozwala; inaczej działa interpreter.
pub fn run(exe: PathBuf, drive: PathBuf, args: &str, use_jit: bool, host: &mut dyn Host) -> Result<u32, String> {
    let mut m = win::Machine::new(exe, drive, args, host)?;
    let jit = use_jit && m.enable_jit();
    m.log_mode(jit);
    m.run()
}
