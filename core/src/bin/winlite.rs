//! Uruchamianie w terminalu: `winlite program.exe katalog_dysku [--auto] [--jit] [argumenty]`.
//! `--auto` klika domyślny przycisk (ID 1), a po zakończeniu zamyka okno.

use std::io::BufRead;
use winlite::{ui, Event, Host};

struct Term {
    auto: bool,
    clicks: u32,
}

impl Host for Term {
    fn log(&mut self, line: &str) {
        println!("{line}");
    }
    fn update(&mut self, _: &ui::Dialog) {}
    fn wait_event(&mut self, d: &ui::Dialog) -> Event {
        println!("--- {} ({}x{}{}) ---", d.title, d.w, d.h, if d.is_pixels { " px" } else { " dlu" });
        if !d.menu.is_empty() {
            let names: Vec<String> = d.menu.iter().map(|m| m.text.replace('&', "")).collect();
            println!("  [MENU] {}", names.join(" | "));
        }
        for c in d.controls.iter().filter(|c| c.visible) {
            let state = if c.enabled { "" } else { " (nieaktywne)" };
            match c.kind {
                ui::Kind::Toolbar => {
                    let btns: Vec<String> = c.toolbar_buttons.iter()
                        .filter(|b| !b.is_separator)
                        .map(|b| format!("[{}]{}", b.id, b.text.replace('&', "")))
                        .collect();
                    println!("  [{}] Toolbar {}{}", c.id, btns.join(" "), state);
                }
                ui::Kind::StatusBar => {
                    println!("  [{}] StatusBar [{}]{}", c.id, c.status_parts.join(" | "), state);
                }
                ui::Kind::ListView => {
                    println!("  [{}] ListView cols=[{}] items={}{}", c.id, c.list_columns.join(", "), c.list_items.len(), state);
                    for it in c.list_items.iter().take(12) {
                        println!("       - {}", it.cols.join(" | "));
                    }
                }
                ui::Kind::Progress => {
                    println!("  [{}] Progress {}/{}{}", c.id, c.progress.2, c.progress.1, state);
                }
                _ => {
                    println!("  [{}] {:?} {}{}", c.id, c.kind, c.text, state);
                }
            }
        }
        if self.auto {
            self.clicks += 1;
            return match self.clicks {
                // "Install", potem "Close" (ten sam przycisk, ID 1)
                1 | 2 => Event::Click { id: 1, edits: vec![] },
                _ => Event::Quit,
            };
        }
        println!("id przycisku (m<id>=menu, Enter=zamknij, q=wyjdź):");
        let line = std::io::stdin().lock().lines().next().and_then(Result::ok).unwrap_or_default();
        let line = line.trim();
        if line == "q" { return Event::Quit; }
        if let Some(m) = line.strip_prefix('m') {
            if let Ok(id) = m.parse() { return Event::Menu { id }; }
        }
        if let Some(a) = line.strip_prefix('a') {
            let mut sp = a.split_whitespace();
            if let (Some(id), Some(idx)) = (sp.next().and_then(|v| v.parse().ok()), sp.next().and_then(|v| v.parse().ok())) {
                return Event::Activate { id, index: idx };
            }
        }
        line.parse().map_or(Event::Close, |id| Event::Click { id, edits: vec![] })
    }
    fn message_box(&mut self, text: &str, caption: &str, _: u32) -> u32 {
        println!("[{caption}] {text}");
        1
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let auto = args.iter().any(|a| a == "--auto");
    let jit = args.iter().any(|a| a == "--jit");
    args.retain(|a| a != "--auto" && a != "--jit");
    if args.len() < 2 {
        eprintln!("użycie: winlite program.exe katalog_dysku [--auto] [--jit] [argumenty]");
        std::process::exit(2);
    }
    let rest = args[2..].join(" ");
    let start = std::time::Instant::now();
    let mut term = Term { auto, clicks: 0 };
    match winlite::run(args[0].clone().into(), args[1].clone().into(), &rest, jit, &mut term) {
        Ok(code) => println!("kod wyjścia {code}, czas {:.1?}", start.elapsed()),
        Err(e) => {
            eprintln!("BŁĄD: {e}");
            std::process::exit(1);
        }
    }
}
