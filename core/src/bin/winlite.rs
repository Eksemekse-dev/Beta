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
        println!("--- {} ---", d.title);
        for c in d.controls.iter().filter(|c| c.visible) {
            println!("  [{}] {:?} {}{}", c.id, c.kind, c.text, if c.enabled { "" } else { " (nieaktywne)" });
        }
        if self.auto {
            self.clicks += 1;
            return match self.clicks {
                // "Install", potem "Close" (ten sam przycisk, ID 1)
                1 | 2 => Event::Click { id: 1, edits: vec![] },
                _ => Event::Quit,
            };
        }
        println!("id przycisku (Enter = zamknij):");
        let line = std::io::stdin().lock().lines().next().and_then(Result::ok).unwrap_or_default();
        line.trim().parse().map_or(Event::Close, |id| Event::Click { id, edits: vec![] })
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
        eprintln!("użycie: winlite program.exe katalog_dysku [--auto] [argumenty]");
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
