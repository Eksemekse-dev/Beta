# WinLite

Lekkie środowisko do uruchamiania programów Windows **ARM64** na iOS, bez Wine, bez jailbreaka i bez JIT.
Pierwszy cel: instalator 7-Zip (`7z2602-arm64.exe`).

## Jak to działa

| Warstwa | Plik |
|---|---|
| JIT ARM64 → ARM64 | `core/src/jit.rs` |
| Loader PE32+ i zasoby | `core/src/pe.rs` |
| Interpreter AArch64 | `core/src/cpu.rs` |
| Menedżer okien, klasy, menu i kontrolki (user32) | `core/src/user32.rs` |
| Silnik graficzny i bufor klatki RGBA8 (gdi32) | `core/src/gdi32.rs` |
| Funkcje Windows (kernel32, advapi32, shell32, comctl32, ole32) | `core/src/win.rs` |
| Okna dialogowe | `core/src/ui.rs` |
| Dysk `C:` w piaskownicy | `core/src/fs.rs` |
| Aplikacja iOS (SwiftUI) | `ios/App.swift` |

Domyślnie instrukcje ARM64 są interpretowane, bo iOS nie pozwala wykonywać niepodpisanego kodu.
Gdy system na to pozwala (debugger/StikDebug), włącza się **JIT** (`core/src/jit.rs`), który tłumaczy
bloki kodu na natywne z zachowaniem sprawdzania pamięci. Na iOS 26 (urządzenia z TXM) sam debugger
może nie wystarczyć; ten protokół nie jest jeszcze obsługiwany.

Po „Zainstaluj 7-Zip” otwiera się wirtualny pulpit z oknem instalatora i przeglądarką dysku `C:`.

## IPA

Zakładka **Actions → IPA** → artefakt `WinLite-ipa`. IPA nie ma podpisu dewelopera:
zainstaluj je przez SideStore, AltStore lub TrollStore. Zainstalowane pliki widać w aplikacji Pliki.

## Na komputerze

```sh
cargo run --release -- 7z2602-arm64.exe drive_c --auto --jit   # --jit tylko na ARM64
```

## Ograniczenia

- Tylko ARM64, jeden wątek, bez wyjątków SEH i bez bibliotek DLL ładowanych z dysku.
- Zaimplementowane są instrukcje i funkcje potrzebne instalatorowi 7-Zip; inne programy będą wymagać dopisania kolejnych.
- Bez skrótów w menu Start (COM), wyboru folderu przyciskiem `...` i trwałego rejestru.

7-Zip © Igor Pavlov, licencja LGPL; instalator jest pobierany z oficjalnego wydania podczas budowania.
