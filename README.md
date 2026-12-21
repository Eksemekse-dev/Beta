# WinLite

Lekkie środowisko do uruchamiania programów Windows **ARM64** na iOS, bez Wine, bez jailbreaka i bez JIT.
Pierwszy cel: instalator 7-Zip (`7z2602-arm64.exe`).

## Jak to działa

| Warstwa | Plik |
|---|---|
| Loader PE32+ i zasoby | `core/src/pe.rs` |
| Interpreter AArch64 | `core/src/cpu.rs` |
| Funkcje Windows (kernel32, user32, advapi32, shell32, ole32) | `core/src/win.rs` |
| Okna dialogowe | `core/src/ui.rs` |
| Dysk `C:` w piaskownicy | `core/src/fs.rs` |
| Aplikacja iOS (SwiftUI) | `ios/App.swift` |

iOS nie pozwala wykonywać niepodpisanego kodu, więc instrukcje ARM64 są interpretowane.
Wykonanie natywne (z JIT) to możliwy późniejszy tryb.

## IPA

Zakładka **Actions → IPA** → artefakt `WinLite-ipa`. IPA nie ma podpisu dewelopera:
zainstaluj je przez SideStore, AltStore lub TrollStore. Zainstalowane pliki widać w aplikacji Pliki.

## Na komputerze

```sh
cargo run --release -- 7z2602-arm64.exe drive_c --auto
```

## Ograniczenia

- Tylko ARM64, jeden wątek, bez wyjątków SEH i bez bibliotek DLL ładowanych z dysku.
- Zaimplementowane są instrukcje i funkcje potrzebne instalatorowi 7-Zip; inne programy będą wymagać dopisania kolejnych.
- Bez skrótów w menu Start (COM), wyboru folderu przyciskiem `...` i trwałego rejestru.

7-Zip © Igor Pavlov, licencja LGPL; instalator jest pobierany z oficjalnego wydania podczas budowania.
