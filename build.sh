#!/usr/bin/env bash
# Pobiera testowy instalator 7-Zip, buduje WinLite i uruchamia instalację.
# Użycie: bash build.sh [--jit]

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

EXE_NAME="7z2602-arm64.exe"
EXE_URL="https://github.com/ip7z/7zip/releases/download/26.02/7z2602-arm64.exe"
EXE_SHA256="7c6fde79ed5e11b81c7bb6573b7962d3b6322aa5fce69c33ed19f672b55173ab"
DOWNLOAD_DIR="$ROOT/downloads"
EXE="$DOWNLOAD_DIR/$EXE_NAME"
OUTPUT_DIR="$ROOT/drive_c"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Ten skrypt jest przeznaczony dla macOS." >&2
  exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "Brak Rust/Cargo. Zainstaluj Rust: https://rustup.rs" >&2
  exit 1
fi

mkdir -p "$DOWNLOAD_DIR"

if [[ ! -f "$EXE" ]]; then
  echo "Pobieranie $EXE_NAME..."
  curl -fL --retry 3 "$EXE_URL" -o "$EXE"
else
  echo "Używam pobranego pliku: $EXE"
fi

echo "Weryfikacja SHA-256..."
echo "$EXE_SHA256  $EXE" | shasum -a 256 -c -

echo "Budowanie WinLite..."
cargo build --release

ARGS=("$EXE" "$OUTPUT_DIR" --auto)
if [[ "${1:-}" == "--jit" ]]; then
  if [[ "$(uname -m)" != "arm64" ]]; then
    echo "Tryb JIT wymaga Maca z Apple Silicon (arm64)." >&2
    exit 2
  fi
  ARGS+=(--jit)
fi

echo "Uruchamianie WinLite..."
"$ROOT/target/release/winlite" "${ARGS[@]}"

echo
echo "Gotowe. Pliki instalacji znajdziesz w:"
echo "$OUTPUT_DIR"
