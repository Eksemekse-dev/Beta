//! Mapowanie ścieżek Windows do katalogu piaskownicy.

use std::path::{Path, PathBuf};

/// Normalizuje ścieżkę Windows do postaci `C:\a\b` (rozwiązuje `.` i `..`).
pub fn normalize(p: &str, cwd: &str) -> String {
    let p = p.strip_prefix("\\\\?\\").unwrap_or(p).replace('/', "\\");
    let full = if p.len() >= 2 && p.as_bytes()[1] == b':' {
        p[2..].to_string()
    } else if p.starts_with('\\') {
        p
    } else {
        format!("{}\\{}", &cwd[2..], p)
    };
    let mut parts: Vec<&str> = Vec::new();
    for c in full.split('\\') {
        match c {
            "" | "." => {}
            ".." => { parts.pop(); }
            c => parts.push(c),
        }
    }
    format!("C:\\{}", parts.join("\\"))
}

/// Ścieżka na urządzeniu dla znormalizowanej ścieżki Windows. Nazwy są
/// dopasowywane bez względu na wielkość liter.
pub fn host_path(drive: &Path, win: &str) -> PathBuf {
    let mut out = drive.to_path_buf();
    for part in win[2..].split('\\').filter(|p| !p.is_empty() && *p != "..") {
        let exact = out.join(part);
        if exact.symlink_metadata().is_ok() {
            out = exact;
            continue;
        }
        let lower = part.to_lowercase();
        let found = std::fs::read_dir(&out).ok().and_then(|rd| {
            rd.flatten().find(|e| e.file_name().to_string_lossy().to_lowercase() == lower)
        });
        out = found.map_or(exact, |e| e.path());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nie_wychodzi_poza_dysk() {
        assert_eq!(normalize("C:\\a\\..\\..\\..\\etc", "C:\\"), "C:\\etc");
        assert_eq!(normalize("..\\..\\x", "C:\\Temp"), "C:\\x");
        assert_eq!(host_path(Path::new("/d"), &normalize("\\\\?\\C:\\../../p", "C:\\")), Path::new("/d/p"));
    }
}
