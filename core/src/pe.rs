//! Loader plików PE32+ ARM64 oraz odczyt zasobów (dialogi, menu, napisy, bitmapy, ikony, akceleratory).

use std::collections::HashMap;
use crate::mem::{Mem, BASE, BASE32};

pub const IMPORT_BASE: u64 = 0xffff_0000_0000_0000;
pub const IMPORT_BASE32: u64 = 0x7000_0000;
const MAX_IMAGE: usize = 128 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    Arm64,
    X64,
    X86,
}

impl Arch {
    pub fn is_64(self) -> bool {
        !matches!(self, Arch::X86)
    }

    pub fn name(self) -> &'static str {
        match self {
            Arch::Arm64 => "ARM64",
            Arch::X64 => "x86-64",
            Arch::X86 => "x86 (32-bit)",
        }
    }
}

pub const RT_CURSOR: u32 = 1;
pub const RT_BITMAP: u32 = 2;
pub const RT_ICON: u32 = 3;
pub const RT_MENU: u32 = 4;
pub const RT_DIALOG: u32 = 5;
pub const RT_STRING: u32 = 6;
pub const RT_ACCELERATOR: u32 = 9;
pub const RT_RCDATA: u32 = 10;
pub const RT_GROUP_CURSOR: u32 = 12;
pub const RT_GROUP_ICON: u32 = 14;
pub const RT_VERSION: u32 = 16;

#[derive(Clone, Debug, Default)]
pub struct Exports {
    pub names: HashMap<String, u64>,
    pub ordinals: HashMap<u16, u64>,
    pub forwarded_names: HashMap<String, String>,
    pub forwarded_ordinals: HashMap<u16, String>,
}

#[derive(Clone, Debug, Default)]
pub struct TlsInfo {
    pub start_va: u64,
    pub end_va: u64,
    pub index_va: u64,
    pub size_of_zero_fill: u32,
    pub callbacks: Vec<u64>,
}

pub struct Image {
    pub arch: Arch,
    pub load_base: u64,
    pub import_base: u64,
    pub entry: u64,
    pub size: u64,
    /// (dll, funkcja); indeks odpowiada adresowi `import_base + 4 * indeks`.
    pub imports: Vec<(String, String)>,
    /// Adresy slotów IAT odpowiadające wpisom w `imports`.
    pub iat_slots: Vec<u64>,
    pub resources: u64,
    pub exports: Exports,
    pub tls: Option<TlsInfo>,
}

#[derive(Clone, Debug, Default)]
pub struct MenuItem {
    pub id: u32,
    pub text: String,
    pub is_popup: bool,
    pub is_separator: bool,
    pub enabled: bool,
    pub checked: bool,
    pub children: Vec<MenuItem>,
}

#[derive(Clone, Debug)]
pub struct BitmapData {
    pub w: u32,
    pub h: u32,
    /// RGBA8, wiersze od góry do dołu.
    pub pixels: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Accel {
    pub virt: u8,
    pub key: u16,
    pub cmd: u16,
}

#[derive(Clone, Debug)]
pub struct PeInfo {
    pub machine: u16,
    pub arch: &'static str,
    pub is_pe32_plus: bool,
    pub subsystem: &'static str,
    pub entry_rva: u32,
    pub image_base: u64,
    pub size_of_image: u32,
    pub has_relocs: bool,
    pub is_dotnet: bool,
    pub sections: Vec<(String, u32, u32)>,
    pub import_dlls: Vec<String>,
    pub overlay_bytes: usize,
    pub overlay_7z_offset: Option<usize>,
    pub installer_hint: Option<&'static str>,
}

pub fn machine_name(machine: u16) -> &'static str {
    match machine {
        0xaa64 => "ARM64 / AArch64",
        0xa641 => "ARM64EC (hybrydowy)",
        0x014c => "x86 32-bit",
        0x8664 => "x86-64 / AMD64",
        0x01c0 => "ARM 32-bit",
        0x01c4 => "ARMv7 Thumb-2",
        0x0200 => "IA-64",
        _ => "nieznana architektura",
    }
}

fn subsystem_name(sub: u16) -> &'static str {
    match sub {
        1 => "Native",
        2 => "GUI (Windows)",
        3 => "Console",
        10 => "EFI",
        _ => "inne",
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() { return None; }
    let first = needle[0];
    let limit = haystack.len() - needle.len() + 1;
    let mut i = 0;
    while i < limit {
        if let Some(rel) = haystack[i..limit].iter().position(|&b| b == first) {
            let pos = i + rel;
            if &haystack[pos..pos + needle.len()] == needle {
                return Some(pos);
            }
            i = pos + 1;
        } else {
            return None;
        }
    }
    None
}

/// Odczytuje tylko nagłówki i sekcje PE z dysku (bez ładowania 200 MB+ overlay do RAM).
/// Zwraca `(pe_bytes, total_file_len, overlay_head)`.
pub fn read_pe_bytes(path: &std::path::Path) -> Result<(Vec<u8>, u64, Vec<u8>), String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)
        .map_err(|e| format!("nie można otworzyć {}: {e}", path.display()))?;
    let total_len = f.metadata().map_err(|e| e.to_string())?.len();
    let head_len = (total_len.min(65536)) as usize;
    let mut head = vec![0u8; head_len];
    f.read_exact(&mut head).map_err(|e| e.to_string())?;
    let mut need_end = head_len as u64;
    if head.get(..2) == Some(b"MZ") && head.len() >= 0x40 {
        if let Ok(pe) = le32(&head, 0x3c) {
            let pe = pe as usize;
            if pe.saturating_add(24) <= head.len() && le32(&head, pe).ok() == Some(0x4550) {
                let nsec = le16(&head, pe + 6).unwrap_or(0) as usize;
                let opt = pe + 24;
                let opt_size = le16(&head, pe + 20).unwrap_or(0) as usize;
                let sec_off = opt + opt_size;
                let table_end = sec_off.saturating_add(nsec.min(96) * 40);
                if table_end > head.len() && (table_end as u64) <= total_len {
                    let read_to = (table_end as u64).min(MAX_IMAGE as u64) as usize;
                    head.resize(read_to, 0);
                    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
                    f.read_exact(&mut head).map_err(|e| e.to_string())?;
                }
                if opt + 64 <= head.len() {
                    let hdr_sz = le32(&head, opt + 60).unwrap_or(0) as u64;
                    need_end = need_end.max(hdr_sz);
                }
                for s in 0..nsec.min(96) {
                    let h = sec_off + 40 * s;
                    if h + 40 > head.len() { break; }
                    let rsize = le32(&head, h + 16).unwrap_or(0) as u64;
                    let raw = le32(&head, h + 20).unwrap_or(0) as u64;
                    if rsize > 0 {
                        need_end = need_end.max(raw.saturating_add(rsize));
                    }
                }
            }
        }
    }
    let read_len = need_end.min(total_len).min(MAX_IMAGE as u64) as usize;
    if read_len > head.len() {
        let old_len = head.len();
        head.resize(read_len, 0);
        f.seek(SeekFrom::Start(old_len as u64)).map_err(|e| e.to_string())?;
        f.read_exact(&mut head[old_len..]).map_err(|e| e.to_string())?;
    }
    let overlay_start = head.len() as u64;
    let mut overlay_head = Vec::new();
    if overlay_start < total_len {
        let peek = (total_len - overlay_start).min(256 << 10) as usize;
        overlay_head.resize(peek, 0);
        f.seek(SeekFrom::Start(overlay_start)).map_err(|e| e.to_string())?;
        let n = f.read(&mut overlay_head).unwrap_or(0);
        overlay_head.truncate(n);
    }
    Ok((head, total_len, overlay_head))
}

/// Analizuje plik PE bez konieczności wczytywania wielkiego overlay do pamięci.
pub fn inspect_with_len(file: &[u8], total_file_len: u64, overlay_head: &[u8]) -> Result<PeInfo, String> {
    if file.get(..2) != Some(b"MZ") {
        return Err("to nie jest plik .exe (brak nagłówka MZ)".into());
    }
    let pe = le32(file, 0x3c)? as usize;
    if le32(file, pe)? != 0x4550 {
        return Err("brak nagłówka PE".into());
    }
    let machine = le16(file, pe + 4)?;
    let nsec = le16(file, pe + 6)? as usize;
    let opt = pe + 24;
    let opt_size = le16(file, pe + 20)? as usize;
    let sec_off = opt + opt_size;
    let magic = le16(file, opt)?;
    let is_pe32_plus = magic == 0x20b;
    if !is_pe32_plus && magic != 0x10b {
        return Err(format!("nieznany format nagłówka opcjonalnego PE ({magic:#06x})"));
    }
    let entry_rva = le32(file, opt + 16)?;
    let image_base = if is_pe32_plus {
        le32(file, opt + 24)? as u64 | ((le32(file, opt + 28)? as u64) << 32)
    } else {
        le32(file, opt + 28)? as u64
    };
    let size_of_image = le32(file, opt + 56)?;
    let subsystem = subsystem_name(le16(file, opt + 68).unwrap_or(0));
    let dd_base = opt + if is_pe32_plus { 112 } else { 96 };
    let num_rvas = le32(file, opt + if is_pe32_plus { 108 } else { 92 }).unwrap_or(0) as usize;
    let dir = |n: usize| -> (u32, u32) {
        if n >= num_rvas { return (0, 0); }
        let o = dd_base + 8 * n;
        (le32(file, o).unwrap_or(0), le32(file, o + 4).unwrap_or(0))
    };
    let has_relocs = dir(5).1 > 0;
    let is_dotnet = dir(14).1 > 0;

    let mut sections = Vec::new();
    let mut max_raw_end = 0usize;
    let mut sec_ranges = Vec::new();
    for s in 0..nsec.min(96) {
        let h = sec_off + 40 * s;
        if h + 40 > file.len() { break; }
        let name_raw = &file[h..h + 8];
        let name = String::from_utf8_lossy(name_raw.split(|&b| b == 0).next().unwrap_or(&[])).into_owned();
        let vsize = le32(file, h + 8).unwrap_or(0);
        let va = le32(file, h + 12).unwrap_or(0);
        let rsize = le32(file, h + 16).unwrap_or(0);
        let raw = le32(file, h + 20).unwrap_or(0);
        max_raw_end = max_raw_end.max((raw as usize).saturating_add(rsize as usize));
        sec_ranges.push((va, vsize.max(rsize), raw));
        sections.push((name, va, rsize));
    }

    let rva_to_off = |rva: u32| -> Option<usize> {
        sec_ranges.iter().find_map(|&(va, span, raw)| {
            if rva >= va && rva < va.saturating_add(span) {
                let off = (raw as usize).saturating_add((rva - va) as usize);
                (off < file.len()).then_some(off)
            } else { None }
        })
    };

    let mut import_dlls = Vec::new();
    let (imp_rva, imp_len) = dir(1);
    if imp_rva != 0 && imp_len > 0 {
        if let Some(mut d) = rva_to_off(imp_rva) {
            for _ in 0..256 {
                if d + 20 > file.len() { break; }
                let name_rva = le32(file, d + 12).unwrap_or(0);
                if name_rva == 0 { break; }
                if let Some(no) = rva_to_off(name_rva) {
                    let end = file[no..].iter().position(|&b| b == 0).unwrap_or(0).min(128);
                    let dll = String::from_utf8_lossy(&file[no..no + end]).to_ascii_lowercase();
                    if !dll.is_empty() && !import_dlls.iter().any(|x| x == &dll) {
                        import_dlls.push(dll);
                    }
                }
                d += 20;
            }
        }
    }

    let overlay_bytes = (total_file_len as usize).saturating_sub(max_raw_end);
    let overlay_slice = if !overlay_head.is_empty() {
        overlay_head
    } else if max_raw_end < file.len() {
        &file[max_raw_end..file.len().min(max_raw_end.saturating_add(256 << 10))]
    } else {
        &[]
    };
    let overlay_7z_offset = find_bytes(overlay_slice, b"7z\xbc\xaf\x27\x1c").map(|o| max_raw_end + o);

    let scan_head = &file[..file.len().min(1 << 20)];
    let nsis_peek = overlay_slice.get(..overlay_slice.len().min(65536)).unwrap_or(&[]);
    let has_sec = |s: &str| sections.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(s));
    let installer_hint = if has_sec(".wixburn") {
        Some("WiX Burn (instalator)")
    } else if has_sec(".ndata") || find_bytes(scan_head, b"NullsoftInst").is_some() || find_bytes(nsis_peek, b"NullsoftInst").is_some() {
        Some("NSIS (instalator)")
    } else if find_bytes(scan_head, b"Inno Setup").is_some() {
        Some("Inno Setup (instalator)")
    } else if overlay_7z_offset.is_some() {
        Some("7-Zip SFX (samorozpakowujące archiwum)")
    } else if is_dotnet {
        Some(".NET / CLR")
    } else {
        None
    };

    Ok(PeInfo {
        machine,
        arch: machine_name(machine),
        is_pe32_plus,
        subsystem,
        entry_rva,
        image_base,
        size_of_image,
        has_relocs,
        is_dotnet,
        sections,
        import_dlls,
        overlay_bytes,
        overlay_7z_offset,
        installer_hint,
    })
}

/// Analizuje dowolny plik PE (x86, x64, ARM, ARM64) na potrzeby diagnostyki w Dzienniku.
pub fn inspect(file: &[u8]) -> Result<PeInfo, String> {
    inspect_with_len(file, file.len() as u64, &[])
}

fn le16(d: &[u8], o: usize) -> Result<u16, String> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or_else(|| "plik PE ucięty".into())
}
fn le32(d: &[u8], o: usize) -> Result<u32, String> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok_or_else(|| "plik PE ucięty".into())
}

fn image_cstr(m: &mut Mem, base: u64, image_size: usize, rva: u64) -> Result<String, String> {
    if rva >= image_size as u64 {
        return Err(format!("łańcuch importu poza obrazem PE (RVA {rva:#x})"));
    }
    let max = (image_size as u64 - rva).min(4096);
    let mut bytes = Vec::new();
    for i in 0..max {
        let b = m.u8(base + rva + i);
        if b == 0 {
            return String::from_utf8(bytes)
                .map_err(|_| format!("niepoprawna nazwa ASCII w importach PE (RVA {rva:#x})"));
        }
        bytes.push(b);
    }
    Err(format!("niezakończony napis w importach PE (RVA {rva:#x})"))
}

pub fn load(file: &[u8], m: &mut Mem) -> Result<Image, String> {
    let base = if m.base != 0 { m.base } else { BASE };
    load_at(file, m, base)
}

pub fn load_at(file: &[u8], m: &mut Mem, load_base: u64) -> Result<Image, String> {
    load_at_ex(file, m, load_base, 0, 0)
}

pub fn load_at_ex(
    file: &[u8],
    m: &mut Mem,
    load_base: u64,
    override_import_base: u64,
    import_start: usize,
) -> Result<Image, String> {
    if file.get(..2) != Some(b"MZ") { return Err("to nie jest plik .exe".into()); }
    let pe = le32(file, 0x3c)? as usize;
    if le32(file, pe)? != 0x4550 { return Err("brak nagłówka PE".into()); }
    let machine = le16(file, pe + 4)?;
    let arch = match machine {
        0xaa64 => Arch::Arm64,
        0x8664 => Arch::X64,
        0x014c => Arch::X86,
        _ => {
            let name = machine_name(machine);
            let hint = match machine {
                0xa641 => " To hybrydowy plik ARM64EC, jeszcze nieobsługiwany.",
                _ => "",
            };
            return Err(format!("obsługiwane są tylko programy ARM64, x86-64 i x86 (ten ma typ {machine:#06x}: {name}).{hint}"));
        }
    };
    let nsec = le16(file, pe + 6)? as usize;
    let opt = pe + 24;
    let sec = opt + le16(file, pe + 20)? as usize;
    let magic = le16(file, opt)?;
    let is_64 = arch.is_64();
    if is_64 && magic != 0x20b { return Err("oczekiwano PE32+ (64-bit)".into()); }
    if !is_64 && magic != 0x10b { return Err("oczekiwano PE32 (32-bit)".into()); }
    let size = le32(file, opt + 56)? as usize;
    let headers = le32(file, opt + 60)? as usize;
    if size > MAX_IMAGE || headers > size { return Err("obraz programu jest za duży".into()); }
    let eff_base = if !is_64 && load_base > 0xffff_ffff { BASE32 } else { load_base };
    let import_base = if override_import_base != 0 {
        override_import_base
    } else if is_64 {
        IMPORT_BASE
    } else {
        IMPORT_BASE32
    };
    m.write_bytes(eff_base, &file[..headers.min(file.len())]);
    for s in 0..nsec {
        let h = sec + 40 * s;
        let va = le32(file, h + 12)? as usize;
        let raw_size = le32(file, h + 16)? as usize;
        let raw = le32(file, h + 20)? as usize;
        if raw_size == 0 { continue; }
        let data = file.get(raw..raw.saturating_add(raw_size)).ok_or("sekcja poza plikiem")?;
        if va.saturating_add(raw_size) > MAX_IMAGE { return Err("sekcja poza obrazem".into()); }
        m.write_bytes(eff_base + va as u64, data);
    }
    let image_base = if is_64 {
        le32(file, opt + 24)? as u64 | ((le32(file, opt + 28)? as u64) << 32)
    } else {
        le32(file, opt + 28)? as u64
    };
    let dd_off = if is_64 { 112 } else { 96 };
    let num_rvas = le32(file, opt + if is_64 { 108 } else { 92 }).unwrap_or(16) as usize;
    let dir = |n: usize| -> Result<(u64, u64), String> {
        if n >= num_rvas { return Ok((0, 0)); }
        Ok((le32(file, opt + dd_off + 8 * n)? as u64, le32(file, opt + dd_off + 8 * n + 4)? as u64))
    };
    if image_base != eff_base {
        let (rva, len) = dir(5)?;
        if len == 0 {
            if is_64 {
                return Err("program bez relokacji pod nietypowym adresem".into());
            }
            // Wiele starych plików x86 nie ma relokacji, bo zakłada bazę 0x00400000.
        } else {
            let delta = eff_base.wrapping_sub(image_base);
            let mut off = 0;
            while off + 8 <= len {
                let page = m.u32(eff_base + rva + off) as u64;
                let block = m.u32(eff_base + rva + off + 4) as u64;
                if block < 8 { break; }
                for k in 0..(block - 8) / 2 {
                    let e = m.u16(eff_base + rva + off + 8 + 2 * k);
                    let typ = e >> 12;
                    let a = eff_base + page + (e & 0xfff) as u64;
                    if typ == 10 && is_64 {
                        let v = m.u64(a);
                        m.w64(a, v.wrapping_add(delta));
                    } else if typ == 3 && !is_64 {
                        let v = m.u32(a);
                        m.w32(a, v.wrapping_add(delta as u32));
                    }
                }
                off += block;
            }
        }
    }
    let mut imports = Vec::new();
    let mut iat_slots = Vec::new();
    let (rva, len) = dir(1)?;
    if rva != 0 && len >= 20 {
        if rva.checked_add(len).is_none_or(|end| end > size as u64) {
            return Err("katalog importów wykracza poza obraz PE".into());
        }
        let mut desc_off = 0u64;
        while desc_off + 20 <= len && imports.len() < 8192 {
            let d = eff_base + rva + desc_off;
            let lookup = m.u32(d) as u64;
            let timestamp = m.u32(d + 4);
            let forwarder = m.u32(d + 8);
            let name = m.u32(d + 12) as u64;
            let iat = m.u32(d + 16) as u64;
            if lookup == 0 && timestamp == 0 && forwarder == 0 && name == 0 && iat == 0 {
                break;
            }
            if name == 0 || iat == 0 {
                return Err("nieprawidłowy deskryptor importu PE".into());
            }

            let dll = image_cstr(m, eff_base, size, name)?.to_ascii_lowercase();
            let table = if lookup != 0 { lookup } else { iat };
            if table >= size as u64 || iat >= size as u64 {
                return Err(format!("tablica importów poza obrazem PE ({dll})"));
            }

            let width = if is_64 { 8u64 } else { 4u64 };
            let max_thunks = ((size as u64 - table) / width).min(8192);
            let mut terminated = false;
            for k in 0..max_thunks {
                let thunk_rva = table + width * k;
                let t = if is_64 {
                    m.u64(eff_base + thunk_rva)
                } else {
                    m.u32(eff_base + thunk_rva) as u64
                };
                if t == 0 {
                    terminated = true;
                    break;
                }

                let ordinal_flag = if is_64 { 1u64 << 63 } else { 1u64 << 31 };
                let f = if t & ordinal_flag != 0 {
                    format!("#{}", t & 0xffff)
                } else {
                    let name_rva = t & (ordinal_flag - 1);
                    image_cstr(m, eff_base, size, name_rva + 2)?
                };
                let slot_rva = iat + width * k;
                if slot_rva + width > size as u64 {
                    return Err(format!("slot IAT poza obrazem PE ({dll})"));
                }
                let slot = eff_base + slot_rva;
                let thunk_addr = import_base + 4 * (import_start + imports.len()) as u64;
                if is_64 {
                    m.w64(slot, thunk_addr);
                } else {
                    m.w32(slot, thunk_addr as u32);
                }
                iat_slots.push(slot);
                imports.push((dll.clone(), f));
                if imports.len() >= 8192 { break; }
            }
            if !terminated && imports.len() < 8192 {
                return Err(format!("brak terminatora tablicy thunków importu ({dll})"));
            }
            desc_off += 20;
        }
    }
    // Katalog eksportów (DataDirectory[0])
    let mut exports = Exports::default();
    let (exp_rva, exp_len) = dir(0)?;
    if exp_rva != 0 && exp_len >= 40 && exp_rva + 40 <= size as u64 {
        let ed = eff_base + exp_rva;
        let ord_base = m.u32(ed + 16);
        let num_funcs = m.u32(ed + 20).min(16384);
        let num_names = m.u32(ed + 24).min(16384);
        let addr_funcs = m.u32(ed + 28) as u64;
        let addr_names = m.u32(ed + 32) as u64;
        let addr_ords = m.u32(ed + 36) as u64;
        if addr_funcs != 0 && addr_funcs + 4 * num_funcs as u64 <= size as u64 {
            for i in 0..num_funcs {
                let frva = m.u32(eff_base + addr_funcs + 4 * i as u64) as u64;
                if frva == 0 { continue; }
                let ord = ord_base.wrapping_add(i) as u16;
                if frva >= exp_rva && frva < exp_rva + exp_len {
                    if let Ok(fwd) = image_cstr(m, eff_base, size, frva) {
                        exports.forwarded_ordinals.insert(ord, fwd);
                    }
                } else if frva < size as u64 {
                    exports.ordinals.insert(ord, eff_base + frva);
                }
            }
            if addr_names != 0 && addr_ords != 0
                && addr_names + 4 * num_names as u64 <= size as u64
                && addr_ords + 2 * num_names as u64 <= size as u64
            {
                for j in 0..num_names {
                    let nrva = m.u32(eff_base + addr_names + 4 * j as u64) as u64;
                    let idx = m.u16(eff_base + addr_ords + 2 * j as u64) as u32;
                    if idx >= num_funcs { continue; }
                    if let Ok(name) = image_cstr(m, eff_base, size, nrva) {
                        let ord = ord_base.wrapping_add(idx) as u16;
                        if let Some(&va) = exports.ordinals.get(&ord) {
                            exports.names.insert(name, va);
                        } else if let Some(fwd) = exports.forwarded_ordinals.get(&ord).cloned() {
                            exports.forwarded_names.insert(name, fwd);
                        }
                    }
                }
            }
        }
    }

    // Katalog TLS (DataDirectory[9])
    let mut tls = None;
    let (tls_rva, tls_len) = dir(9)?;
    let tls_min = if is_64 { 40 } else { 24 };
    if tls_rva != 0 && tls_len >= tls_min && tls_rva + tls_min <= size as u64 {
        let td = eff_base + tls_rva;
        let (start_va, end_va, index_va, cb_va, zfill) = if is_64 {
            (m.u64(td), m.u64(td + 8), m.u64(td + 16), m.u64(td + 24), m.u32(td + 32))
        } else {
            (m.u32(td) as u64, m.u32(td + 4) as u64, m.u32(td + 8) as u64, m.u32(td + 12) as u64, m.u32(td + 16))
        };
        let mut callbacks = Vec::new();
        if cb_va != 0 && m.is_valid_range(cb_va, if is_64 { 8 } else { 4 }) {
            for k in 0..64u64 {
                let ptr_addr = cb_va + k * if is_64 { 8 } else { 4 };
                let cb = if is_64 {
                    m.try_u64(ptr_addr).unwrap_or(0)
                } else {
                    m.try_u32(ptr_addr).unwrap_or(0) as u64
                };
                if cb == 0 { break; }
                callbacks.push(cb);
            }
        }
        tls = Some(TlsInfo {
            start_va,
            end_va,
            index_va,
            size_of_zero_fill: zfill,
            callbacks,
        });
    }

    let entry_rva = le32(file, opt + 16)? as u64;
    let (res, _) = dir(2)?;
    if m.fault.is_some() { return Err("uszkodzony plik PE".into()); }
    Ok(Image {
        arch,
        load_base: eff_base,
        import_base,
        entry: if entry_rva == 0 { 0 } else { eff_base + entry_rva },
        size: size as u64,
        imports,
        iat_slots,
        resources: if res == 0 { 0 } else { eff_base + res },
        exports,
        tls,
    })
}

fn dir_find(m: &mut Mem, root: u64, dir: u64, want_id: Option<u32>, want_name: Option<&str>) -> Option<u32> {
    let named = m.u16(dir + 12) as u64;
    let id_count = m.u16(dir + 14) as u64;
    let total = (named + id_count).min(4096);
    for k in 0..total {
        let e = dir + 16 + 8 * k;
        let name = m.u32(e);
        let ptr = m.u32(e + 4);
        if let Some(wn) = want_name {
            if name & 0x8000_0000 != 0 {
                let saddr = root + (name & 0x7fff_ffff) as u64;
                let slen = m.u16(saddr) as usize;
                let chars: Vec<u16> = (0..slen.min(256)).map(|i| m.u16(saddr + 2 + 2 * i as u64)).collect();
                let s = String::from_utf16_lossy(&chars);
                if s.eq_ignore_ascii_case(wn) {
                    return Some(ptr);
                }
            }
        } else if let Some(wid) = want_id {
            if name & 0x8000_0000 == 0 && name == wid {
                return Some(ptr);
            }
        } else {
            return Some(ptr);
        }
    }
    None
}

/// Szuka zasobu (typ, id) w głównym module i zwraca (adres, rozmiar).
pub fn resource(m: &mut Mem, root: u64, kind: u32, id: u32) -> Option<(u64, u32)> {
    resource_ex_at(m, m.base, root, Some(kind), None, Some(id), None)
}

/// Szuka zasobu (typ, id) w module załadowanym pod `mod_base`.
pub fn resource_at(m: &mut Mem, mod_base: u64, root: u64, kind: u32, id: u32) -> Option<(u64, u32)> {
    resource_ex_at(m, mod_base, root, Some(kind), None, Some(id), None)
}

/// Szuka zasobu po nazwie lub identyfikatorze w module głównym.
pub fn resource_ex(
    m: &mut Mem,
    root: u64,
    kind_id: Option<u32>,
    kind_name: Option<&str>,
    name_id: Option<u32>,
    name_str: Option<&str>,
) -> Option<(u64, u32)> {
    resource_ex_at(m, m.base, root, kind_id, kind_name, name_id, name_str)
}

/// Szuka zasobu po nazwie lub identyfikatorze w module załadowanym pod `mod_base`.
pub fn resource_ex_at(
    m: &mut Mem,
    mod_base: u64,
    root: u64,
    kind_id: Option<u32>,
    kind_name: Option<&str>,
    name_id: Option<u32>,
    name_str: Option<&str>,
) -> Option<(u64, u32)> {
    if root == 0 || mod_base == 0 { return None; }
    let a = dir_find(m, root, root, kind_id, kind_name)?;
    if a & 0x8000_0000 == 0 { return None; }
    let b = dir_find(m, root, root + (a & 0x7fff_ffff) as u64, name_id, name_str)?;
    if b & 0x8000_0000 == 0 { return None; }
    let c = dir_find(m, root, root + (b & 0x7fff_ffff) as u64, None, None)?;
    if c & 0x8000_0000 != 0 { return None; }
    let leaf = root + c as u64;
    let rva = m.u32(leaf) as u64;
    let len = m.u32(leaf + 4);
    if rva == 0 || len > MAX_IMAGE as u32 { return None; }
    let addr = mod_base.checked_add(rva)?;
    if !m.is_valid_range(addr, len as usize) { return None; }
    Some((addr, len))
}

/// Zwraca listę wszystkich identyfikatorów zasobów danego typu.
pub fn list_resources(m: &mut Mem, root: u64, kind: u32) -> Vec<u32> {
    if root == 0 { return Vec::new(); }
    let Some(a) = dir_find(m, root, root, Some(kind), None) else { return Vec::new(); };
    if a & 0x8000_0000 == 0 { return Vec::new(); }
    let dir = root + (a & 0x7fff_ffff) as u64;
    let n = (m.u16(dir + 12) as u64 + m.u16(dir + 14) as u64).min(4096);
    (0..n).filter_map(|k| {
        let name = m.u32(dir + 16 + 8 * k);
        (name & 0x8000_0000 == 0).then_some(name)
    }).collect()
}

/// Odczytuje napis z zasobu `RT_STRING` (blok `(id >> 4) + 1`, indeks `id & 0xf`).
pub fn load_string(m: &mut Mem, root: u64, id: u32) -> Option<String> {
    load_string_at(m, m.base, root, id)
}

pub fn load_string_at(m: &mut Mem, mod_base: u64, root: u64, id: u32) -> Option<String> {
    let block_id = (id >> 4) + 1;
    let index = (id & 0xf) as usize;
    let (addr, size) = resource_at(m, mod_base, root, RT_STRING, block_id)?;
    let end = addr + size as u64;
    let mut p = addr;
    for i in 0..16 {
        if p + 2 > end { return None; }
        let len = m.u16(p) as usize;
        p += 2;
        if p + (len as u64) * 2 > end { return None; }
        if i == index {
            let chars: Vec<u16> = (0..len).map(|k| m.u16(p + 2 * k as u64)).collect();
            return Some(String::from_utf16_lossy(&chars));
        }
        p += (len as u64) * 2;
    }
    None
}

fn read_wstr_bounded(m: &mut Mem, p: &mut u64, end: u64) -> String {
    let mut chars = Vec::new();
    while *p + 2 <= end && chars.len() < 1024 {
        let c = m.u16(*p);
        *p += 2;
        if c == 0 { break; }
        chars.push(c);
    }
    String::from_utf16_lossy(&chars)
}

fn parse_menu_items(m: &mut Mem, p: &mut u64, end: u64, ex: bool, depth: usize) -> Vec<MenuItem> {
    let mut items = Vec::new();
    if depth > 8 { return items; }
    while *p + 4 <= end && items.len() < 256 {
        if ex {
            *p = (*p + 3) & !3;
            if *p + 14 > end { break; }
            let _ftype = m.u32(*p);
            let fstate = m.u32(*p + 4);
            let id = m.u32(*p + 8);
            let b_res = m.u16(*p + 12);
            *p += 14;
            let text = read_wstr_bounded(m, p, end);
            let is_popup = b_res & 0x01 != 0;
            let is_last = b_res & 0x80 != 0;
            let is_separator = !is_popup && text.is_empty() && (_ftype & 0x800 != 0 || id == 0);
            let mut children = Vec::new();
            if is_popup {
                *p = (*p + 3) & !3;
                if *p + 4 <= end {
                    *p += 4; // dwHelpId
                    children = parse_menu_items(m, p, end, true, depth + 1);
                }
            }
            items.push(MenuItem {
                id,
                text,
                is_popup,
                is_separator,
                enabled: fstate & 0x03 == 0,
                checked: fstate & 0x08 != 0,
                children,
            });
            if is_last { break; }
        } else {
            let flags = m.u16(*p);
            *p += 2;
            let is_popup = flags & 0x10 != 0; // MF_POPUP
            let is_last = flags & 0x80 != 0;  // MF_END
            let id = if is_popup {
                0
            } else {
                if *p + 2 > end { break; }
                let v = m.u16(*p) as u32;
                *p += 2;
                v
            };
            let text = read_wstr_bounded(m, p, end);
            let is_separator = !is_popup && text.is_empty() && (flags & 0x0800 != 0 || id == 0);
            let children = if is_popup {
                parse_menu_items(m, p, end, false, depth + 1)
            } else {
                Vec::new()
            };
            items.push(MenuItem {
                id,
                text,
                is_popup,
                is_separator,
                enabled: flags & 0x03 == 0,
                checked: flags & 0x08 != 0,
                children,
            });
            if is_last { break; }
        }
    }
    items
}

/// Parsuje zasób `RT_MENU` (`MENUITEMTEMPLATE` i `MENUEX_TEMPLATE_HEADER`).
pub fn load_menu(m: &mut Mem, root: u64, id: u32) -> Option<Vec<MenuItem>> {
    load_menu_at(m, m.base, root, id)
}

pub fn load_menu_at(m: &mut Mem, mod_base: u64, root: u64, id: u32) -> Option<Vec<MenuItem>> {
    let (addr, size) = resource_at(m, mod_base, root, RT_MENU, id)?;
    if size < 4 { return None; }
    let end = addr + size as u64;
    let ver = m.u16(addr);
    let off = m.u16(addr + 2);
    if ver == 1 && off >= 4 {
        let mut p = addr + 4 + off as u64;
        Some(parse_menu_items(m, &mut p, end, true, 0))
    } else {
        let mut p = addr + 4 + off as u64;
        Some(parse_menu_items(m, &mut p, end, false, 0))
    }
}

/// Dekoduje tablicę DIB (`BITMAPINFOHEADER` + paleta + piksele) do RGBA8.
pub fn decode_dib(data: &[u8]) -> Option<BitmapData> {
    if data.len() < 40 { return None; }
    let hdr_size = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if hdr_size < 40 || hdr_size > data.len() { return None; }
    let w = i32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let h_raw = i32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let bpp = u16::from_le_bytes([data[14], data[15]]) as usize;
    let compression = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
    let clr_used = u32::from_le_bytes([data[32], data[33], data[34], data[35]]) as usize;
    if w <= 0 || w > 4096 || h_raw == 0 || h_raw.abs() > 4096 { return None; }
    let w = w as usize;
    let top_down = h_raw < 0;
    let h = h_raw.unsigned_abs() as usize;

    let pal_entries = if bpp <= 8 {
        if clr_used > 0 { clr_used.min(256) } else { 1usize << bpp }
    } else if compression == 3 && hdr_size == 40 {
        3
    } else {
        0
    };
    let pal_off = hdr_size;
    let bits_off = pal_off + pal_entries * 4;
    if bits_off > data.len() { return None; }
    let pal = &data[pal_off..bits_off];
    let bits = &data[bits_off..];
    let stride = ((w * bpp + 31) / 32) * 4;
    let mut pixels = vec![0u8; w * h * 4];

    for row in 0..h {
        let src_row = if top_down { row } else { h - 1 - row };
        let row_start = src_row * stride;
        if row_start >= bits.len() { continue; }
        let line = &bits[row_start..];
        for col in 0..w {
            let dst = (row * w + col) * 4;
            let (r, g, b, a) = match bpp {
                1 => {
                    let byte = *line.get(col / 8)? ;
                    let idx = ((byte >> (7 - (col % 8))) & 1) as usize;
                    let o = idx * 4;
                    (pal[o + 2], pal[o + 1], pal[o], 255)
                }
                4 => {
                    let byte = *line.get(col / 2)?;
                    let idx = if col % 2 == 0 { byte >> 4 } else { byte & 0xf } as usize;
                    let o = (idx.min(pal_entries.saturating_sub(1))) * 4;
                    (pal[o + 2], pal[o + 1], pal[o], 255)
                }
                8 => {
                    let idx = *line.get(col)? as usize;
                    let o = (idx.min(pal_entries.saturating_sub(1))) * 4;
                    (pal[o + 2], pal[o + 1], pal[o], 255)
                }
                16 => {
                    let o = col * 2;
                    let lo = *line.get(o)? as u16;
                    let hi = *line.get(o + 1)? as u16;
                    let v = lo | (hi << 8);
                    ((((v >> 10) & 31) * 255 / 31) as u8, (((v >> 5) & 31) * 255 / 31) as u8, ((v & 31) * 255 / 31) as u8, 255)
                }
                24 => {
                    let o = col * 3;
                    (*line.get(o + 2)?, *line.get(o + 1)?, *line.get(o)?, 255)
                }
                32 => {
                    let o = col * 4;
                    (*line.get(o + 2)?, *line.get(o + 1)?, *line.get(o)?, *line.get(o + 3).unwrap_or(&255))
                }
                _ => return None,
            };
            pixels[dst] = r;
            pixels[dst + 1] = g;
            pixels[dst + 2] = b;
            pixels[dst + 3] = a;
        }
    }
    Some(BitmapData { w: w as u32, h: h as u32, pixels })
}

/// Ładuje bitmapę `RT_BITMAP` z zasobów PE.
pub fn load_bitmap(m: &mut Mem, root: u64, id: u32) -> Option<BitmapData> {
    load_bitmap_at(m, m.base, root, id)
}

pub fn load_bitmap_at(m: &mut Mem, mod_base: u64, root: u64, id: u32) -> Option<BitmapData> {
    let (addr, size) = resource_at(m, mod_base, root, RT_BITMAP, id)?;
    let data = m.bytes(addr, size as usize).to_vec();
    decode_dib(&data)
}

/// Ładuje tabelę akceleratorów `RT_ACCELERATOR`.
pub fn load_accelerators(m: &mut Mem, root: u64, id: u32) -> Vec<Accel> {
    let Some((addr, size)) = resource(m, root, RT_ACCELERATOR, id) else { return Vec::new(); };
    let mut out = Vec::new();
    let mut p = addr;
    let end = addr + size as u64;
    while p + 8 <= end && out.len() < 512 {
        let virt = m.read(p, 1) as u8;
        let key = m.u16(p + 2);
        let cmd = m.u16(p + 4);
        out.push(Accel { virt: virt & 0x7f, key, cmd });
        if virt & 0x80 != 0 { break; }
        p += 8;
    }
    out
}

/// Zwraca adres pierwszego dopasowanego zasobu `RT_GROUP_ICON` -> `RT_ICON` (rozmiar/bpp).
pub fn load_icon_info(m: &mut Mem, root: u64, group_id: u32) -> Option<(u32, u32)> {
    let (addr, size) = resource(m, root, RT_GROUP_ICON, group_id)?;
    if size < 6 { return None; }
    let count = m.u16(addr + 4) as usize;
    if count == 0 || size < (6 + count * 14) as u32 { return None; }
    let mut best = (0u32, 0u32);
    for i in 0..count {
        let e = addr + 6 + (i * 14) as u64;
        let w = m.read(e, 1) as u32;
        let h = m.read(e + 1, 1) as u32;
        let icon_id = m.u16(e + 12) as u32;
        let size_score = if w == 0 { 256 } else { w.max(h) };
        if size_score >= best.0 {
            best = (size_score, icon_id);
        }
    }
    Some(best)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dekoduje_prosta_bitmape_24bpp() {
        let mut dib = vec![0u8; 40 + 4];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib[8..12].copy_from_slice(&1i32.to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&24u16.to_le_bytes());
        // BGR = (10, 20, 30) -> RGB = (30, 20, 10)
        dib[40] = 10;
        dib[41] = 20;
        dib[42] = 30;
        let bmp = decode_dib(&dib).unwrap();
        assert_eq!((bmp.w, bmp.h), (1, 1));
        assert_eq!(bmp.pixels, vec![30, 20, 10, 255]);
    }

    #[test]
    fn rozpoznaje_pe32_x86() {
        let mut pe = vec![0u8; 512];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes()); // x86 32-bit
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xe0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x010bu16.to_le_bytes()); // PE32
        pe[0xdc..0xde].copy_from_slice(&2u16.to_le_bytes()); // GUI
        let info = inspect(&pe).unwrap();
        assert_eq!(info.machine, 0x014c);
        assert_eq!(info.arch, "x86 32-bit");
        assert!(!info.is_pe32_plus);
        assert_eq!(info.subsystem, "GUI (Windows)");
    }

    #[test]
    fn zasob_z_relokowanego_modulu_uzywa_bazy_modulu() {
        let mut m = Mem::new_at(BASE32);
        let mod_base = BASE32 + 0x10_0000;
        let root = mod_base + 0x1000;
        // Poziom 1: typ RT_DIALOG (5) -> podkatalog +0x20
        m.w16(root + 14, 1);
        m.w32(root + 16, RT_DIALOG);
        m.w32(root + 20, 0x8000_0020);
        // Poziom 2: id 101 -> podkatalog +0x40
        m.w16(root + 0x20 + 14, 1);
        m.w32(root + 0x20 + 16, 101);
        m.w32(root + 0x20 + 20, 0x8000_0040);
        // Poziom 3: język 1033 -> liść +0x60
        m.w16(root + 0x40 + 14, 1);
        m.w32(root + 0x40 + 16, 1033);
        m.w32(root + 0x40 + 20, 0x60);
        // Liść: RVA 0x2000 (względem mod_base!), rozmiar 32
        m.w32(root + 0x60, 0x2000);
        m.w32(root + 0x64, 32);
        let (addr, len) = resource_at(&mut m, mod_base, root, RT_DIALOG, 101).unwrap();
        assert_eq!(addr, mod_base + 0x2000);
        assert_eq!(len, 32);
    }

    #[test]
    fn inspect_with_len_duzy_overlay() {
        let mut pe = vec![0u8; 512];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&0u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xe0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x010bu16.to_le_bytes());
        pe[0xdc..0xde].copy_from_slice(&2u16.to_le_bytes());
        let info = inspect_with_len(&pe, 200 << 20, b"NullsoftInst").unwrap();
        assert_eq!(info.overlay_bytes, 200 << 20);
        assert_eq!(info.installer_hint, Some("NSIS (instalator)"));
    }
}
