//! Loader plików PE32+ ARM64 i odczyt zasobów.

use crate::mem::{Mem, BASE};

pub const IMPORT_BASE: u64 = 0xffff_0000_0000_0000;
const MAX_IMAGE: usize = 16 << 20;

pub struct Image {
    pub entry: u64,
    pub size: u64,
    /// (dll, funkcja); indeks odpowiada adresowi `IMPORT_BASE + 4 * indeks`.
    pub imports: Vec<(String, String)>,
    pub resources: u64,
}

fn le16(d: &[u8], o: usize) -> Result<u16, String> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or_else(|| "plik PE ucięty".into())
}
fn le32(d: &[u8], o: usize) -> Result<u32, String> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok_or_else(|| "plik PE ucięty".into())
}

fn cstr(m: &mut Mem, mut a: u64) -> String {
    let mut s = String::new();
    while s.len() < 256 {
        let c = m.read(a, 1) as u8;
        if c == 0 { break; }
        s.push(c as char);
        a += 1;
    }
    s
}

pub fn load(file: &[u8], m: &mut Mem) -> Result<Image, String> {
    if file.get(..2) != Some(b"MZ") { return Err("to nie jest plik .exe".into()); }
    let pe = le32(file, 0x3c)? as usize;
    if le32(file, pe)? != 0x4550 { return Err("brak nagłówka PE".into()); }
    let machine = le16(file, pe + 4)?;
    if machine != 0xaa64 {
        return Err(format!("obsługiwane są tylko programy ARM64 (ten ma typ {machine:#06x})"));
    }
    let nsec = le16(file, pe + 6)? as usize;
    let opt = pe + 24;
    let sec = opt + le16(file, pe + 20)? as usize;
    if le16(file, opt)? != 0x20b { return Err("to nie jest PE32+".into()); }
    let size = le32(file, opt + 56)? as usize;
    let headers = le32(file, opt + 60)? as usize;
    if size > MAX_IMAGE || headers > size { return Err("obraz programu jest za duży".into()); }
    m.write_bytes(BASE, &file[..headers.min(file.len())]);
    for s in 0..nsec {
        let h = sec + 40 * s;
        let va = le32(file, h + 12)? as usize;
        let raw_size = le32(file, h + 16)? as usize;
        let raw = le32(file, h + 20)? as usize;
        let data = file.get(raw..raw.saturating_add(raw_size)).ok_or("sekcja poza plikiem")?;
        if va.saturating_add(raw_size) > MAX_IMAGE { return Err("sekcja poza obrazem".into()); }
        m.write_bytes(BASE + va as u64, data);
    }
    // ImageBase = BASE nie wymaga relokacji; inny adres wymaga.
    let image_base = le32(file, opt + 24)? as u64 | ((le32(file, opt + 28)? as u64) << 32);
    let dir = |n: usize| -> Result<(u64, u64), String> {
        Ok((le32(file, opt + 112 + 8 * n)? as u64, le32(file, opt + 116 + 8 * n)? as u64))
    };
    if image_base != BASE {
        let (rva, len) = dir(5)?;
        if len == 0 { return Err("program bez relokacji pod nietypowym adresem".into()); }
        let delta = BASE.wrapping_sub(image_base);
        let mut off = 0;
        while off + 8 <= len {
            let page = m.u32(BASE + rva + off) as u64;
            let block = m.u32(BASE + rva + off + 4) as u64;
            if block < 8 { break; }
            for k in 0..(block - 8) / 2 {
                let e = m.u16(BASE + rva + off + 8 + 2 * k);
                if e >> 12 == 10 {
                    let a = BASE + page + (e & 0xfff) as u64;
                    let v = m.u64(a);
                    m.w64(a, v.wrapping_add(delta));
                }
            }
            off += block;
        }
    }
    let mut imports = Vec::new();
    let (rva, len) = dir(1)?;
    let mut d = BASE + rva;
    while len != 0 {
        let (lookup, name, iat) = (m.u32(d) as u64, m.u32(d + 12) as u64, m.u32(d + 16) as u64);
        if name == 0 || imports.len() > 4096 { break; }
        let dll = cstr(m, BASE + name).to_ascii_lowercase();
        let table = if lookup != 0 { lookup } else { iat };
        for k in 0..4096u64 {
            let t = m.u64(BASE + table + 8 * k);
            if t == 0 { break; }
            let f = if t >> 63 == 1 { format!("#{}", t & 0xffff) } else { cstr(m, BASE + (t & 0x7fff_ffff) + 2) };
            m.w64(BASE + iat + 8 * k, IMPORT_BASE + 4 * imports.len() as u64);
            imports.push((dll.clone(), f));
        }
        d += 20;
    }
    let (res, _) = dir(2)?;
    if m.fault.is_some() { return Err("uszkodzony plik PE".into()); }
    Ok(Image {
        entry: BASE + le32(file, opt + 16)? as u64,
        size: size as u64,
        imports,
        resources: if res == 0 { 0 } else { BASE + res },
    })
}

/// Szuka zasobu (typ, id) i zwraca (adres, rozmiar).
pub fn resource(m: &mut Mem, root: u64, kind: u32, id: u32) -> Option<(u64, u32)> {
    if root == 0 { return None; }
    let find = |m: &mut Mem, dir: u64, want: Option<u32>| -> Option<u32> {
        let n = m.u16(dir + 12) as u64 + m.u16(dir + 14) as u64;
        (0..n.min(4096)).find_map(|k| {
            let e = dir + 16 + 8 * k;
            let name = m.u32(e);
            want.map_or(true, |w| w == name).then(|| m.u32(e + 4))
        })
    };
    let a = find(m, root, Some(kind))?;
    let b = find(m, root + (a & 0x7fff_ffff) as u64, Some(id))?;
    let c = find(m, root + (b & 0x7fff_ffff) as u64, None)?;
    let leaf = root + c as u64;
    Some((BASE + m.u32(leaf) as u64, m.u32(leaf + 4)))
}
