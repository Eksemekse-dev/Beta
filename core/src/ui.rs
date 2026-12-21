//! Okno dialogowe programu w postaci niezależnej od platformy.

use crate::mem::Mem;

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Static,
    Button,
    Edit,
    Other,
}

#[derive(Clone, Debug)]
pub struct Control {
    pub id: u32,
    pub kind: Kind,
    pub text: String,
    pub x: i16,
    pub y: i16,
    pub w: i16,
    pub h: i16,
    pub enabled: bool,
    pub visible: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Dialog {
    pub title: String,
    pub w: i16,
    pub h: i16,
    pub controls: Vec<Control>,
}

fn sz_or_ord(m: &mut Mem, p: &mut u64) -> (Option<u16>, String) {
    let first = m.u16(*p);
    if first == 0xffff {
        let ord = m.u16(*p + 2);
        *p += 4;
        return (Some(ord), String::new());
    }
    let s = m.wstr(*p);
    *p += 2 * (s.encode_utf16().count() as u64 + 1);
    (None, s)
}

/// Parsuje DLGTEMPLATE / DLGTEMPLATEEX.
pub fn parse_dialog(m: &mut Mem, start: u64) -> Dialog {
    let ex = m.u16(start) == 1 && m.u16(start + 2) == 0xffff;
    let (style, mut p) = if ex { (m.u32(start + 12), start + 16) } else { (m.u32(start), start + 8) };
    let count = m.u16(p).min(256);
    let mut d = Dialog { w: m.u16(p + 6) as i16, h: m.u16(p + 8) as i16, ..Default::default() };
    p += 10;
    sz_or_ord(m, &mut p);
    sz_or_ord(m, &mut p);
    d.title = sz_or_ord(m, &mut p).1;
    if style & 0x40 != 0 {
        p += if ex { 6 } else { 2 };
        sz_or_ord(m, &mut p);
    }
    for _ in 0..count {
        p = (p + 3) & !3;
        let (style, id) = if ex {
            p += 8;
            let style = m.u32(p);
            p += 4;
            (style, m.u32(p + 8))
        } else {
            let style = m.u32(p);
            p += 8;
            (style, m.u16(p + 8) as u32)
        };
        let [x, y, w, h] = [0, 2, 4, 6].map(|o| m.u16(p + o) as i16);
        p += if ex { 12 } else { 10 };
        let (class, name) = sz_or_ord(m, &mut p);
        let text = sz_or_ord(m, &mut p).1;
        let extra = m.u16(p) as u64;
        p += 2 + extra;
        let kind = match (class, name.to_ascii_lowercase().as_str()) {
            (Some(0x80), _) | (_, "button") => Kind::Button,
            (Some(0x81), _) | (_, "edit") => Kind::Edit,
            (Some(0x82), _) | (_, "static") => Kind::Static,
            _ => Kind::Other,
        };
        d.controls.push(Control {
            id, kind, text, x, y, w, h,
            enabled: style & 0x0800_0000 == 0,
            visible: style & 0x1000_0000 != 0,
        });
    }
    d
}
