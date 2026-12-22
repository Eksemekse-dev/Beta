//! Reprezentacja okna programu (kontrolki, menu, widoki list, paski i bufor GDI32) niezależna od platformy.

use crate::mem::Mem;
use crate::pe::MenuItem;

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Static,
    Button,
    Checkbox,
    Radio,
    GroupBox,
    Edit,
    ListBox,
    ComboBox,
    ListView,
    Toolbar,
    StatusBar,
    Progress,
    TreeView,
    Tab,
    Other,
}

#[derive(Clone, Debug, Default)]
pub struct ToolbarBtn {
    pub id: u32,
    pub text: String,
    pub enabled: bool,
    pub is_separator: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ListItem {
    pub index: u32,
    pub cols: Vec<String>,
    pub is_dir: bool,
    pub selected: bool,
    pub lparam: u64,
}

#[derive(Clone, Debug)]
pub struct Control {
    pub id: u32,
    pub kind: Kind,
    pub text: String,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub enabled: bool,
    pub visible: bool,
    pub checked: bool,
    pub multiline: bool,
    pub readonly: bool,
    pub progress: (u32, u32, u32), // min, max, pos
    pub selected_index: i32,
    pub list_columns: Vec<String>,
    pub list_items: Vec<ListItem>,
    pub toolbar_buttons: Vec<ToolbarBtn>,
    pub status_parts: Vec<String>,
}

impl Default for Control {
    fn default() -> Self {
        Control {
            id: 0,
            kind: Kind::Other,
            text: String::new(),
            x: 0,
            y: 0,
            w: 0,
            h: 0,
            enabled: true,
            visible: true,
            checked: false,
            multiline: false,
            readonly: false,
            progress: (0, 100, 0),
            selected_index: -1,
            list_columns: Vec::new(),
            list_items: Vec::new(),
            toolbar_buttons: Vec::new(),
            status_parts: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Dialog {
    pub title: String,
    pub w: i32,
    pub h: i32,
    /// `true` dla współrzędnych w pikselach (okna z `CreateWindowExW`), `false` dla jednostek dialogowych (DLU).
    pub is_pixels: bool,
    /// Czy okno posiada wyrenderowaną klatkę w buforze GDI32 (`winlite_framebuffer`).
    pub has_gdi: bool,
    pub gdi_w: u32,
    pub gdi_h: u32,
    pub style: u32,
    pub menu: Vec<MenuItem>,
    pub controls: Vec<Control>,
}

fn sz_or_ord(m: &mut Mem, p: &mut u64) -> (Option<u16>, String) {
    let Some(first) = m.try_u16(*p) else { return (None, String::new()); };
    if first == 0xffff {
        let ord = m.try_u16(*p + 2).unwrap_or(0);
        *p += 4;
        return (Some(ord), String::new());
    }
    let mut chars = Vec::new();
    let mut cur = *p;
    while chars.len() < 1024 {
        let Some(c) = m.try_u16(cur) else { break; };
        cur += 2;
        if c == 0 { break; }
        chars.push(c);
    }
    *p = cur;
    (None, String::from_utf16_lossy(&chars))
}

pub fn classify_window(class_ord: Option<u16>, class_name: &str, style: u32) -> Kind {
    let low = class_name.to_ascii_lowercase();
    match (class_ord, low.as_str()) {
        (Some(0x80), _) | (_, "button") => match style & 0x0f {
            0x02 | 0x03 | 0x05 | 0x06 => Kind::Checkbox,
            0x04 | 0x09 => Kind::Radio,
            0x07 => Kind::GroupBox,
            _ => Kind::Button,
        },
        (Some(0x81), _) | (_, "edit") | (_, "richedit") | (_, "richedit20w") | (_, "richedit50w") => Kind::Edit,
        (Some(0x82), _) | (_, "static") => Kind::Static,
        (Some(0x83), _) | (_, "listbox") => Kind::ListBox,
        (Some(0x85), _) | (_, "combobox") | (_, "comboboxex32") => Kind::ComboBox,
        (_, "syslistview32") => Kind::ListView,
        (_, "toolbarwindow32") => Kind::Toolbar,
        (_, "msctls_statusbar32") => Kind::StatusBar,
        (_, "msctls_progress32") => Kind::Progress,
        (_, "systreeview32") => Kind::TreeView,
        (_, "systabcontrol32") => Kind::Tab,
        _ => Kind::Other,
    }
}

/// Parsuje DLGTEMPLATE / DLGTEMPLATEEX z realnego zasobu PE.
pub fn parse_dialog(m: &mut Mem, start: u64) -> Dialog {
    if !m.is_valid_range(start, 18) {
        return Dialog { w: 220, h: 100, ..Default::default() };
    }
    let ex = m.try_u16(start) == Some(1) && m.try_u16(start + 2) == Some(0xffff);
    let hdr_len = if ex { 26 } else { 18 };
    if !m.is_valid_range(start, hdr_len) {
        return Dialog { w: 220, h: 100, ..Default::default() };
    }
    let (style, mut p) = if ex {
        (m.try_u32(start + 12).unwrap_or(0), start + 16)
    } else {
        (m.try_u32(start).unwrap_or(0), start + 8)
    };
    let count = m.try_u16(p).unwrap_or(0).min(256);
    let raw_w = m.try_u16(p + 6).unwrap_or(200) as i16 as i32;
    let raw_h = m.try_u16(p + 8).unwrap_or(100) as i16 as i32;
    let mut d = Dialog {
        w: raw_w,
        h: raw_h,
        style,
        ..Default::default()
    };
    p += 10;
    sz_or_ord(m, &mut p); // menu
    sz_or_ord(m, &mut p); // klasa
    d.title = sz_or_ord(m, &mut p).1;
    if style & 0x40 != 0 {
        p += if ex { 6 } else { 2 };
        sz_or_ord(m, &mut p); // font
    }
    for _ in 0..count {
        p = (p + 3) & !3;
        let item_min = if ex { 24 } else { 18 };
        if !m.is_valid_range(p, item_min) { break; }
        let (c_style, id) = if ex {
            p += 8; // helpID, exStyle
            let c_style = m.try_u32(p).unwrap_or(0);
            p += 4;
            (c_style, m.try_u32(p + 8).unwrap_or(0))
        } else {
            let c_style = m.try_u32(p).unwrap_or(0);
            p += 8; // style, dwExtendedStyle
            (c_style, m.try_u16(p + 8).unwrap_or(0) as u32)
        };
        let [x, y, w, h] = [0, 2, 4, 6].map(|o| m.try_u16(p + o).unwrap_or(0) as i16 as i32);
        p += if ex { 12 } else { 10 };
        let (class, name) = sz_or_ord(m, &mut p);
        let text = sz_or_ord(m, &mut p).1;
        let Some(extra) = m.try_u16(p).map(|v| v as u64) else { break; };
        p += 2 + extra.min(4096);
        let kind = classify_window(class, &name, c_style);
        let multiline = kind == Kind::Edit && (c_style & 0x0004 != 0);
        let readonly = kind == Kind::Edit && (c_style & 0x0800 != 0);
        d.controls.push(Control {
            id,
            kind,
            text,
            x: x.clamp(-64, 1200),
            y: y.clamp(-64, 900),
            w: w.clamp(0, 1200),
            h: h.clamp(0, 900),
            enabled: c_style & 0x0800_0000 == 0,
            visible: c_style & 0x1000_0000 != 0,
            multiline,
            readonly,
            ..Default::default()
        });
    }
    if d.w <= 0 || d.h <= 0 || d.w > 1200 || d.h > 900 {
        let max_r = d.controls.iter().filter(|c| c.visible).map(|c| c.x + c.w).max().unwrap_or(200);
        let max_b = d.controls.iter().filter(|c| c.visible).map(|c| c.y + c.h.min(60)).max().unwrap_or(90);
        d.w = if d.w <= 0 || d.w > 1200 { (max_r + 8).clamp(160, 600) } else { d.w };
        d.h = if d.h <= 0 || d.h > 900 { (max_b + 8).clamp(60, 480) } else { d.h };
    }
    d
}
