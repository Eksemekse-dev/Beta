//! Menedżer okien Win32 (user32): klasy okien, hierarchia HWND, menu, kontrolki standardowe i ComCtl32, schowek i timery.

use std::collections::HashMap;

use crate::gdi32::{self, Framebuffer};
use crate::pe::MenuItem;
use crate::ui::{self, Control, Dialog, Kind, ListItem, ToolbarBtn};

pub const HWND_BASE: u64 = 0x1_0000;
pub const HMENU_BASE: u64 = 0x4000_0000;
pub const HIMGLIST_BASE: u64 = 0x5000_0000;
pub const DEF_CONTROL_WNDPROC: u64 = 0x7100_0001;

// GWL / GWLP indices
pub const GWL_WNDPROC: i32 = -4;
pub const GWL_HINSTANCE: i32 = -6;
pub const GWL_HWNDPARENT: i32 = -8;
pub const GWL_ID: i32 = -12;
pub const GWL_STYLE: i32 = -16;
pub const GWL_EXSTYLE: i32 = -20;
pub const GWL_USERDATA: i32 = -21;

// Window styles
pub const WS_VISIBLE: u32 = 0x1000_0000;
pub const WS_DISABLED: u32 = 0x0800_0000;
pub const WS_CHILD: u32 = 0x4000_0000;

#[derive(Clone, Debug)]
pub struct WndClass {
    pub name: String,
    pub style: u32,
    pub wndproc: u64,
    pub cb_cls_extra: u32,
    pub cb_wnd_extra: u32,
    pub hinstance: u64,
    pub hicon: u64,
    pub hcursor: u64,
    pub hbrush: u64,
    pub menu_id: u32,
    pub menu_name: String,
}

#[derive(Clone, Debug)]
pub struct Window {
    pub hwnd: u64,
    pub class: String,
    pub title: String,
    pub parent: u64,
    pub children: Vec<u64>,
    pub id: u32,
    pub menu: u64,
    pub style: u32,
    pub ex_style: u32,
    pub wndproc: u64,
    pub userdata: u64,
    pub hinstance: u64,
    pub hbrush: u64,
    pub hfont: u64,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub enabled: bool,
    pub visible: bool,
    pub checked: bool,
    pub maximized: bool,
    pub is_dialog: bool,
    pub owner_dialog: u64,
    pub dlg_proc: u64,
    pub dlg_result: Option<u64>,
    pub props: HashMap<String, u64>,
    pub kind: Kind,
    pub multiline: bool,
    pub readonly: bool,
    pub needs_paint: bool,
    pub fb: Option<Framebuffer>,
    pub extra: Vec<u8>,
    pub progress: (u32, u32, u32),
    pub selected_index: i32,
    pub list_columns: Vec<(String, i32)>,
    pub list_items: Vec<ListItem>,
    pub toolbar_buttons: Vec<ToolbarBtn>,
    pub toolbar_strings: Vec<String>,
    pub status_parts: Vec<String>,
    pub image_lists: [u64; 3],
}

impl Window {
    pub fn client_size(&self) -> (i32, i32) {
        let mut w = self.w.max(1);
        let mut h = self.h.max(1);
        if self.parent == 0 && !self.is_dialog {
            if self.style & 0x00C0_0000 != 0 {
                // WS_CAPTION
                h = (h - 24).max(1);
            }
            if self.menu != 0 {
                h = (h - 20).max(1);
            }
            if self.style & 0x0004_0000 != 0 {
                // WS_THICKFRAME
                w = (w - 8).max(1);
                h = (h - 8).max(1);
            }
        }
        (w, h)
    }

    pub fn ensure_fb(&mut self, bg_colorref: u32) -> &mut Framebuffer {
        let (cw, ch) = if self.parent == 0 {
            self.client_size()
        } else {
            (self.w.max(1), self.h.max(1))
        };
        let fb = self.fb.get_or_insert_with(|| Framebuffer::new(cw as u32, ch as u32, bg_colorref));
        fb.resize(cw as u32, ch as u32, bg_colorref);
        fb
    }
}

#[derive(Clone, Debug, Default)]
pub struct Menu {
    pub handle: u64,
    pub items: Vec<MenuItem>,
}

#[derive(Clone, Debug)]
pub struct Timer {
    pub hwnd: u64,
    pub id: u64,
    pub elapse_ms: u32,
    pub proc_addr: u64,
}

#[derive(Clone, Debug, Default)]
pub struct ImageList {
    pub w: i32,
    pub h: i32,
    pub count: u32,
}

pub struct UserState {
    pub classes: HashMap<String, WndClass>,
    pub windows: HashMap<u64, Window>,
    pub top_windows: Vec<u64>,
    pub menus: HashMap<u64, Menu>,
    pub timers: HashMap<(u64, u64), Timer>,
    pub image_lists: HashMap<u64, ImageList>,
    pub focus: u64,
    pub capture: u64,
    pub active_window: u64,
    pub clipboard_text: String,
    pub clipboard_formats: HashMap<String, u32>,
    next_hwnd: u64,
    next_menu: u64,
    next_imglist: u64,
    next_clip_fmt: u32,
    pub next_atom: u16,
}

impl Default for UserState {
    fn default() -> Self {
        let mut s = UserState {
            classes: HashMap::new(),
            windows: HashMap::new(),
            top_windows: Vec::new(),
            menus: HashMap::new(),
            timers: HashMap::new(),
            image_lists: HashMap::new(),
            focus: 0,
            capture: 0,
            active_window: 0,
            clipboard_text: String::new(),
            clipboard_formats: HashMap::new(),
            next_hwnd: HWND_BASE,
            next_menu: HMENU_BASE,
            next_imglist: HIMGLIST_BASE,
            next_clip_fmt: 0xC000,
            next_atom: 0xC001,
        };
        // Pre-rejestracja standardowych klas Win32 i ComCtl32
        for cls in [
            "button", "edit", "static", "listbox", "combobox", "comboboxex32",
            "scrollbar", "syslistview32", "toolbarwindow32", "msctls_statusbar32",
            "msctls_progress32", "systreeview32", "systabcontrol32",
            "richedit", "richedit20w", "richedit50w", "#32770", "tooltips_class32",
            "sysheader32", "msctls_trackbar32", "msctls_updown32",
        ] {
            s.classes.insert(
                cls.into(),
                WndClass {
                    name: cls.into(),
                    style: 0,
                    wndproc: 0,
                    cb_cls_extra: 0,
                    cb_wnd_extra: 0,
                    hinstance: 0,
                    hicon: 0,
                    hcursor: 0,
                    hbrush: 16, // COLOR_BTNFACE + 1
                    menu_id: 0,
                    menu_name: String::new(),
                },
            );
        }
        s
    }
}

impl UserState {
    pub fn register_class(&mut self, cls: WndClass) -> u64 {
        let key = cls.name.to_ascii_lowercase();
        self.classes.insert(key, cls);
        let atom = self.next_atom;
        self.next_atom = self.next_atom.wrapping_add(1).max(0xC001);
        atom as u64
    }

    pub fn get_class(&self, name: &str) -> Option<&WndClass> {
        self.classes.get(&name.to_ascii_lowercase())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_window(
        &mut self,
        ex_style: u32,
        class_name: &str,
        title: &str,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: u64,
        menu_or_id: u64,
        hinstance: u64,
        is_dialog: bool,
        dlg_proc: u64,
    ) -> u64 {
        self.next_hwnd += 4;
        let hwnd = self.next_hwnd;
        let cls = self.get_class(class_name).cloned();
        let wndproc = if dlg_proc != 0 {
            dlg_proc
        } else {
            cls.as_ref().map_or(0, |c| c.wndproc)
        };
        let hbrush = cls.as_ref().map_or(6, |c| if c.hbrush != 0 { c.hbrush } else { 6 });
        let cb_extra = cls.as_ref().map_or(0, |c| c.cb_wnd_extra) as usize;
        let is_child = parent != 0 && (style & WS_CHILD != 0 || is_dialog);
        let (id, menu) = if is_child {
            (menu_or_id as u32, 0)
        } else {
            (0, menu_or_id)
        };

        // CW_USEDEFAULT = 0x8000_0000
        let cw_default = 0x8000_0000u32 as i32;
        let x = if x == cw_default { 40 } else { x };
        let y = if y == cw_default { 40 } else { y };
        let w = if w == cw_default || (parent == 0 && w <= 0) { 640 } else { w };
        let h = if h == cw_default || (parent == 0 && h <= 0) { 440 } else { h };

        let kind = ui::classify_window(None, class_name, style);
        let multiline = kind == Kind::Edit && (style & 0x0004 != 0);
        let readonly = kind == Kind::Edit && (style & 0x0800 != 0);

        let win = Window {
            hwnd,
            class: class_name.to_string(),
            title: title.to_string(),
            parent,
            children: Vec::new(),
            id,
            menu,
            style,
            ex_style,
            wndproc,
            userdata: 0,
            hinstance,
            hbrush,
            hfont: gdi32::STOCK_BASE + 17,
            x,
            y,
            w,
            h,
            enabled: style & WS_DISABLED == 0,
            visible: style & WS_VISIBLE != 0,
            checked: false,
            maximized: style & 0x0100_0000 != 0,
            is_dialog,
            owner_dialog: 0,
            dlg_proc,
            dlg_result: None,
            props: HashMap::new(),
            kind,
            multiline,
            readonly,
            needs_paint: true,
            fb: None,
            extra: vec![0; cb_extra.max(if is_dialog { 32 } else { 0 }).min(256)],
            progress: (0, 100, 0),
            selected_index: -1,
            list_columns: Vec::new(),
            list_items: Vec::new(),
            toolbar_buttons: Vec::new(),
            toolbar_strings: Vec::new(),
            status_parts: Vec::new(),
            image_lists: [0; 3],
        };
        self.windows.insert(hwnd, win);
        if parent != 0 {
            if let Some(p) = self.windows.get_mut(&parent) {
                p.children.push(hwnd);
            }
        } else {
            self.top_windows.push(hwnd);
            self.active_window = hwnd;
        }
        hwnd
    }

    pub fn destroy_window(&mut self, hwnd: u64) {
        let Some(w) = self.windows.remove(&hwnd) else { return };
        for ch in w.children {
            self.destroy_window(ch);
        }
        if w.parent != 0 {
            if let Some(p) = self.windows.get_mut(&w.parent) {
                p.children.retain(|&c| c != hwnd);
            }
        }
        self.top_windows.retain(|&t| t != hwnd);
        self.timers.retain(|&(h, _), _| h != hwnd);
        if self.active_window == hwnd {
            self.active_window = self.top_windows.last().copied().unwrap_or(0);
        }
        if self.focus == hwnd { self.focus = 0; }
        if self.capture == hwnd { self.capture = 0; }
    }

    pub fn create_dialog_from_template(&mut self, dlg: &Dialog, parent: u64, dlg_proc: u64) -> u64 {
        let is_child_page = parent != 0 && (dlg.style & WS_CHILD != 0) && self.windows.contains_key(&parent);
        let style = if is_child_page {
            WS_CHILD | (if dlg.style & WS_VISIBLE != 0 { WS_VISIBLE } else { 0 })
        } else {
            WS_VISIBLE | 0x00C0_0000
        };
        let (x, y) = if is_child_page { (0, 0) } else { (40, 40) };
        let hwnd = self.create_window(
            0,
            "#32770",
            &dlg.title,
            style,
            x,
            y,
            dlg.w.max(1),
            dlg.h.max(1),
            if is_child_page { parent } else { 0 },
            0,
            0,
            true,
            dlg_proc,
        );
        if !is_child_page {
            if let Some(w) = self.windows.get_mut(&hwnd) {
                w.owner_dialog = parent;
            }
        }
        for c in &dlg.controls {
            let class_name = match c.kind {
                Kind::Button | Kind::Checkbox | Kind::Radio | Kind::GroupBox => "BUTTON",
                Kind::Edit => "EDIT",
                Kind::Static => "STATIC",
                Kind::ListBox => "LISTBOX",
                Kind::ComboBox => "COMBOBOX",
                Kind::ListView => "SysListView32",
                Kind::Toolbar => "ToolbarWindow32",
                Kind::StatusBar => "msctls_statusbar32",
                Kind::Progress => "msctls_progress32",
                Kind::TreeView => "SysTreeView32",
                Kind::Tab => "SysTabControl32",
                Kind::Other => "STATIC",
            };
            let mut style = WS_CHILD;
            if c.visible { style |= WS_VISIBLE; }
            if !c.enabled { style |= WS_DISABLED; }
            match c.kind {
                Kind::Checkbox => style |= 0x03,
                Kind::Radio => style |= 0x09,
                Kind::GroupBox => style |= 0x07,
                Kind::Edit => {
                    if c.multiline { style |= 0x04; }
                    if c.readonly { style |= 0x0800; }
                }
                _ => {}
            }
            self.create_window(0, class_name, &c.text, style, c.x, c.y, c.w, c.h, hwnd, c.id as u64, 0, false, 0);
        }
        hwnd
    }

    pub fn active_top(&self) -> Option<u64> {
        if self.active_window != 0 && self.windows.contains_key(&self.active_window) {
            return Some(self.active_window);
        }
        self.top_windows.iter().rev().copied().find(|h| self.windows.contains_key(h))
    }

    pub fn find_child_by_id(&self, parent: u64, id: u32) -> Option<u64> {
        let p = self.windows.get(&parent)?;
        for &ch in &p.children {
            if let Some(w) = self.windows.get(&ch) {
                if w.id == id { return Some(ch); }
            }
            if let Some(deep) = self.find_child_by_id(ch, id) {
                return Some(deep);
            }
        }
        None
    }

    pub fn add_menu(&mut self, items: Vec<MenuItem>) -> u64 {
        self.next_menu += 4;
        let h = self.next_menu;
        self.menus.insert(h, Menu { handle: h, items });
        h
    }

    pub fn get_sub_menu(&mut self, hmenu: u64, pos: usize) -> u64 {
        let children = self.menus.get(&hmenu)
            .and_then(|m| m.items.get(pos))
            .filter(|i| i.is_popup)
            .map(|i| i.children.clone());
        match children {
            Some(c) => self.add_menu(c),
            None => 0,
        }
    }

    pub fn create_image_list(&mut self, w: i32, h: i32) -> u64 {
        self.next_imglist += 4;
        let id = self.next_imglist;
        self.image_lists.insert(id, ImageList { w, h, count: 0 });
        id
    }

    pub fn register_clipboard_format(&mut self, name: &str) -> u32 {
        let key = name.to_ascii_lowercase();
        if let Some(&id) = self.clipboard_formats.get(&key) {
            return id;
        }
        let id = self.next_clip_fmt;
        self.next_clip_fmt += 1;
        self.clipboard_formats.insert(key, id);
        id
    }

    /// Tworzy aktualny zrzut `ui::Dialog` z prawdziwej hierarchii okien Win32 (bez zgadywania układu!).
    pub fn snapshot(&self, hwnd: u64) -> Option<Dialog> {
        let top = self.windows.get(&hwnd)?;
        let (has_gdi, gdi_w, gdi_h) = match &top.fb {
            Some(fb) if fb.dirty => (true, fb.w, fb.h),
            _ => (false, 0, 0),
        };
        let menu = self.menus.get(&top.menu).map(|m| m.items.clone()).unwrap_or_default();
        let mut controls = Vec::new();
        self.collect_controls(hwnd, 0, 0, top.visible, top.enabled, &mut controls, 0);
        Some(Dialog {
            title: top.title.clone(),
            style: top.style,
            w: if top.is_dialog { top.w.clamp(80, 1200) } else { top.w.max(1) },
            h: if top.is_dialog { top.h.clamp(40, 900) } else { top.h.max(1) },
            is_pixels: !top.is_dialog,
            has_gdi,
            gdi_w,
            gdi_h,
            menu,
            controls,
        })
    }

    fn collect_controls(&self, parent: u64, ox: i32, oy: i32, parent_vis: bool, parent_en: bool, out: &mut Vec<Control>, depth: usize) {
        if depth > 6 { return; }
        let Some(p) = self.windows.get(&parent) else { return };
        for &ch in &p.children {
            let Some(w) = self.windows.get(&ch) else { continue };
            let abs_x = ox + w.x;
            let abs_y = oy + w.y;
            let vis = parent_vis && w.visible;
            let en = parent_en && w.enabled;
            if w.is_dialog {
                if !w.children.is_empty() {
                    self.collect_controls(ch, abs_x, abs_y, vis, en, out, depth + 1);
                }
                continue;
            }
            let list_columns = w.list_columns.iter().map(|c| c.0.clone()).collect();
            out.push(Control {
                id: w.id,
                kind: w.kind.clone(),
                text: w.title.clone(),
                x: abs_x,
                y: abs_y,
                w: w.w,
                h: w.h,
                enabled: en,
                visible: vis,
                checked: w.checked,
                multiline: w.multiline,
                readonly: w.readonly,
                progress: w.progress,
                selected_index: w.selected_index,
                list_columns,
                list_items: w.list_items.clone(),
                toolbar_buttons: w.toolbar_buttons.clone(),
                status_parts: w.status_parts.clone(),
            });
            if !w.children.is_empty() {
                self.collect_controls(ch, abs_x, abs_y, vis, en, out, depth + 1);
            }
        }
    }

    /// Zwraca bufor klatki GDI32 dla aktywnego okna (jeśli program wykonał rysowanie GDI).
    pub fn active_framebuffer(&self) -> Option<&Framebuffer> {
        let hwnd = self.active_top()?;
        let win = self.windows.get(&hwnd)?;
        win.fb.as_ref().filter(|fb| fb.dirty)
    }

    pub fn set_prop(&mut self, hwnd: u64, name: &str, val: u64) -> bool {
        let Some(w) = self.windows.get_mut(&hwnd) else { return false };
        w.props.insert(name.to_ascii_lowercase(), val);
        true
    }

    pub fn get_prop(&self, hwnd: u64, name: &str) -> u64 {
        self.windows.get(&hwnd)
            .and_then(|w| w.props.get(&name.to_ascii_lowercase()).copied())
            .unwrap_or(0)
    }

    pub fn remove_prop(&mut self, hwnd: u64, name: &str) -> u64 {
        self.windows.get_mut(&hwnd)
            .and_then(|w| w.props.remove(&name.to_ascii_lowercase()))
            .unwrap_or(0)
    }

    pub fn get_window_long(&self, hwnd: u64, index: i32) -> u64 {
        self.get_window_long_ex(hwnd, index, true)
    }

    pub fn get_window_long_ex(&self, hwnd: u64, index: i32, is_64: bool) -> u64 {
        let Some(w) = self.windows.get(&hwnd) else { return 0 };
        let dlgproc_idx = if is_64 { 8 } else { 4 };
        match index {
            GWL_WNDPROC => if w.wndproc != 0 { w.wndproc } else { DEF_CONTROL_WNDPROC },
            GWL_HINSTANCE => w.hinstance,
            GWL_HWNDPARENT => if w.parent != 0 { w.parent } else { w.owner_dialog },
            GWL_ID => w.id as u64,
            GWL_STYLE => w.style as u64,
            GWL_EXSTYLE => w.ex_style as u64,
            GWL_USERDATA => w.userdata,
            i if w.is_dialog && i == dlgproc_idx => w.dlg_proc,
            i if i >= 0 => {
                let sz = if is_64 { 8 } else { 4 };
                let off = i as usize;
                if off + sz <= w.extra.len() {
                    if is_64 {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(&w.extra[off..off + 8]);
                        u64::from_le_bytes(b)
                    } else {
                        let mut b = [0u8; 4];
                        b.copy_from_slice(&w.extra[off..off + 4]);
                        u32::from_le_bytes(b) as u64
                    }
                } else { 0 }
            }
            _ => 0,
        }
    }

    pub fn set_window_long(&mut self, hwnd: u64, index: i32, val: u64) -> u64 {
        self.set_window_long_ex(hwnd, index, val, true)
    }

    pub fn set_window_long_ex(&mut self, hwnd: u64, index: i32, val: u64, is_64: bool) -> u64 {
        let Some(w) = self.windows.get_mut(&hwnd) else { return 0 };
        let dlgproc_idx = if is_64 { 8 } else { 4 };
        match index {
            GWL_WNDPROC => {
                let o = if w.wndproc != 0 { w.wndproc } else { DEF_CONTROL_WNDPROC };
                w.wndproc = val;
                o
            }
            GWL_HINSTANCE => { let o = w.hinstance; w.hinstance = val; o }
            GWL_HWNDPARENT => { let o = w.parent; w.parent = val; o }
            GWL_ID => { let o = w.id as u64; w.id = val as u32; o }
            GWL_STYLE => {
                let o = w.style as u64;
                w.style = val as u32;
                w.visible = w.style & WS_VISIBLE != 0;
                w.enabled = w.style & WS_DISABLED == 0;
                o
            }
            GWL_EXSTYLE => { let o = w.ex_style as u64; w.ex_style = val as u32; o }
            GWL_USERDATA => { let o = w.userdata; w.userdata = val; o }
            i if w.is_dialog && i == dlgproc_idx => {
                let o = w.dlg_proc;
                w.dlg_proc = val;
                if w.wndproc == o || w.wndproc == 0 {
                    w.wndproc = val;
                }
                o
            }
            i if i >= 0 => {
                let sz = if is_64 { 8 } else { 4 };
                let off = i as usize;
                if off + sz <= 256 {
                    if w.extra.len() < off + sz { w.extra.resize(off + sz, 0); }
                    if is_64 {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(&w.extra[off..off + 8]);
                        w.extra[off..off + 8].copy_from_slice(&val.to_le_bytes());
                        u64::from_le_bytes(b)
                    } else {
                        let mut b = [0u8; 4];
                        b.copy_from_slice(&w.extra[off..off + 4]);
                        w.extra[off..off + 4].copy_from_slice(&(val as u32).to_le_bytes());
                        u32::from_le_bytes(b) as u64
                    }
                } else { 0 }
            }
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hierarchia_okien_i_zrzut() {
        let mut us = UserState::default();
        let top = us.create_window(0, "MyApp", "Test", WS_VISIBLE, 0, 0, 640, 480, 0, 0, 0, false, 0);
        let btn = us.create_window(0, "BUTTON", "Kliknij", WS_VISIBLE | WS_CHILD, 10, 20, 100, 30, top, 42, 0, false, 0);
        assert_eq!(us.find_child_by_id(top, 42), Some(btn));
        let snap = us.snapshot(top).unwrap();
        assert!(snap.is_pixels);
        assert_eq!(snap.title, "Test");
        assert_eq!(snap.controls.len(), 1);
        assert_eq!(snap.controls[0].kind, Kind::Button);
        assert_eq!(snap.controls[0].id, 42);
    }
}
