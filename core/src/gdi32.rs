//! Programowy silnik graficzny GDI32 (bufor klatki RGBA8, obiekty GDI, DC, prymitywy, blitting i tekst).

use std::collections::HashMap;

use crate::mem::Mem;
use crate::pe::{self, BitmapData};

pub const STOCK_BASE: u64 = 0x8000_0000;
const MAX_DIM: usize = 2048;

// Raster operations (najczęściej używane)
pub const SRCCOPY: u32 = 0x00CC_0020;
pub const SRCPAINT: u32 = 0x00EE_0086;
pub const SRCAND: u32 = 0x0088_00C6;
pub const SRCINVERT: u32 = 0x0066_0046;
pub const NOTSRCCOPY: u32 = 0x0033_0008;
pub const PATCOPY: u32 = 0x00F0_0021;
pub const BLACKNESS: u32 = 0x0000_0042;
pub const WHITENESS: u32 = 0x00FF_0062;

pub const TRANSPARENT: i32 = 1;
pub const OPAQUE: i32 = 2;

pub const PS_SOLID: u32 = 0;
pub const PS_NULL: u32 = 5;

pub const OBJ_PEN: u32 = 1;
pub const OBJ_BRUSH: u32 = 2;
pub const OBJ_FONT: u32 = 6;
pub const OBJ_BITMAP: u32 = 7;
pub const OBJ_REGION: u32 = 8;

#[derive(Clone, Debug)]
pub struct Framebuffer {
    pub w: u32,
    pub h: u32,
    pub pixels: Vec<u8>,
    pub dirty: bool,
}

impl Framebuffer {
    pub fn new(w: u32, h: u32, bg_colorref: u32) -> Self {
        let w = w.clamp(1, MAX_DIM as u32);
        let h = h.clamp(1, MAX_DIM as u32);
        let (r, g, b) = colorref_to_rgb(bg_colorref);
        let mut pixels = vec![255u8; (w as usize) * (h as usize) * 4];
        for px in pixels.chunks_exact_mut(4) {
            px[0] = r;
            px[1] = g;
            px[2] = b;
            px[3] = 255;
        }
        Framebuffer { w, h, pixels, dirty: false }
    }

    pub fn resize(&mut self, w: u32, h: u32, bg_colorref: u32) {
        let w = w.clamp(1, MAX_DIM as u32);
        let h = h.clamp(1, MAX_DIM as u32);
        if w == self.w && h == self.h { return; }
        let mut next = Framebuffer::new(w, h, bg_colorref);
        let cw = self.w.min(w) as usize;
        let ch = self.h.min(h) as usize;
        for y in 0..ch {
            let src = y * self.w as usize * 4;
            let dst = y * w as usize * 4;
            next.pixels[dst..dst + cw * 4].copy_from_slice(&self.pixels[src..src + cw * 4]);
        }
        next.dirty = self.dirty;
        *self = next;
    }

    #[inline]
    pub fn set_px(&mut self, x: i32, y: i32, r: u8, g: u8, b: u8, a: u8) {
        if x < 0 || y < 0 || x >= self.w as i32 || y >= self.h as i32 { return; }
        let o = ((y as usize) * (self.w as usize) + (x as usize)) * 4;
        if a == 255 {
            self.pixels[o] = r;
            self.pixels[o + 1] = g;
            self.pixels[o + 2] = b;
            self.pixels[o + 3] = 255;
        } else if a > 0 {
            let alpha = a as u32;
            let inv = 255 - alpha;
            self.pixels[o] = ((r as u32 * alpha + self.pixels[o] as u32 * inv) / 255) as u8;
            self.pixels[o + 1] = ((g as u32 * alpha + self.pixels[o + 1] as u32 * inv) / 255) as u8;
            self.pixels[o + 2] = ((b as u32 * alpha + self.pixels[o + 2] as u32 * inv) / 255) as u8;
            self.pixels[o + 3] = 255;
        }
    }

    #[inline]
    pub fn get_px(&self, x: i32, y: i32) -> (u8, u8, u8, u8) {
        if x < 0 || y < 0 || x >= self.w as i32 || y >= self.h as i32 { return (0, 0, 0, 255); }
        let o = ((y as usize) * (self.w as usize) + (x as usize)) * 4;
        (self.pixels[o], self.pixels[o + 1], self.pixels[o + 2], self.pixels[o + 3])
    }

    pub fn fill_rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, colorref: u32) {
        let (r, g, b) = colorref_to_rgb(colorref);
        let sx = x0.min(x1).max(0);
        let ex = x0.max(x1).min(self.w as i32);
        let sy = y0.min(y1).max(0);
        let ey = y0.max(y1).min(self.h as i32);
        for y in sy..ey {
            for x in sx..ex {
                self.set_px(x, y, r, g, b, 255);
            }
        }
        self.dirty = true;
    }

    pub fn frame_rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, colorref: u32, width: i32) {
        let w = width.max(1);
        self.fill_rect(x0, y0, x1, y0 + w, colorref);
        self.fill_rect(x0, y1 - w, x1, y1, colorref);
        self.fill_rect(x0, y0, x0 + w, y1, colorref);
        self.fill_rect(x1 - w, y0, x1, y1, colorref);
    }

    pub fn invert_rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32) {
        let sx = x0.min(x1).max(0);
        let ex = x0.max(x1).min(self.w as i32);
        let sy = y0.min(y1).max(0);
        let ey = y0.max(y1).min(self.h as i32);
        for y in sy..ey {
            for x in sx..ex {
                let (r, g, b, _) = self.get_px(x, y);
                self.set_px(x, y, !r, !g, !b, 255);
            }
        }
        self.dirty = true;
    }

    pub fn draw_line(&mut self, mut x0: i32, mut y0: i32, x1: i32, y1: i32, colorref: u32, width: i32) {
        let (r, g, b) = colorref_to_rgb(colorref);
        let dx = (x1 - x0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let dy = -(y1 - y0).abs();
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        let half = (width.max(1) - 1) / 2;
        for _ in 0..8192 {
            if half == 0 {
                self.set_px(x0, y0, r, g, b, 255);
            } else {
                for oy in -half..=half {
                    for ox in -half..=half {
                        self.set_px(x0 + ox, y0 + oy, r, g, b, 255);
                    }
                }
            }
            if x0 == x1 && y0 == y1 { break; }
            let e2 = 2 * err;
            if e2 >= dy { err += dy; x0 += sx; }
            if e2 <= dx { err += dx; y0 += sy; }
        }
        self.dirty = true;
    }

    pub fn draw_ellipse(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, fill: Option<u32>, stroke: Option<(u32, i32)>) {
        let cx = (x0 + x1) as f32 * 0.5;
        let cy = (y0 + y1) as f32 * 0.5;
        let rx = ((x1 - x0).abs() as f32 * 0.5).max(0.5);
        let ry = ((y1 - y0).abs() as f32 * 0.5).max(0.5);
        let sx = x0.min(x1).max(0);
        let ex = x0.max(x1).min(self.w as i32);
        let sy = y0.min(y1).max(0);
        let ey = y0.max(y1).min(self.h as i32);
        for y in sy..ey {
            for x in sx..ex {
                let nx = (x as f32 + 0.5 - cx) / rx;
                let ny = (y as f32 + 0.5 - cy) / ry;
                let d = nx * nx + ny * ny;
                if d <= 1.0 {
                    if let Some(c) = fill {
                        let (r, g, b) = colorref_to_rgb(c);
                        self.set_px(x, y, r, g, b, 255);
                    }
                    if let Some((sc, _)) = stroke {
                        let rim = 1.0 - (2.0 / rx.min(ry)).min(0.6);
                        if d >= rim * rim {
                            let (r, g, b) = colorref_to_rgb(sc);
                            self.set_px(x, y, r, g, b, 255);
                        }
                    }
                }
            }
        }
        self.dirty = true;
    }

    pub fn draw_text(&mut self, x: i32, y: i32, text: &str, fg: u32, bg: Option<u32>, scale: i32) {
        let s = scale.clamp(1, 4);
        let (fr, fg_c, fb) = colorref_to_rgb(fg);
        let cw = 6 * s;
        let ch = 8 * s;
        let mut cx = x;
        for ch_val in text.chars() {
            if let Some(bgc) = bg {
                self.fill_rect(cx, y, cx + cw, y + ch, bgc);
            }
            let glyph = glyph_5x7(ch_val);
            for (row, bits) in glyph.iter().enumerate() {
                for col in 0..5 {
                    if (bits >> (4 - col)) & 1 != 0 {
                        for dy in 0..s {
                            for dx in 0..s {
                                self.set_px(cx + col * s + dx, y + row as i32 * s + dy, fr, fg_c, fb, 255);
                            }
                        }
                    }
                }
            }
            cx += cw;
        }
        self.dirty = true;
    }
}

#[derive(Clone, Debug)]
pub enum GdiObj {
    Brush { color: Option<u32> },
    Pen { style: u32, width: i32, color: u32 },
    Font { height: i32, weight: i32, face: String },
    Bitmap(Framebuffer),
    Region { x: i32, y: i32, w: i32, h: i32 },
}

#[derive(Clone, Debug)]
pub struct Dc {
    pub hwnd: u64,
    pub is_memory: bool,
    pub selected_pen: u64,
    pub selected_brush: u64,
    pub selected_font: u64,
    pub selected_bitmap: u64,
    pub selected_region: u64,
    pub text_color: u32,
    pub bk_color: u32,
    pub bk_mode: i32,
    pub dc_brush_color: u32,
    pub dc_pen_color: u32,
    pub cur_x: i32,
    pub cur_y: i32,
    pub org_x: i32,
    pub org_y: i32,
    pub map_mode: i32,
    pub clip: Option<(i32, i32, i32, i32)>,
}

impl Default for Dc {
    fn default() -> Self {
        Dc {
            hwnd: 0,
            is_memory: false,
            selected_pen: STOCK_BASE + 7,   // BLACK_PEN
            selected_brush: STOCK_BASE + 0, // WHITE_BRUSH
            selected_font: STOCK_BASE + 17, // DEFAULT_GUI_FONT
            selected_bitmap: 0,
            selected_region: 0,
            text_color: 0x0000_0000,
            bk_color: 0x00FF_FFFF,
            bk_mode: OPAQUE,
            dc_brush_color: 0x00FF_FFFF,
            dc_pen_color: 0x0000_0000,
            cur_x: 0,
            cur_y: 0,
            org_x: 0,
            org_y: 0,
            map_mode: 1, // MM_TEXT
            clip: None,
        }
    }
}

pub struct GdiState {
    next_obj: u64,
    next_dc: u64,
    pub objects: HashMap<u64, GdiObj>,
    pub dcs: HashMap<u64, Dc>,
    pub saved_dcs: HashMap<u64, Vec<Dc>>,
}

impl Default for GdiState {
    fn default() -> Self {
        GdiState {
            next_obj: 0x2000_0000,
            next_dc: 0x3000_0000,
            objects: HashMap::new(),
            dcs: HashMap::new(),
            saved_dcs: HashMap::new(),
        }
    }
}

#[inline]
pub fn colorref_to_rgb(c: u32) -> (u8, u8, u8) {
    ((c & 0xff) as u8, ((c >> 8) & 0xff) as u8, ((c >> 16) & 0xff) as u8)
}

#[inline]
pub fn rgb_to_colorref(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

pub fn get_sys_color(idx: u32) -> u32 {
    match idx {
        0 => rgb_to_colorref(204, 204, 204), // COLOR_SCROLLBAR
        1 => rgb_to_colorref(0, 90, 158),    // COLOR_BACKGROUND
        2 => rgb_to_colorref(0, 120, 215),   // COLOR_ACTIVECAPTION
        3 => rgb_to_colorref(180, 180, 180), // COLOR_INACTIVECAPTION
        4 => rgb_to_colorref(240, 240, 240), // COLOR_MENU
        5 => rgb_to_colorref(255, 255, 255), // COLOR_WINDOW
        6 => rgb_to_colorref(100, 100, 100), // COLOR_WINDOWFRAME
        7 => rgb_to_colorref(0, 0, 0),       // COLOR_MENUTEXT
        8 => rgb_to_colorref(0, 0, 0),       // COLOR_WINDOWTEXT
        9 => rgb_to_colorref(255, 255, 255), // COLOR_CAPTIONTEXT
        12 => rgb_to_colorref(171, 171, 171),// COLOR_APPWORKSPACE
        13 => rgb_to_colorref(0, 120, 215),  // COLOR_HIGHLIGHT
        14 => rgb_to_colorref(255, 255, 255),// COLOR_HIGHLIGHTTEXT
        15 => rgb_to_colorref(240, 240, 240),// COLOR_BTNFACE / COLOR_3DFACE
        16 => rgb_to_colorref(160, 160, 160),// COLOR_BTNSHADOW
        17 => rgb_to_colorref(109, 109, 109),// COLOR_GRAYTEXT
        18 => rgb_to_colorref(0, 0, 0),      // COLOR_BTNTEXT
        20 => rgb_to_colorref(255, 255, 255),// COLOR_BTNHIGHLIGHT
        21 => rgb_to_colorref(105, 105, 105),// COLOR_3DDKSHADOW
        22 => rgb_to_colorref(227, 227, 227),// COLOR_3DLIGHT
        23 => rgb_to_colorref(0, 0, 0),      // COLOR_INFOTEXT
        24 => rgb_to_colorref(255, 255, 225),// COLOR_INFOBK
        29 => rgb_to_colorref(0, 120, 215),  // COLOR_MENUHILIGHT
        30 => rgb_to_colorref(240, 240, 240),// COLOR_MENUBAR
        _ => rgb_to_colorref(240, 240, 240),
    }
}

pub fn stock_object(id: u32) -> u64 {
    STOCK_BASE + id as u64
}

fn resolve_stock_obj(id: u64, dc: Option<&Dc>) -> Option<GdiObj> {
    if id < STOCK_BASE || id > STOCK_BASE + 32 { return None; }
    Some(match id - STOCK_BASE {
        0 => GdiObj::Brush { color: Some(rgb_to_colorref(255, 255, 255)) }, // WHITE_BRUSH
        1 => GdiObj::Brush { color: Some(rgb_to_colorref(192, 192, 192)) }, // LTGRAY_BRUSH
        2 => GdiObj::Brush { color: Some(rgb_to_colorref(128, 128, 128)) }, // GRAY_BRUSH
        3 => GdiObj::Brush { color: Some(rgb_to_colorref(64, 64, 64)) },    // DKGRAY_BRUSH
        4 => GdiObj::Brush { color: Some(rgb_to_colorref(0, 0, 0)) },       // BLACK_BRUSH
        5 => GdiObj::Brush { color: None },                                  // NULL_BRUSH / HOLLOW_BRUSH
        6 => GdiObj::Pen { style: PS_SOLID, width: 1, color: rgb_to_colorref(255, 255, 255) },
        7 => GdiObj::Pen { style: PS_SOLID, width: 1, color: rgb_to_colorref(0, 0, 0) },
        8 => GdiObj::Pen { style: PS_NULL, width: 0, color: 0 },
        10 | 11 | 12 | 13 | 17 => GdiObj::Font { height: -12, weight: 400, face: "Segoe UI".into() },
        18 => GdiObj::Brush { color: Some(dc.map_or(0x00FF_FFFF, |d| d.dc_brush_color)) },
        19 => GdiObj::Pen { style: PS_SOLID, width: 1, color: dc.map_or(0, |d| d.dc_pen_color) },
        _ => GdiObj::Brush { color: Some(get_sys_color(15)) },
    })
}

impl GdiState {
    pub fn add_obj(&mut self, obj: GdiObj) -> u64 {
        self.next_obj += 4;
        self.objects.insert(self.next_obj, obj);
        self.next_obj
    }

    pub fn add_bitmap_data(&mut self, bmp: BitmapData) -> u64 {
        self.add_obj(GdiObj::Bitmap(Framebuffer {
            w: bmp.w,
            h: bmp.h,
            pixels: bmp.pixels,
            dirty: false,
        }))
    }

    pub fn get_obj(&self, h: u64, dc: Option<&Dc>) -> Option<GdiObj> {
        if let Some(o) = resolve_stock_obj(h, dc) {
            return Some(o);
        }
        self.objects.get(&h).cloned()
    }

    pub fn brush_color(&self, h: u64, dc: Option<&Dc>) -> Option<u32> {
        // Obsługa (HBRUSH)(COLOR_xxx + 1)
        if h >= 1 && h <= 32 {
            return Some(get_sys_color((h - 1) as u32));
        }
        match self.get_obj(h, dc)? {
            GdiObj::Brush { color } => color,
            _ => None,
        }
    }

    pub fn pen_info(&self, h: u64, dc: Option<&Dc>) -> Option<(u32, i32)> {
        match self.get_obj(h, dc)? {
            GdiObj::Pen { style, width, color } if style != PS_NULL => Some((color, width.max(1))),
            _ => None,
        }
    }

    pub fn font_scale(&self, hdc: u64) -> i32 {
        let Some(dc) = self.dcs.get(&hdc) else { return 1 };
        match self.get_obj(dc.selected_font, Some(dc)) {
            Some(GdiObj::Font { height, .. }) => {
                let px = height.unsigned_abs() as i32;
                if px >= 22 { 2 } else { 1 }
            }
            _ => 1,
        }
    }

    pub fn delete_obj(&mut self, h: u64) -> bool {
        if h >= STOCK_BASE && h <= STOCK_BASE + 32 { return true; }
        self.objects.remove(&h).is_some()
    }

    pub fn create_dc(&mut self, hwnd: u64, is_memory: bool) -> u64 {
        self.next_dc += 4;
        let mut dc = Dc { hwnd, is_memory, ..Default::default() };
        if is_memory {
            let bmp = self.add_obj(GdiObj::Bitmap(Framebuffer::new(1, 1, 0)));
            dc.selected_bitmap = bmp;
        }
        self.dcs.insert(self.next_dc, dc);
        self.next_dc
    }

    pub fn delete_dc(&mut self, hdc: u64) -> bool {
        self.saved_dcs.remove(&hdc);
        self.dcs.remove(&hdc).is_some()
    }

    pub fn select_object(&mut self, hdc: u64, hobj: u64) -> u64 {
        let obj = self.get_obj(hobj, self.dcs.get(&hdc));
        let (Some(dc), Some(obj)) = (self.dcs.get_mut(&hdc), obj) else { return 0 };
        match obj {
            GdiObj::Pen { .. } => { let old = dc.selected_pen; dc.selected_pen = hobj; old }
            GdiObj::Brush { .. } => { let old = dc.selected_brush; dc.selected_brush = hobj; old }
            GdiObj::Font { .. } => { let old = dc.selected_font; dc.selected_font = hobj; old }
            GdiObj::Bitmap(_) => { let old = dc.selected_bitmap; dc.selected_bitmap = hobj; old }
            GdiObj::Region { .. } => { dc.selected_region = hobj; 2 } // SIMPLEREGION
        }
    }

    pub fn save_dc(&mut self, hdc: u64) -> u64 {
        let Some(dc) = self.dcs.get(&hdc).cloned() else { return 0 };
        let stack = self.saved_dcs.entry(hdc).or_default();
        stack.push(dc);
        stack.len() as u64
    }

    pub fn restore_dc(&mut self, hdc: u64, idx: i32) -> bool {
        let Some(stack) = self.saved_dcs.get_mut(&hdc) else { return false };
        let target = if idx < 0 {
            let pop_n = (-idx) as usize;
            if pop_n == 0 || pop_n > stack.len() { return false; }
            stack.len() - pop_n
        } else {
            let i = idx.saturating_sub(1) as usize;
            if i >= stack.len() { return false; }
            i
        };
        let restored = stack[target].clone();
        stack.truncate(target);
        if let Some(dc) = self.dcs.get_mut(&hdc) { *dc = restored; }
        true
    }

    pub fn read_dib_from_mem(&mut self, mem: &mut Mem, lpbmi: u64, lpbits: u64) -> Option<BitmapData> {
        if lpbmi == 0 { return None; }
        let hdr_size = mem.u32(lpbmi) as usize;
        if hdr_size < 40 || hdr_size > 256 { return None; }
        let w = mem.u32(lpbmi + 4) as i32;
        let h_raw = mem.u32(lpbmi + 8) as i32;
        let bpp = mem.u16(lpbmi + 14) as usize;
        let compression = mem.u32(lpbmi + 16);
        let clr_used = mem.u32(lpbmi + 32) as usize;
        if w <= 0 || w > MAX_DIM as i32 || h_raw == 0 || h_raw.abs() > MAX_DIM as i32 { return None; }
        let h = h_raw.unsigned_abs() as usize;
        let pal_entries = if bpp <= 8 {
            if clr_used > 0 { clr_used.min(256) } else { 1usize << bpp }
        } else if compression == 3 && hdr_size == 40 { 3 } else { 0 };
        let stride = ((w as usize * bpp + 31) / 32) * 4;
        let bits_len = stride.checked_mul(h)?;
        if bits_len > 32 << 20 { return None; }
        let mut buf = Vec::with_capacity(hdr_size + pal_entries * 4 + bits_len);
        buf.extend_from_slice(mem.bytes(lpbmi, hdr_size + pal_entries * 4));
        buf.extend_from_slice(mem.bytes(lpbits, bits_len));
        pe::decode_dib(&buf)
    }

    pub fn blit(
        &mut self,
        dst_fb: &mut Framebuffer,
        dx: i32,
        dy: i32,
        dw: i32,
        dh: i32,
        src_fb: Option<&Framebuffer>,
        sx: i32,
        sy: i32,
        sw: i32,
        sh: i32,
        rop: u32,
        brush_color: u32,
    ) {
        if dw <= 0 || dh <= 0 { return; }
        match rop {
            BLACKNESS => { dst_fb.fill_rect(dx, dy, dx + dw, dy + dh, 0); return; }
            WHITENESS => { dst_fb.fill_rect(dx, dy, dx + dw, dy + dh, 0x00FF_FFFF); return; }
            PATCOPY => { dst_fb.fill_rect(dx, dy, dx + dw, dy + dh, brush_color); return; }
            _ => {}
        }
        let Some(src) = src_fb else { return };
        let sw = if sw <= 0 { dw } else { sw };
        let sh = if sh <= 0 { dh } else { sh };
        for y in 0..dh {
            let ty = dy + y;
            if ty < 0 || ty >= dst_fb.h as i32 { continue; }
            let src_y = sy + (y * sh) / dh;
            for x in 0..dw {
                let tx = dx + x;
                if tx < 0 || tx >= dst_fb.w as i32 { continue; }
                let src_x = sx + (x * sw) / dw;
                let (sr, sg, sb, sa) = src.get_px(src_x, src_y);
                let (dr, dg, db, _) = dst_fb.get_px(tx, ty);
                let (r, g, b, a) = match rop {
                    NOTSRCCOPY => (!sr, !sg, !sb, 255),
                    SRCINVERT => (dr ^ sr, dg ^ sg, db ^ sb, 255),
                    SRCPAINT => (dr | sr, dg | sg, db | sb, 255),
                    SRCAND => (dr & sr, dg & sg, db & sb, 255),
                    _ => (sr, sg, sb, sa),
                };
                dst_fb.set_px(tx, ty, r, g, b, a);
            }
        }
        dst_fb.dirty = true;
    }

    pub fn draw_edge(&self, fb: &mut Framebuffer, x0: i32, y0: i32, x1: i32, y1: i32, edge: u32) {
        let hi = get_sys_color(20);
        let light = get_sys_color(22);
        let shadow = get_sys_color(16);
        let dk = get_sys_color(21);
        let (tl1, br1, tl2, br2) = match edge & 0x0f {
            0x0a => (shadow, hi, dk, light), // EDGE_SUNKEN
            0x05 => (hi, dk, light, shadow), // EDGE_RAISED
            0x06 => (shadow, hi, hi, shadow), // EDGE_ETCHED
            _ => (hi, shadow, light, dk),    // EDGE_BUMP
        };
        fb.draw_line(x0, y0, x1 - 1, y0, tl1, 1);
        fb.draw_line(x0, y0, x0, y1 - 1, tl1, 1);
        fb.draw_line(x0, y1 - 1, x1 - 1, y1 - 1, br1, 1);
        fb.draw_line(x1 - 1, y0, x1 - 1, y1 - 1, br1, 1);
        if x1 - x0 > 3 && y1 - y0 > 3 {
            fb.draw_line(x0 + 1, y0 + 1, x1 - 2, y0 + 1, tl2, 1);
            fb.draw_line(x0 + 1, y0 + 1, x0 + 1, y1 - 2, tl2, 1);
            fb.draw_line(x0 + 1, y1 - 2, x1 - 2, y1 - 2, br2, 1);
            fb.draw_line(x1 - 2, y0 + 1, x1 - 2, y1 - 2, br2, 1);
        }
    }

    pub fn get_device_caps(&self, index: i32) -> i32 {
        match index {
            0 => 2,      // DRIVERVERSION
            2 => 1,      // TECHNOLOGY (DT_RASDISPLAY)
            4 => 320,    // HORZSIZE mm
            6 => 240,    // VERTSIZE mm
            8 => 1024,   // HORZRES px
            10 => 768,   // VERTRES px
            12 => 32,    // BITSPIXEL
            14 => 1,     // PLANES
            24 => 16777216, // NUMCOLORS
            88 => 96,    // LOGPIXELSX
            90 => 96,    // LOGPIXELSY
            104 => 16777216, // COLORRES
            116 => 768,  // DESKTOPVERTRES
            118 => 1024, // DESKTOPHORZRES
            _ => 0,
        }
    }

    pub fn write_text_metrics(&self, mem: &mut Mem, addr: u64, scale: i32) {
        if addr == 0 { return; }
        let s = scale.max(1) as u32;
        mem.fill(addr, 60, 0);
        mem.w32(addr, 8 * s);      // tmHeight
        mem.w32(addr + 4, 7 * s);  // tmAscent
        mem.w32(addr + 8, s);      // tmDescent
        mem.w32(addr + 12, s);     // tmInternalLeading
        mem.w32(addr + 16, 2 * s); // tmExternalLeading
        mem.w32(addr + 20, 6 * s); // tmAveCharWidth
        mem.w32(addr + 24, 6 * s); // tmMaxCharWidth
        mem.w32(addr + 28, 400);   // tmWeight
        mem.write(addr + 56, 1, 1); // tmDefaultChar/Pitch
    }
}

pub fn measure_text(text: &str, scale: i32) -> (i32, i32) {
    let s = scale.clamp(1, 4);
    let max_line = text.lines().map(|l| l.chars().count()).max().unwrap_or(0) as i32;
    let lines = text.lines().count().max(1) as i32;
    (max_line * 6 * s, lines * 8 * s)
}

/// Czcionka bitmapowa 5x7 dla ASCII (0x20..=0x7E) i podstawowych znaków polskich.
fn glyph_5x7(c: char) -> [u8; 7] {
    let c = match c {
        'ą' | 'à' | 'á' => 'a', 'Ą' => 'A',
        'ć' | 'ç' => 'c', 'Ć' => 'C',
        'ę' | 'é' | 'è' => 'e', 'Ę' => 'E',
        'ł' => 'l', 'Ł' => 'L',
        'ń' | 'ñ' => 'n', 'Ń' => 'N',
        'ó' | 'ò' | 'ö' => 'o', 'Ó' => 'O',
        'ś' => 's', 'Ś' => 'S',
        'ź' | 'ż' => 'z', 'Ź' | 'Ż' => 'Z',
        other => other,
    };
    match c {
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '"' => [0x0A, 0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00],
        '#' => [0x0A, 0x0A, 0x1F, 0x0A, 0x1F, 0x0A, 0x0A],
        '$' => [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04],
        '%' => [0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03],
        '&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        '\'' => [0x04, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '*' => [0x00, 0x04, 0x15, 0x0E, 0x15, 0x04, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x0C, 0x04, 0x08],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        '/' => [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x00],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        ';' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x04, 0x08],
        '<' => [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        '>' => [0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08],
        '?' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04],
        '@' => [0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E],
        'A' => [0x0E, 0x11, 0x11, 0x11, 0x1F, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x11, 0x19, 0x15, 0x13, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        '\\' => [0x00, 0x10, 0x08, 0x04, 0x02, 0x01, 0x00],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '^' => [0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '`' => [0x08, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00],
        'a' => [0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F],
        'b' => [0x10, 0x10, 0x16, 0x19, 0x11, 0x11, 0x1E],
        'c' => [0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E],
        'd' => [0x01, 0x01, 0x0D, 0x13, 0x11, 0x11, 0x0F],
        'e' => [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E],
        'f' => [0x06, 0x09, 0x08, 0x1C, 0x08, 0x08, 0x08],
        'g' => [0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x0E],
        'h' => [0x10, 0x10, 0x16, 0x19, 0x11, 0x11, 0x11],
        'i' => [0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E],
        'j' => [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C],
        'k' => [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12],
        'l' => [0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'm' => [0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11],
        'n' => [0x00, 0x00, 0x16, 0x19, 0x11, 0x11, 0x11],
        'o' => [0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E],
        'p' => [0x00, 0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10],
        'q' => [0x00, 0x00, 0x0D, 0x13, 0x0F, 0x01, 0x01],
        'r' => [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10],
        's' => [0x00, 0x00, 0x0E, 0x10, 0x0E, 0x01, 0x1E],
        't' => [0x08, 0x08, 0x1C, 0x08, 0x08, 0x09, 0x06],
        'u' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D],
        'v' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'w' => [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A],
        'x' => [0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11],
        'y' => [0x00, 0x00, 0x11, 0x11, 0x0F, 0x01, 0x0E],
        'z' => [0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F],
        '{' => [0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02],
        '|' => [0x04, 0x04, 0x04, 0x00, 0x04, 0x04, 0x04],
        '}' => [0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08],
        '~' => [0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00],
        _ => [0x1F, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1F],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rysuje_i_blituje_bufor() {
        let mut fb = Framebuffer::new(32, 32, 0x00FF_FFFF);
        fb.fill_rect(2, 2, 10, 10, rgb_to_colorref(255, 0, 0));
        assert_eq!(fb.get_px(5, 5), (255, 0, 0, 255));
        assert_eq!(fb.get_px(0, 0), (255, 255, 255, 255));
        fb.draw_text(1, 14, "OK", rgb_to_colorref(0, 0, 0), None, 1);
        assert!(fb.dirty);
    }
}
