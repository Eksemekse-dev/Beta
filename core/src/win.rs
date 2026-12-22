//! Funkcje Windows (kernel32, user32, gdi32, comctl32, comdlg32, advapi32, shell32, ole32, oleaut32).
//! Argumenty w x0..x7, wynik w x0.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use crate::cpu::Cpu;
use crate::gdi32::{self, Framebuffer, GdiObj, GdiState};
use crate::jit::Jit;
use crate::mem::{Mem, BASE, BASE32, SIZE};
use crate::pe::{self, Arch, Image, MenuItem};
use crate::x86::{self, X86Cpu};
use crate::ui::{Kind, ListItem, ToolbarBtn};
use crate::user32::{self, UserState, WndClass};
use crate::{fs, Event, Host};

const MIN_HEAP_OFFSET: u64 = 24 << 20;
const MIN_HEAP_OFFSET_32: u64 = 8 << 20;
const INVALID: u64 = u64::MAX;

const ERR_FILE_NOT_FOUND: u32 = 2;
const ERR_ACCESS_DENIED: u32 = 5;
const ERR_NO_MORE_FILES: u32 = 18;
const ERR_ALREADY_EXISTS: u32 = 183;

// Wybrane komunikaty Win32
const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_SETFOCUS: u32 = 0x0007;
const WM_SETTEXT: u32 = 0x000C;
const WM_GETTEXT: u32 = 0x000D;
const WM_GETTEXTLENGTH: u32 = 0x000E;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_QUIT: u32 = 0x0012;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_SETFONT: u32 = 0x0030;
const WM_GETFONT: u32 = 0x0031;
const WM_NOTIFY: u32 = 0x004E;
const WM_NCCREATE: u32 = 0x0081;
const WM_NCCALCSIZE: u32 = 0x0083;
const WM_NCDESTROY: u32 = 0x0082;
const WM_KEYDOWN: u32 = 0x0100;
const WM_INITDIALOG: u32 = 0x0110;
const WM_COMMAND: u32 = 0x0111;

const BM_GETCHECK: u32 = 0x00F0;
const BM_SETCHECK: u32 = 0x00F1;

const LB_ADDSTRING: u32 = 0x0180;
const LB_INSERTSTRING: u32 = 0x0181;
const LB_DELETESTRING: u32 = 0x0182;
const LB_RESETCONTENT: u32 = 0x0184;
const LB_SETCURSEL: u32 = 0x0186;
const LB_GETCURSEL: u32 = 0x0188;
const LB_GETTEXT: u32 = 0x0189;
const LB_GETTEXTLEN: u32 = 0x018A;
const LB_GETCOUNT: u32 = 0x018B;

const CB_ADDSTRING: u32 = 0x0143;
const CB_DELETESTRING: u32 = 0x0144;
const CB_GETCOUNT: u32 = 0x0146;
const CB_GETCURSEL: u32 = 0x0147;
const CB_RESETCONTENT: u32 = 0x014B;
const CB_SETCURSEL: u32 = 0x014E;
const CB_GETLBTEXT: u32 = 0x0148;
const CB_GETLBTEXTLEN: u32 = 0x0149;

const PBM_SETPOS: u32 = 0x0402;
const PBM_DELTAPOS: u32 = 0x0403;
const PBM_SETRANGE32: u32 = 0x0406;

const WM_USER_1: u32 = 0x0401; // PBM_SETRANGE / TB_ENABLEBUTTON
const TB_BUTTONCOUNT: u32 = 0x0418;
const TB_ADDBUTTONSW: u32 = 0x0444;
const TB_INSERTBUTTONW: u32 = 0x0443;
const TB_BUTTONSTRUCTSIZE: u32 = 0x041E;
const TB_ADDSTRINGW: u32 = 0x044D;

const SB_SETTEXTW: u32 = 0x040B;
const SB_SETPARTS: u32 = 0x0404;

const LVM_GETITEMCOUNT: u32 = 0x1004;
const LVM_DELETEALLITEMS: u32 = 0x1009;
const LVM_GETNEXTITEM: u32 = 0x100C;
const LVM_INSERTITEMW: u32 = 0x104D;
const LVM_GETITEMW: u32 = 0x104B;
const LVM_SETITEMW: u32 = 0x104C;
const LVM_INSERTCOLUMNW: u32 = 0x1061;
const LVM_SETITEMTEXTW: u32 = 0x1074;
const LVM_SETIMAGELIST: u32 = 0x1003;
const LVM_GETIMAGELIST: u32 = 0x1002;
const LVM_SETITEMCOUNT: u32 = 0x102F;

const TVM_INSERTITEMA: u32 = 0x1100;
const TVM_DELETEITEM: u32 = 0x1101;
const TVM_GETCOUNT: u32 = 0x1105;
const TVM_GETNEXTITEM: u32 = 0x110A;
const TVM_SELECTITEM: u32 = 0x110B;
const TVM_INSERTITEMW: u32 = 0x1132;
const TVM_GETITEMW: u32 = 0x113E;
const TVM_SETITEMW: u32 = 0x113F;

const TCM_GETITEMCOUNT: u32 = 0x1304;
const TCM_INSERTITEMA: u32 = 0x1307;
const TCM_DELETEALLITEMS: u32 = 0x1309;
const TCM_GETCURSEL: u32 = 0x130B;
const TCM_SETCURSEL: u32 = 0x130C;
const TCM_INSERTITEMW: u32 = 0x133E;

enum Handle {
    File(File),
    Std,
    Find(VecDeque<(String, bool, u64)>),
    Event { signaled: bool },
    Mapping,
    Snapshot,
    Thread { exit_code: u32 },
    SuspendedThread { start: u64, param: u64, _tid: u32 },
    Process { exit_code: u32 },
}

#[derive(Clone)]
struct Msg {
    hwnd: u64,
    msg: u32,
    wp: u64,
    lp: u64,
}

pub struct Machine<'a> {
    pub cpu: Cpu,
    pub mem: Mem,
    pub img: Image,
    host: &'a mut dyn Host,
    drive: PathBuf,
    exe_host: PathBuf,
    exe_win: String,
    cwd: String,
    exit: Option<u32>,
    last_error: u32,
    heap_next: u64,
    free: BTreeMap<u64, Vec<u64>>,
    sizes: HashMap<u64, u64>,
    handles: HashMap<u64, Handle>,
    next_handle: u64,
    tls: Vec<u64>,
    registry: HashMap<String, (u32, Vec<u8>)>,
    environment: HashMap<String, String>,
    reg_keys: HashMap<u64, String>,
    pub user: UserState,
    pub gdi: GdiState,
    queue: VecDeque<Msg>,
    static_strings: HashMap<&'static str, u64>,
    loaded_modules: HashMap<String, u64>,
    virtual_modules: HashMap<u64, String>,
    module_images: HashMap<u64, Image>,
    module_paths: HashMap<u64, String>,
    proc_cache: HashMap<(u64, String), u64>,
    next_module: u64,
    depth: u32,
    in_thread_depth: u32,
    thread_exit: Option<u32>,
    _init_args: String,
    pub unknown: Vec<String>,
    jit: Option<Jit>,
    start_instant: std::time::Instant,
    paint_depth: u32,
    last_api: String,
    logged_classes: Vec<String>,
    logged_dlls: Vec<String>,
    gdi_logged: bool,
    preferred_arch: Option<Arch>,
    last_refresh: std::time::Instant,
    write_count: u64,
    io_buf: Vec<u8>,
    x86: Option<X86Cpu>,
    base: u64,
    heap_end: u64,
    return_sentinel: u64,
    peb: u64,
}

fn exe_win_path(exe: &PathBuf, drive: &PathBuf) -> (String, String) {
    let abs_exe = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.clone());
    let abs_drive = std::fs::canonicalize(drive).unwrap_or_else(|_| drive.clone());
    if let Ok(rel) = abs_exe.strip_prefix(&abs_drive) {
        let parts: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        let full = format!("C:\\{}", parts.join("\\"));
        let cwd = if parts.len() > 1 {
            format!("C:\\{}", parts[..parts.len() - 1].join("\\"))
        } else {
            "C:\\".into()
        };
        return (full, cwd);
    }
    let name = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or("app.exe".into());
    (format!("C:\\Temp\\{name}"), "C:\\Temp".into())
}


fn find_menu_label(items: &[MenuItem], id: u32) -> Option<String> {
    for it in items {
        if !it.is_popup && it.id == id && !it.text.is_empty() {
            let clean = it.text.replace('&', "");
            let short = clean.split('\t').next().unwrap_or(&clean).trim();
            return Some(short.trim_end_matches("...").trim().to_string());
        }
        if let Some(sub) = find_menu_label(&it.children, id) {
            return Some(sub);
        }
    }
    None
}

fn fill_toolbar_labels_from_menu(d: &mut crate::ui::Dialog) {
    if d.menu.is_empty() { return; }
    for c in &mut d.controls {
        if c.kind == Kind::Toolbar {
            for b in &mut c.toolbar_buttons {
                if !b.is_separator && b.text.is_empty() {
                    if let Some(lbl) = find_menu_label(&d.menu, b.id) {
                        b.text = lbl;
                    }
                }
            }
        }
    }
}

impl<'a> Machine<'a> {
    pub fn new(exe: PathBuf, drive: PathBuf, args: &str, host: &'a mut dyn Host) -> Result<Self, String> {
        Self::new_with_arch(exe, drive, args, None, host)
    }

    pub fn new_with_arch(
        exe: PathBuf,
        drive: PathBuf,
        args: &str,
        preferred_arch: Option<&str>,
        host: &'a mut dyn Host,
    ) -> Result<Self, String> {
        let chosen_arch = preferred_arch.and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
            "x86" => Some(Arch::X86),
            "x64" | "amd64" => Some(Arch::X64),
            "arm64" | "aarch64" => Some(Arch::Arm64),
            _ => None,
        });
        let (file, total_file_len, overlay_head) = pe::read_pe_bytes(&exe)?;
        let exe_name = exe.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| exe.display().to_string());
        let inspected = pe::inspect_with_len(&file, total_file_len, &overlay_head);
        let info_ok = match &inspected {
            Ok(info) => {
                host.log(&format!("=== WinLite PE: {exe_name} ({total_file_len} B) ==="));
                host.log(&format!(
                    "architektura: {} ({:#06x}), {}, podsystem: {}",
                    info.arch,
                    info.machine,
                    if info.is_pe32_plus { "PE32+ (64-bit)" } else { "PE32 (32-bit)" },
                    info.subsystem
                ));
                host.log(&format!(
                    "entry: {:#x}, base: {:#x}, obraz: {} B, relokacje: {}",
                    info.entry_rva,
                    info.image_base,
                    info.size_of_image,
                    if info.has_relocs { "tak" } else { "nie" }
                ));
                if !info.sections.is_empty() {
                    let secs: Vec<&str> = info.sections.iter().take(12).map(|(n, _, _)| n.as_str()).collect();
                    let suffix = if info.sections.len() > 12 { ", ..." } else { "" };
                    host.log(&format!("sekcje ({}): {}{suffix}", info.sections.len(), secs.join(", ")));
                }
                if info.overlay_bytes > 0 {
                    if let Some(off) = info.overlay_7z_offset {
                        host.log(&format!("overlay: {} B (archiwum 7z od {off:#x})", info.overlay_bytes));
                    } else {
                        host.log(&format!("overlay: {} B", info.overlay_bytes));
                    }
                }
                if let Some(hint) = info.installer_hint {
                    host.log(&format!("wykryto: {hint}"));
                }
                if !info.import_dlls.is_empty() {
                    let dlls: Vec<&str> = info.import_dlls.iter().take(16).map(|s| s.as_str()).collect();
                    let suffix = if info.import_dlls.len() > 16 { ", ..." } else { "" };
                    host.log(&format!("importy DLL ({}): {}{suffix}", info.import_dlls.len(), dlls.join(", ")));
                }
                Some(info.clone())
            }
            Err(e) => {
                host.log(&format!("[err] {exe_name}: {e}"));
                return Err(e.clone());
            }
        };
        let target_base = if let Some(ref info) = info_ok {
            if !info.has_relocs && info.image_base >= 0x10000 && (info.machine != 0x014c || info.image_base < 0xf000_0000) {
                info.image_base
            } else if info.machine == 0x014c {
                BASE32
            } else {
                BASE
            }
        } else {
            BASE
        };
        let mut mem = Mem::new_at(target_base);
        let img = pe::load(&file, &mut mem)?;
        let base = img.load_base;
        let heap_end = base + SIZE as u64 - (16 << 20);
        let stack_top = base + SIZE as u64 - (64 << 10);
        let return_sentinel = if !img.arch.is_64() {
            img.import_base - 4
        } else if base < 0x1_0000_0000 {
            0x0000_7fff_0000_0000
        } else {
            img.import_base - 4
        };
        let min_heap = if img.arch.is_64() { MIN_HEAP_OFFSET } else { MIN_HEAP_OFFSET_32 };
        let heap_offset = ((img.size.saturating_add(0x10_0000)) & !0xf_ffff).max(min_heap);
        let heap_start = base + heap_offset;
        if heap_start >= heap_end {
            return Err(format!("obraz programu ({} B) jest zbyt duży dla dostępnej pamięci", img.size));
        }
        std::fs::create_dir_all(drive.join("Temp")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(drive.join("Program Files")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(drive.join("Program Files (x86)")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(drive.join("Windows").join("System32")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(drive.join("Users").join("Public").join("Desktop")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(drive.join("Users").join("Public").join("Documents")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(drive.join("Users").join("Public").join("AppData").join("Roaming")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(drive.join("Users").join("Public").join("AppData").join("Local")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(drive.join("ProgramData")).map_err(|e| e.to_string())?;
        let (exe_win, cwd) = exe_win_path(&exe, &drive);
        let mut m = Machine {
            cpu: Cpu::new(),
            mem,
            img,
            host,
            drive,
            exe_host: exe,
            exe_win,
            cwd,
            exit: None,
            last_error: 0,
            heap_next: heap_start,
            free: BTreeMap::new(),
            sizes: HashMap::new(),
            handles: HashMap::new(),
            next_handle: 0x100,
            tls: vec![0; 1088],
            registry: HashMap::new(),
            environment: HashMap::new(),
            reg_keys: HashMap::new(),
            user: UserState::default(),
            gdi: GdiState::default(),
            queue: VecDeque::new(),
            static_strings: HashMap::new(),
            loaded_modules: HashMap::new(),
            virtual_modules: HashMap::new(),
            module_images: HashMap::new(),
            module_paths: HashMap::new(),
            proc_cache: HashMap::new(),
            next_module: 0x6000_0000,
            depth: 0,
            in_thread_depth: 0,
            thread_exit: None,
            _init_args: args.to_string(),
            unknown: Vec::new(),
            jit: None,
            start_instant: std::time::Instant::now(),
            paint_depth: 0,
            last_api: String::new(),
            logged_classes: Vec::new(),
            logged_dlls: Vec::new(),
            gdi_logged: false,
            preferred_arch: chosen_arch,
            last_refresh: std::time::Instant::now() - std::time::Duration::from_secs(1),
            write_count: 0,
            io_buf: Vec::new(),
            x86: None,
            base,
            heap_end,
            return_sentinel,
            peb: 0,
        };
        for i in 1..=3 {
            m.handles.insert(i, Handle::Std);
        }
        let cmd = format!("\"{}\" {}", m.exe_win, args);
        let cmd = cmd.trim_end();
        let w = m.new_wstr(cmd);
        m.static_strings.insert("cmdw", w);
        let a = m.alloc(cmd.len() as u64 + 1);
        m.mem.write_bytes(a, cmd.as_bytes());
        m.static_strings.insert("cmda", a);
        let env_arch = m.preferred_arch.unwrap_or(m.img.arch);
        let proc_arch = match env_arch {
            Arch::Arm64 => "PROCESSOR_ARCHITECTURE=ARM64",
            Arch::X64 => "PROCESSOR_ARCHITECTURE=AMD64",
            Arch::X86 => "PROCESSOR_ARCHITECTURE=x86",
        };
        let env = m.new_wstr_multi(&[
            "PATH=C:\\Windows\\System32;C:\\Windows",
            "SystemRoot=C:\\Windows",
            "WINDIR=C:\\Windows",
            "TEMP=C:\\Temp",
            "TMP=C:\\Temp",
            "ProgramFiles=C:\\Program Files",
            "ProgramFiles(x86)=C:\\Program Files (x86)",
            "USERPROFILE=C:\\Users\\Public",
            "APPDATA=C:\\Users\\Public\\AppData\\Roaming",
            proc_arch,
        ]);
        m.static_strings.insert("env", env);
        // Podmień importy DANYCH z msvcrt.dll (_fmode, _commode, _acmdln, _adjust_fdiv, ...) na prawdziwe zmienne w pamięci gościa.
        let main_exe_win = m.exe_win.clone();
        m.module_paths.insert(base, main_exe_win.clone());
        let short_exe = main_exe_win.rsplit(['\\', '/']).next().unwrap_or("app.exe").to_ascii_lowercase();
        m.loaded_modules.insert(short_exe, base);
        for sys in [
            "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll", "gdi32.dll",
            "advapi32.dll", "shell32.dll", "shlwapi.dll", "ole32.dll", "oleaut32.dll",
            "comctl32.dll", "comdlg32.dll", "version.dll", "uxtheme.dll", "msvcrt.dll",
        ] {
            m.next_module += 0x1_0000;
            let h = m.next_module;
            m.loaded_modules.insert(sys.to_string(), h);
            m.virtual_modules.insert(h, sys.to_string());
            m.module_paths.insert(h, format!("C:\\Windows\\System32\\{sys}"));
        }
        let exea = m.alloc(m.exe_win.len() as u64 + 1);
        let exea_bytes = m.exe_win.as_bytes().to_vec();
        m.mem.write_bytes(exea, &exea_bytes);
        m.static_strings.insert("exea", exea);
        let exew = m.new_wstr(&main_exe_win);
        m.static_strings.insert("exew", exew);
        let crt_vars: Vec<(usize, String)> = m.img.imports.iter().enumerate()
            .filter(|(_, (dll, name))| {
                (dll.starts_with("msvcrt") || dll.starts_with("msvcr") || dll.starts_with("ucrtbase") || dll.starts_with("api-ms-win-crt-"))
                    && matches!(
                        name.as_str(),
                        "_fmode" | "_commode" | "_acmdln" | "_wcmdln" | "_adjust_fdiv"
                        | "_initenv" | "_winitenv" | "__initenv" | "__winitenv"
                        | "__argc" | "__argv" | "__wargv" | "_environ" | "_wenviron"
                        | "_pgmptr" | "_wpgmptr" | "_iob" | "_timezone" | "_daylight"
                    )
            })
            .map(|(i, (_, n))| (i, n.clone()))
            .collect();
        for (idx, name) in crt_vars {
            let slot = m.img.iat_slots[idx];
            let p = m.alloc(if name == "_iob" { 256 } else { 16 });
            match name.as_str() {
                "_acmdln" => {
                    let cmda = m.static_strings["cmda"];
                    m.wptr(p, cmda);
                }
                "_wcmdln" => {
                    let cmdw = m.static_strings["cmdw"];
                    m.wptr(p, cmdw);
                }
                "_pgmptr" => { m.wptr(p, exea); }
                "_wpgmptr" => { m.wptr(p, exew); }
                "__argc" => m.mem.w32(p, 1),
                "__argv" => {
                    let argv = m.alloc(16);
                    let cmda = m.static_strings["cmda"];
                    m.wptr(argv, cmda);
                    m.wptr(p, argv);
                }
                "__wargv" => {
                    let argv = m.alloc(16);
                    let cmdw = m.static_strings["cmdw"];
                    m.wptr(argv, cmdw);
                    m.wptr(p, argv);
                }
                "_environ" | "_initenv" | "__initenv" => {
                    let envp = m.alloc(16);
                    m.wptr(p, envp);
                }
                "_wenviron" | "_winitenv" | "__winitenv" => {
                    let envp = m.alloc(16);
                    m.wptr(p, envp);
                }
                _ => {}
            }
            m.wptr(slot, p);
        }
        // TEB i PEB
        let teb = m.alloc(0x2000);
        let peb = m.alloc(0x1000);
        let tls_array = m.alloc(0x1000);
        let params = m.alloc(0x1000);
        m.peb = peb;
        if m.img.arch.is_64() {
            m.mem.w64(teb + 8, stack_top);
            m.mem.w64(teb + 0x10, stack_top - (8 << 20));
            m.mem.w64(teb + 0x30, teb);
            m.mem.w64(teb + 0x40, 1000);
            m.mem.w64(teb + 0x48, 1001);
            m.mem.w64(teb + 0x58, tls_array);
            m.mem.w64(teb + 0x60, peb);
            m.mem.w64(peb + 0x10, base);
            m.mem.w64(peb + 0x20, params);
        } else {
            // Układ TEB / PEB dla Windows x86 (32-bit)
            m.mem.w32(teb, 0xffff_ffff); // koniec łańcucha SEH
            m.mem.w32(teb + 4, stack_top as u32);
            m.mem.w32(teb + 8, (stack_top - (8 << 20)) as u32);
            m.mem.w32(teb + 0x18, teb as u32);
            m.mem.w32(teb + 0x20, 1000);
            m.mem.w32(teb + 0x24, 1001);
            m.mem.w32(teb + 0x2c, tls_array as u32);
            m.mem.w32(teb + 0x30, peb as u32);
            m.mem.w32(peb + 0x08, base as u32);
            m.mem.w32(peb + 0x10, params as u32);
        }
        // Standardowe klucze rejestru
        let wbytes = |s: &str| -> Vec<u8> {
            s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect()
        };
        m.registry.insert("80000002\\software\\microsoft\\windows\\currentversion\\".into(), (0, Vec::new()));
        m.registry.insert("80000002\\software\\microsoft\\windows\\currentversion\\programfilesdir".into(), (1, wbytes("C:\\Program Files")));
        m.registry.insert("80000002\\software\\microsoft\\windows\\currentversion\\programfilesdir (x86)".into(), (1, wbytes("C:\\Program Files (x86)")));
        m.registry.insert("80000002\\software\\microsoft\\windows\\currentversion\\commonfilesdir".into(), (1, wbytes("C:\\Program Files\\Common Files")));
        m.registry.insert("80000002\\software\\microsoft\\windows\\currentversion\\productname".into(), (1, wbytes("Windows 10 Pro")));
        m.registry.insert("80000002\\software\\microsoft\\windows\\currentversion\\currentversion".into(), (1, wbytes("6.3")));
        m.registry.insert("80000002\\software\\microsoft\\windows\\currentversion\\currentbuild".into(), (1, wbytes("19045")));
        m.registry.insert("80000002\\software\\microsoft\\windows nt\\currentversion\\".into(), (0, Vec::new()));
        m.registry.insert("80000002\\software\\microsoft\\windows nt\\currentversion\\productname".into(), (1, wbytes("Windows 10 Pro")));
        m.registry.insert("80000002\\software\\microsoft\\windows nt\\currentversion\\currentversion".into(), (1, wbytes("6.3")));
        m.registry.insert("80000002\\software\\microsoft\\windows nt\\currentversion\\currentbuild".into(), (1, wbytes("19045")));
        m.registry.insert("80000002\\software\\microsoft\\windows nt\\currentversion\\systemroot".into(), (1, wbytes("C:\\Windows")));
        m.registry.insert("80000002\\software\\microsoft\\windows\\currentversion\\uninstall\\".into(), (0, Vec::new()));
        m.registry.insert("80000001\\software\\microsoft\\windows\\currentversion\\explorer\\shell folders\\desktop".into(), (1, wbytes("C:\\Users\\User\\Desktop")));
        m.registry.insert("80000001\\software\\microsoft\\windows\\currentversion\\explorer\\shell folders\\personal".into(), (1, wbytes("C:\\Users\\User\\Documents")));
        m.registry.insert("80000001\\software\\microsoft\\windows\\currentversion\\explorer\\shell folders\\appdata".into(), (1, wbytes("C:\\Users\\User\\AppData\\Roaming")));
        m.registry.insert("80000001\\software\\microsoft\\windows\\currentversion\\explorer\\shell folders\\local appdata".into(), (1, wbytes("C:\\Users\\User\\AppData\\Local")));
        match m.img.arch {
            Arch::Arm64 => {
                m.cpu.x[18] = teb;
                m.cpu.sp = stack_top;
            }
            Arch::X64 => {
                let mut x = X86Cpu::new(true);
                x.r[x86::RSP] = stack_top;
                x.gs_base = teb;
                m.x86 = Some(x);
            }
            Arch::X86 => {
                let mut x = X86Cpu::new(false);
                x.r[x86::RSP] = stack_top;
                x.fs_base = teb;
                m.x86 = Some(x);
            }
        }
        let dlg_n = pe::list_resources(&mut m.mem, m.img.resources, pe::RT_DIALOG).len();
        let menu_n = pe::list_resources(&mut m.mem, m.img.resources, pe::RT_MENU).len();
        let str_n = pe::list_resources(&mut m.mem, m.img.resources, pe::RT_STRING).len();
        let bmp_n = pe::list_resources(&mut m.mem, m.img.resources, pe::RT_BITMAP).len();
        let icon_n = pe::list_resources(&mut m.mem, m.img.resources, pe::RT_GROUP_ICON).len();
        m.host.log(&format!(
            "[load] arch={} entry={:#x} obraz={} B sterta={:#x} importy={} zasoby(dlg={dlg_n} menu={menu_n} str={str_n} bmp={bmp_n} ico={icon_n})",
            m.img.arch.name(),
            m.img.entry,
            m.img.size,
            m.heap_next,
            m.img.imports.len()
        ));
        Ok(m)
    }

    pub fn log_mode(&mut self, jit: bool) {
        self.host.log(if jit { "tryb: JIT" } else { "tryb: interpreter" });
        if let Some(pa) = self.preferred_arch {
            self.host.log(&format!("[arch] wybrana architektura: {}", pa.name()));
        } else if self.img.arch != Arch::Arm64 {
            self.host.log(&format!("[arch] aktywna warstwa: {} (interpreter CPU)", self.img.arch.name()));
        }
    }

    pub fn enable_jit(&mut self) -> bool {
        if self.img.arch != Arch::Arm64 {
            return false;
        }
        self.jit = Jit::new(self.img.size);
        self.jit.is_some()
    }

    pub fn run(&mut self) -> Result<u32, String> {
        if let Some(tls) = self.img.tls.clone() {
            let init_sz = tls.end_va.saturating_sub(tls.start_va);
            let total = init_sz.saturating_add(tls.size_of_zero_fill as u64).max(64);
            let tls_blk = self.alloc(total);
            if tls_blk != 0 && init_sz > 0 && self.mem.is_valid_range(tls.start_va, init_sz as usize) {
                let data = self.mem.bytes(tls.start_va, init_sz as usize).to_vec();
                self.mem.write_bytes(tls_blk, &data);
            }
            let tls_array = self.rptr(if self.img.arch.is_64() { self.peb.wrapping_sub(0x1000) } else { 0 });
            let _ = tls_array;
            if tls.index_va != 0 && self.mem.is_valid_range(tls.index_va, 4) {
                self.mem.w32(tls.index_va, 0);
            }
            if tls_blk != 0 {
                let teb = match self.img.arch {
                    Arch::Arm64 => self.cpu.x[18],
                    Arch::X64 => self.x86.as_ref().map_or(0, |x| x.gs_base),
                    Arch::X86 => self.x86.as_ref().map_or(0, |x| x.fs_base),
                };
                if teb != 0 {
                    let arr_ptr = self.rptr(teb + if self.img.arch.is_64() { 0x58 } else { 0x2c });
                    if arr_ptr != 0 {
                        self.wptr(arr_ptr, tls_blk);
                    }
                }
            }
            let base = self.base;
            for cb in tls.callbacks {
                if self.exit.is_some() { break; }
                let _ = self.call(cb, &[base, 1, 0])?;
            }
        }
        let peb = self.peb;
        let r = if self.img.entry != 0 {
            self.call(self.img.entry, &[peb])?
        } else {
            0
        };
        let code = self.exit.unwrap_or(r as u32);
        if let Some(j) = &self.jit {
            let line = format!("bloki JIT: {}", j.blocks);
            self.host.log(&line);
        }
        let count = self.x86.as_ref().map_or(self.cpu.count, |x| x.count);
        let elapsed_ms = self.start_instant.elapsed().as_millis();
        if self.write_count > 25 {
            self.host.log(&format!("[fs] zapisano łącznie {} plików", self.write_count));
        }
        self.host.log(&format!("[exit] kod={code} czas={elapsed_ms} ms instrukcje={count}"));
        Ok(code)
    }

    fn stack_arg(&mut self, idx: usize) -> u64 {
        match self.img.arch {
            Arch::Arm64 => self.mem.u64(self.cpu.sp + 8 * (idx.saturating_sub(8)) as u64),
            Arch::X64 => {
                let sp = self.x86.as_ref().unwrap().r[x86::RSP];
                self.mem.u64(sp + 0x28 + 8 * (idx.saturating_sub(4)) as u64)
            }
            Arch::X86 => {
                let sp = self.x86.as_ref().unwrap().r[x86::RSP];
                self.mem.u32(sp + 4 + 4 * idx as u64) as u64
            }
        }
    }

    fn call(&mut self, addr: u64, args: &[u64]) -> Result<u64, String> {
        if addr == 0 { return Ok(0); }
        if addr == user32::DEF_CONTROL_WNDPROC {
            let msg = args.get(1).copied().unwrap_or(0) as u32;
            return Ok(match msg {
                WM_NCCREATE | WM_ERASEBKGND => 1,
                _ => 0,
            });
        }
        self.depth += 1;
        if self.depth > 64 {
            self.depth -= 1;
            return Err(format!("zbyt głęboka rekurencja wywołań (ostatnie API: {})", self.last_api));
        }
        let res = match self.img.arch {
            Arch::Arm64 => self.call_arm64(addr, args),
            Arch::X64 => self.call_x64(addr, args),
            Arch::X86 => self.call_x86(addr, args),
        };
        self.depth -= 1;
        res
    }

    fn call_arm64(&mut self, addr: u64, args: &[u64]) -> Result<u64, String> {
        let saved = self.cpu.clone();
        self.cpu.x[..args.len()].copy_from_slice(args);
        self.cpu.x[30] = self.return_sentinel;
        self.cpu.sp = (self.cpu.sp.saturating_sub(0x100)) & !0xf;
        self.cpu.pc = addr;
        while self.exit.is_none() && self.thread_exit.is_none() && self.cpu.pc != self.return_sentinel {
            let imp_end = self.img.import_base + 4 * self.img.imports.len() as u64;
            if self.cpu.pc >= self.img.import_base && self.cpu.pc < imp_end {
                let k = ((self.cpu.pc - self.img.import_base) / 4) as usize;
                let (dll, name) = self.img.imports.get(k).cloned().ok_or_else(|| {
                    format!("skok w nieznane miejsce (pc {:#x}, ostatnie API: {})", self.cpu.pc, self.last_api)
                })?;
                let ret = self.cpu.x[30];
                let a: [u64; 8] = self.cpu.x[..8].try_into().unwrap();
                self.last_api = format!("{dll}!{name}");
                let r = self.api(&dll, &name, a)?;
                self.cpu.x[0] = r;
                self.cpu.pc = ret;
            } else if !self.jit.as_mut().is_some_and(|j| j.run(&mut self.cpu, &mut self.mem)) {
                if let Err(e) = self.cpu.step(&mut self.mem) {
                    return Err(format!("{e} (pc {:#x}, ostatnie API: {}, instrukcje: {})", self.cpu.pc, self.last_api, self.cpu.count));
                }
            }
            if let Some(a) = self.mem.fault {
                return Err(format!("błędny dostęp do pamięci: {a:#x} (pc {:#x}, ostatnie API: {}, instrukcje: {})", self.cpu.pc, self.last_api, self.cpu.count));
            }
        }
        let result = self.thread_exit.map_or(self.cpu.x[0], |c| c as u64);
        let count = self.cpu.count;
        self.cpu = saved;
        self.cpu.count = count;
        Ok(result)
    }

    fn call_x64(&mut self, addr: u64, args: &[u64]) -> Result<u64, String> {
        let saved = self.x86.as_ref().unwrap().clone();
        {
            let cpu = self.x86.as_mut().unwrap();
            let mut sp = (cpu.r[x86::RSP].saturating_sub(0x40)) & !0xf;
            for (i, &arg) in args.iter().enumerate() {
                match i {
                    0 => cpu.r[x86::RCX] = arg,
                    1 => cpu.r[x86::RDX] = arg,
                    2 => cpu.r[x86::R8] = arg,
                    3 => cpu.r[x86::R9] = arg,
                    _ => {
                        self.mem.w64(sp + 0x20 + 8 * (i - 4) as u64, arg);
                    }
                }
            }
            sp -= 8;
            self.mem.w64(sp, self.return_sentinel);
            cpu.r[x86::RSP] = sp;
            cpu.rip = addr;
        }
        while self.exit.is_none() && self.thread_exit.is_none() && self.x86.as_ref().unwrap().rip != self.return_sentinel {
            let rip = self.x86.as_ref().unwrap().rip;
            let imp_end = self.img.import_base + 4 * self.img.imports.len() as u64;
            if rip >= self.img.import_base && rip < imp_end {
                let k = ((rip - self.img.import_base) / 4) as usize;
                let (dll, name) = self.img.imports.get(k).cloned().ok_or_else(|| {
                    format!("skok w nieznane miejsce x64 (rip {rip:#x}, ostatnie API: {})", self.last_api)
                })?;
                let sp = self.x86.as_ref().unwrap().r[x86::RSP];
                let ret = self.mem.u64(sp);
                let a = {
                    let c = self.x86.as_ref().unwrap();
                    [
                        c.r[x86::RCX],
                        c.r[x86::RDX],
                        c.r[x86::R8],
                        c.r[x86::R9],
                        self.mem.u64(sp + 0x28),
                        self.mem.u64(sp + 0x30),
                        self.mem.u64(sp + 0x38),
                        self.mem.u64(sp + 0x40),
                    ]
                };
                self.last_api = format!("{dll}!{name}");
                let r = self.api(&dll, &name, a)?;
                let cpu = self.x86.as_mut().unwrap();
                cpu.r[x86::RAX] = r;
                cpu.r[x86::RSP] = sp.wrapping_add(8);
                cpu.rip = ret;
            } else {
                let mut cpu = self.x86.take().unwrap();
                let res = cpu.step(&mut self.mem);
                let count = cpu.count;
                let pc = cpu.rip;
                self.x86 = Some(cpu);
                if let Err(e) = res {
                    return Err(format!("{e} (rip {pc:#x}, ostatnie API: {}, instrukcje: {count})", self.last_api));
                }
            }
            if let Some(a) = self.mem.fault {
                let c = self.x86.as_ref().unwrap();
                return Err(format!("błędny dostęp do pamięci: {a:#x} (rip {:#x}, ostatnie API: {}, instrukcje: {})", c.rip, self.last_api, c.count));
            }
        }
        let result = self.thread_exit.map_or(self.x86.as_ref().unwrap().r[x86::RAX], |c| c as u64);
        let count = self.x86.as_ref().unwrap().count;
        let mut restored = saved;
        restored.count = count;
        self.x86 = Some(restored);
        Ok(result)
    }

    fn call_x86(&mut self, addr: u64, args: &[u64]) -> Result<u64, String> {
        let saved = self.x86.as_ref().unwrap().clone();
        {
            let cpu = self.x86.as_mut().unwrap();
            let mut sp = (cpu.r[x86::RSP].saturating_sub(0x40)) & !0xf;
            for &arg in args.iter().rev() {
                sp = sp.wrapping_sub(4);
                self.mem.w32(sp, arg as u32);
            }
            sp = sp.wrapping_sub(4);
            self.mem.w32(sp, self.return_sentinel as u32);
            cpu.r[x86::RSP] = sp;
            cpu.rip = addr & 0xffff_ffff;
        }
        while self.exit.is_none() && self.thread_exit.is_none() && self.x86.as_ref().unwrap().rip != self.return_sentinel {
            let eip = self.x86.as_ref().unwrap().rip;
            let imp_end = self.img.import_base + 4 * self.img.imports.len() as u64;
            if eip >= self.img.import_base && eip < imp_end {
                let k = ((eip - self.img.import_base) / 4) as usize;
                let (dll, name) = self.img.imports.get(k).cloned().ok_or_else(|| {
                    format!("skok w nieznane miejsce x86 (eip {eip:#x}, ostatnie API: {})", self.last_api)
                })?;
                let sp = self.x86.as_ref().unwrap().r[x86::RSP];
                let ret = self.mem.u32(sp) as u64;
                let a = [
                    self.mem.u32(sp + 4) as u64,
                    self.mem.u32(sp + 8) as u64,
                    self.mem.u32(sp + 12) as u64,
                    self.mem.u32(sp + 16) as u64,
                    self.mem.u32(sp + 20) as u64,
                    self.mem.u32(sp + 24) as u64,
                    self.mem.u32(sp + 28) as u64,
                    self.mem.u32(sp + 32) as u64,
                ];
                self.last_api = format!("{dll}!{name}");
                let r = self.api(&dll, &name, a)?;
                let is_cdecl = dll.starts_with("msvcrt")
                    || dll.starts_with("vcruntime")
                    || dll.starts_with("ucrtbase")
                    || dll.starts_with("msvcr")
                    || dll.starts_with("api-ms-win-crt-");
                let pop = if is_cdecl { 4 } else { 4 + 4 * stdcall_argc(&name) as u64 };
                let cpu = self.x86.as_mut().unwrap();
                cpu.r[x86::RAX] = r & 0xffff_ffff;
                cpu.r[x86::RDX] = (r >> 32) & 0xffff_ffff;
                cpu.r[x86::RSP] = (sp.wrapping_add(pop)) & 0xffff_ffff;
                cpu.rip = ret;
            } else {
                let mut cpu = self.x86.take().unwrap();
                let res = cpu.step(&mut self.mem);
                let count = cpu.count;
                let pc = cpu.rip;
                self.x86 = Some(cpu);
                if let Err(e) = res {
                    return Err(format!("{e} (eip {pc:#x}, ostatnie API: {}, instrukcje: {count})", self.last_api));
                }
            }
            if let Some(a) = self.mem.fault {
                let c = self.x86.as_ref().unwrap();
                return Err(format!("błędny dostęp do pamięci: {a:#x} (eip {:#x}, ostatnie API: {}, instrukcje: {})", c.rip, self.last_api, c.count));
            }
        }
        let result = self.thread_exit.map_or(self.x86.as_ref().unwrap().r[x86::RAX] & 0xffff_ffff, |c| c as u64);
        let count = self.x86.as_ref().unwrap().count;
        let mut restored = saved;
        restored.count = count;
        self.x86 = Some(restored);
        Ok(result)
    }

    // ---- sterta ----

    fn alloc(&mut self, size: u64) -> u64 {
        if size > 1 << 30 { return 0; }
        let n = (size.max(1) + 15) & !15;
        let n = if n > 4096 { (n + 4095) & !4095 } else { n };
        let p = match self.free.get_mut(&n).and_then(|v| v.pop()) {
            Some(p) => p,
            None => {
                if self.heap_next + n > self.heap_end { return 0; }
                let p = self.heap_next;
                self.heap_next += n;
                p
            }
        };
        self.sizes.insert(p, n);
        self.mem.fill(p, n as usize, 0);
        p
    }

    fn release(&mut self, p: u64) {
        if let Some(n) = self.sizes.remove(&p) {
            self.free.entry(n).or_default().push(p);
        }
    }

    fn realloc(&mut self, p: u64, size: u64) -> u64 {
        let old = self.sizes.get(&p).copied().unwrap_or(0);
        if size <= old { return p; }
        let q = self.alloc(size);
        if q != 0 && p != 0 {
            self.mem.copy(q, p, old as usize);
            self.release(p);
        }
        q
    }

    fn alloc_aligned(&mut self, size: u64, align: u64) -> u64 {
        let align = align.max(4096);
        let cur = self.heap_next;
        let aligned = (cur + align - 1) & !(align - 1);
        let end = aligned.saturating_add((size.max(4096) + 4095) & !4095);
        if end > self.heap_end { return 0; }
        self.heap_next = end;
        self.sizes.insert(aligned, end - aligned);
        self.mem.fill(aligned, (end - aligned) as usize, 0);
        aligned
    }

    fn new_cstr(&mut self, s: &str) -> u64 {
        let b = s.as_bytes();
        let p = self.alloc(b.len() as u64 + 1);
        if p != 0 { self.mem.write_bytes(p, b); }
        p
    }

    fn new_wstr(&mut self, s: &str) -> u64 {
        let n = s.encode_utf16().count() + 1;
        let p = self.alloc(2 * n as u64);
        self.mem.put_wstr(p, s, n);
        p
    }

    fn new_wstr_multi(&mut self, entries: &[&str]) -> u64 {
        let mut units = Vec::new();
        for e in entries {
            units.extend(e.encode_utf16());
            units.push(0);
        }
        units.push(0);
        let p = self.alloc(2 * units.len() as u64);
        for (i, u) in units.iter().enumerate() {
            self.mem.w16(p + 2 * i as u64, *u);
        }
        p
    }

    fn cstr(&mut self, mut a: u64) -> String {
        let mut v = Vec::new();
        while a != 0 && v.len() < 4096 {
            let b = self.mem.read(a, 1) as u8;
            if b == 0 { break; }
            v.push(b);
            a += 1;
        }
        String::from_utf8_lossy(&v).into_owned()
    }

    fn put_cstr(&mut self, a: u64, s: &str, cap: usize) -> usize {
        if a == 0 || cap == 0 { return 0; }
        let b = s.as_bytes();
        let n = b.len().min(cap - 1);
        self.mem.write_bytes(a, &b[..n]);
        self.mem.write(a + n as u64, 1, 0);
        n
    }

    fn str_or_int_res(&mut self, p: u64) -> (Option<u32>, Option<String>) {
        if p == 0 {
            (None, None)
        } else if p <= 0xffff {
            (Some(p as u32), None)
        } else {
            (None, Some(self.mem.try_wstr(p).unwrap_or_default()))
        }
    }

    fn is_virtual_system_dll(short: &str) -> bool {
        if short.starts_with("api-ms-win-") || short.starts_with("ext-ms-win-") {
            return true;
        }
        let stem = short.strip_suffix(".dll").unwrap_or(short);
        matches!(
            stem,
            "kernel32" | "kernelbase" | "ntdll" | "user32" | "gdi32" | "advapi32"
            | "shell32" | "shlwapi" | "ole32" | "oleaut32" | "comctl32" | "comdlg32"
            | "version" | "uxtheme" | "msvcrt" | "ucrtbase" | "vcruntime140" | "vcruntime140_1"
            | "msvcp140" | "winmm" | "ws2_32" | "wsock32" | "iphlpapi" | "crypt32"
            | "bcrypt" | "secur32" | "userenv" | "netapi32" | "psapi" | "dbghelp"
            | "imm32" | "winspool" | "rpcrt4" | "mpr" | "setupapi" | "wininet"
            | "winhttp" | "dwmapi" | "msimg32" | "gdiplus" | "oleacc" | "usp10"
            | "riched20" | "msftedit" | "shfolder" | "imagehlp" | "cabinet" | "lz32"
            | "msi" | "wtsapi32" | "powrprof" | "propsys" | "olepro32" | "urlmon"
        )
    }

    fn is_core_emulated_dll(short: &str) -> bool {
        if short.starts_with("api-ms-win-") || short.starts_with("ext-ms-win-") {
            return true;
        }
        let stem = short.strip_suffix(".dll").unwrap_or(short);
        matches!(
            stem,
            "kernel32" | "kernelbase" | "ntdll" | "user32" | "gdi32" | "advapi32"
            | "shell32" | "shlwapi" | "ole32" | "oleaut32" | "comctl32" | "comdlg32"
            | "version" | "uxtheme"
        )
    }

    fn resolve_dll_path(&self, raw: &str) -> Option<(String, PathBuf)> {
        let mut candidates = Vec::new();
        let has_sep = raw.contains('\\') || raw.contains('/');
        let with_ext = if raw.to_ascii_lowercase().ends_with(".dll") || raw.to_ascii_lowercase().ends_with(".exe") {
            raw.to_string()
        } else {
            format!("{raw}.dll")
        };
        if has_sep {
            candidates.push(fs::normalize(&with_ext, &self.cwd));
        } else {
            candidates.push(fs::normalize(&format!("{}\\{with_ext}", self.cwd), &self.cwd));
            candidates.push(fs::normalize(&format!("C:\\Windows\\System32\\{with_ext}"), &self.cwd));
            candidates.push(fs::normalize(&format!("C:\\Windows\\{with_ext}"), &self.cwd));
        }
        for win in candidates {
            let hp = fs::host_path(&self.drive, &win);
            if hp.is_file() {
                return Some((win, hp));
            }
        }
        None
    }

    fn load_library_ex(&mut self, ptr: u64, is_wide: bool, flags: u64) -> Result<u64, String> {
        let s = if is_wide {
            let wide = self.mem.try_wstr(ptr).unwrap_or_default();
            let narrow = self.mem.try_cstr(ptr).unwrap_or_default();
            let narrow_lower = narrow.to_ascii_lowercase();
            let narrow_is_dll = narrow_lower.ends_with(".dll")
                && narrow.bytes().all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace());
            let wide_is_plain = wide.is_ascii()
                && wide.bytes().all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace());
            if narrow_is_dll && !wide_is_plain { narrow } else { wide }
        } else {
            self.mem.try_cstr(ptr).unwrap_or_default()
        }.trim().to_ascii_lowercase();
        if s.is_empty() {
            return Ok(self.fail(126, 0));
        }
        let short_raw = s.rsplit(['\\', '/']).next().unwrap_or(&s).to_string();
        let short = if short_raw.contains('.') { short_raw } else { format!("{short_raw}.dll") };
        if let Some(&h) = self.loaded_modules.get(&short) {
            return Ok(h);
        }
        let has_explicit_non_sys = (s.contains('\\') || s.contains('/'))
            && !s.starts_with("c:\\windows\\");
        if has_explicit_non_sys || !Self::is_core_emulated_dll(&short) {
            if let Some((win_path, host_path)) = self.resolve_dll_path(&s) {
                if let Ok((bytes, total_len, overlay_head)) = pe::read_pe_bytes(&host_path) {
                    if let Ok(info) = pe::inspect_with_len(&bytes, total_len, &overlay_head) {
                        let same_arch = matches!(
                            (self.img.arch, info.machine),
                            (Arch::Arm64, 0xaa64) | (Arch::X64, 0x8664) | (Arch::X86, 0x014c)
                        );
                        let as_datafile = (flags & 0x0000_0002) != 0;
                        if same_arch || as_datafile {
                            let mod_base = self.alloc_aligned(info.size_of_image as u64, 0x1_0000);
                            if mod_base != 0 {
                                let imp_start = self.img.imports.len();
                                if let Ok(dll_img) = pe::load_at_ex(&bytes, &mut self.mem, mod_base, self.img.import_base, imp_start) {
                                    self.img.imports.extend(dll_img.imports.clone());
                                    self.img.iat_slots.extend(dll_img.iat_slots.clone());
                                    let entry = dll_img.entry;
                                    self.loaded_modules.insert(short.clone(), mod_base);
                                    self.module_images.insert(mod_base, dll_img);
                                    self.module_paths.insert(mod_base, win_path.clone());
                                    if !self.logged_dlls.iter().any(|d| d == &short) {
                                        self.logged_dlls.push(short.clone());
                                        self.host.log(&format!("[dll] załadowano {short} @ {mod_base:#x}"));
                                    }
                                    if entry != 0 && (flags & 0x0000_0003) == 0 {
                                        let _ = self.call(entry, &[mod_base, 1, 0])?;
                                    }
                                    return Ok(mod_base);
                                }
                            }
                        }
                    }
                }
            }
        }
        let ok = Self::is_virtual_system_dll(&short);
        if !self.logged_dlls.iter().any(|d| d == &short) && self.logged_dlls.len() < 40 {
            self.logged_dlls.push(short.clone());
            self.host.log(&format!("[dll] {short} -> {}", if ok { "ok" } else { "brak" }));
        }
        if ok {
            let h = *self.loaded_modules.entry(short.clone()).or_insert_with(|| {
                self.next_module += 0x1_0000;
                self.next_module
            });
            self.virtual_modules.insert(h, short.clone());
            self.module_paths.entry(h).or_insert_with(|| format!("C:\\Windows\\System32\\{short}"));
            Ok(h)
        } else {
            Ok(self.fail(126, 0))
        }
    }

    fn get_proc_address(&mut self, hmod: u64, proc_arg: u64, depth: u32) -> Result<u64, String> {
        if depth > 8 || proc_arg == 0 { return Ok(self.fail(127, 0)); }
        let is_ord = proc_arg <= 0xffff;
        let ord = is_ord.then_some(proc_arg as u16);
        let name = if is_ord {
            format!("#{proc_arg}")
        } else {
            self.mem.try_cstr(proc_arg).unwrap_or_default()
        };
        if name.is_empty() { return Ok(self.fail(127, 0)); }

        let target_img = if hmod == 0 || hmod == self.base {
            Some(&self.img)
        } else {
            self.module_images.get(&hmod)
        };
        if let Some(img) = target_img {
            if let Some(va) = ord.and_then(|o| img.exports.ordinals.get(&o).copied()) {
                self.last_error = 0;
                return Ok(va);
            }
            if let Some(va) = img.exports.names.get(&name).copied() {
                self.last_error = 0;
                return Ok(va);
            }
            let fwd = ord.and_then(|o| img.exports.forwarded_ordinals.get(&o).cloned())
                .or_else(|| img.exports.forwarded_names.get(&name).cloned());
            if let Some(fwd_str) = fwd {
                if let Some((tdll, tsym)) = fwd_str.split_once('.') {
                    let dll_name = format!("{}.dll", tdll.to_ascii_lowercase());
                    let p_dll = self.new_cstr(&dll_name);
                    let th = self.load_library_ex(p_dll, false, 0)?;
                    self.release(p_dll);
                    if th != 0 {
                        let p_sym = self.new_cstr(tsym);
                        let res = self.get_proc_address(th, p_sym, depth + 1)?;
                        self.release(p_sym);
                        return Ok(res);
                    }
                }
            }
            return Ok(self.fail(127, 0));
        }

        if let Some(dll_name) = self.virtual_modules.get(&hmod).cloned() {
            if is_known_api(&name) {
                if let Some(&cached) = self.proc_cache.get(&(hmod, name.clone())) {
                    self.last_error = 0;
                    return Ok(cached);
                }
                let thunk = self.img.import_base + 4 * self.img.imports.len() as u64;
                self.img.imports.push((dll_name, name.clone()));
                self.proc_cache.insert((hmod, name), thunk);
                self.last_error = 0;
                return Ok(thunk);
            }
        }
        Ok(self.fail(127, 0))
    }

    fn split_cmd_line(cmd: &str) -> (String, String) {
        let s = cmd.trim_start();
        if let Some(rest) = s.strip_prefix('"') {
            if let Some(end) = rest.find('"') {
                return (rest[..end].to_string(), rest[end + 1..].trim_start().to_string());
            }
        }
        match s.split_once(char::is_whitespace) {
            Some((a, b)) => (a.to_string(), b.trim_start().to_string()),
            None => (s.to_string(), String::new()),
        }
    }

    fn spawn_child(&mut self, app_raw: &str, cmd_raw: &str) -> Result<Option<u32>, String> {
        let (cmd_exe, cmd_tail) = Self::split_cmd_line(cmd_raw);
        let prog_raw = if !app_raw.is_empty() { app_raw.to_string() } else { cmd_exe.clone() };
        let args_str = if !app_raw.is_empty() {
            if cmd_raw.trim_start().starts_with('"') || !cmd_tail.is_empty() { cmd_tail } else { cmd_raw.to_string() }
        } else {
            cmd_tail
        };
        let short = prog_raw.rsplit(['\\', '/']).next().unwrap_or("").to_ascii_lowercase();
        if short == "cmd.exe" || short == "cmd" {
            self.host.log(&format!("[proc] cmd: {args_str}"));
            return Ok(Some(0));
        }
        let with_ext = if prog_raw.to_ascii_lowercase().ends_with(".exe") {
            prog_raw.clone()
        } else {
            format!("{prog_raw}.exe")
        };
        let mut candidates = vec![fs::normalize(&prog_raw, &self.cwd), fs::normalize(&with_ext, &self.cwd)];
        if !prog_raw.contains('\\') && !prog_raw.contains('/') {
            candidates.push(fs::normalize(&format!("C:\\Windows\\System32\\{with_ext}"), &self.cwd));
        }
        let host_exe = candidates.into_iter()
            .map(|w| fs::host_path(&self.drive, &w))
            .find(|hp| hp.is_file());
        let Some(host_exe) = host_exe else {
            self.host.log(&format!("[proc] nie znaleziono programu: {prog_raw}"));
            return Ok(None);
        };
        self.host.log(&format!("[proc] uruchomienie potomne: {} {args_str}", host_exe.display()));
        let mut child = Machine::new(host_exe, self.drive.clone(), &args_str, &mut *self.host)?;
        if self.jit.is_some() { let _ = child.enable_jit(); }
        let code = child.run()?;
        self.host.log(&format!("[proc] zakonczono z kodem {code}"));
        Ok(Some(code))
    }

    fn run_thread(&mut self, start: u64, param: u64) -> Result<u32, String> {
        if start == 0 { return Ok(0); }
        self.in_thread_depth += 1;
        let saved_exit = self.thread_exit.take();
        let res = self.call(start, &[param]);
        let tcode = self.thread_exit.take();
        self.thread_exit = saved_exit;
        self.in_thread_depth -= 1;
        let r = res?;
        Ok(tcode.unwrap_or(r as u32))
    }

    fn ini_read(&self, file_win: &str, section: &str, key: Option<&str>) -> Option<String> {
        let hp = fs::host_path(&self.drive, &fs::normalize(file_win, &self.cwd));
        let txt = std::fs::read_to_string(hp).ok()?;
        let want_sec = section.trim().to_ascii_lowercase();
        let mut in_sec = false;
        let mut keys = Vec::new();
        for raw in txt.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') { continue; }
            if line.starts_with('[') && line.ends_with(']') {
                in_sec = line[1..line.len()-1].trim().to_ascii_lowercase() == want_sec;
                continue;
            }
            if in_sec {
                if let Some((k, v)) = line.split_once('=') {
                    let kt = k.trim();
                    if let Some(target_key) = key {
                        if kt.eq_ignore_ascii_case(target_key.trim()) {
                            return Some(v.trim().to_string());
                        }
                    } else {
                        keys.push(kt.to_string());
                    }
                }
            }
        }
        if key.is_none() && !keys.is_empty() { Some(keys.join("\0")) } else { None }
    }

    fn ini_write(&self, file_win: &str, section: &str, key: Option<&str>, val: Option<&str>) -> bool {
        let hp = fs::host_path(&self.drive, &fs::normalize(file_win, &self.cwd));
        if let Some(parent) = hp.parent() { let _ = std::fs::create_dir_all(parent); }
        let existing = std::fs::read_to_string(&hp).unwrap_or_default();
        let want_sec = section.trim();
        let mut out = Vec::new();
        let mut in_sec = false;
        let mut sec_found = false;
        let mut key_written = false;
        for raw in existing.lines() {
            let t = raw.trim();
            if t.starts_with('[') && t.ends_with(']') {
                if in_sec && !key_written {
                    if let (Some(k), Some(v)) = (key, val) {
                        out.push(format!("{k}={v}"));
                        key_written = true;
                    }
                }
                in_sec = t[1..t.len()-1].trim().eq_ignore_ascii_case(want_sec);
                if in_sec {
                    sec_found = true;
                    if key.is_none() { continue; }
                }
                out.push(raw.to_string());
                continue;
            }
            if in_sec {
                if key.is_none() { continue; }
                if let Some((k, _)) = t.split_once('=') {
                    if let Some(target) = key {
                        if k.trim().eq_ignore_ascii_case(target.trim()) {
                            if let Some(v) = val {
                                out.push(format!("{}={v}", k.trim()));
                            }
                            key_written = true;
                            continue;
                        }
                    }
                }
            }
            out.push(raw.to_string());
        }
        if !sec_found {
            if let (Some(k), Some(v)) = (key, val) {
                out.push(format!("[{want_sec}]"));
                out.push(format!("{k}={v}"));
            }
        } else if in_sec && !key_written {
            if let (Some(k), Some(v)) = (key, val) {
                out.push(format!("{k}={v}"));
            }
        }
        let body = if out.is_empty() { String::new() } else { format!("{}\r\n", out.join("\r\n")) };
        std::fs::write(hp, body).is_ok()
    }

    // ---- pliki ----

    fn path_str(&self, s: &str) -> (String, PathBuf) {
        let w = fs::normalize(s, &self.cwd);
        let h = if w.eq_ignore_ascii_case(&self.exe_win) {
            self.exe_host.clone()
        } else {
            fs::host_path(&self.drive, &w)
        };
        (w, h)
    }

    fn path(&mut self, p: u64) -> (String, PathBuf) {
        let s = self.mem.wstr(p);
        self.path_str(&s)
    }

    fn path_a(&mut self, p: u64) -> (String, PathBuf) {
        let s = self.cstr(p);
        self.path_str(&s)
    }

    fn add_handle(&mut self, h: Handle) -> u64 {
        self.next_handle += 4;
        self.handles.insert(self.next_handle, h);
        self.next_handle
    }

    fn fail(&mut self, code: u32, ret: u64) -> u64 {
        self.last_error = code;
        ret
    }

    fn io_fail(&mut self, e: std::io::Error, ret: u64) -> u64 {
        let code = match e.kind() {
            std::io::ErrorKind::NotFound => ERR_FILE_NOT_FOUND,
            std::io::ErrorKind::AlreadyExists => ERR_ALREADY_EXISTS,
            _ => ERR_ACCESS_DENIED,
        };
        self.fail(code, ret)
    }

    fn create_file(&mut self, a: [u64; 8]) -> u64 {
        let (win, path) = self.path(a[0]);
        self.create_file_resolved(win, path, a)
    }

    fn create_file_a(&mut self, a: [u64; 8]) -> u64 {
        let (win, path) = self.path_a(a[0]);
        self.create_file_resolved(win, path, a)
    }

    fn create_file_resolved(&mut self, win: String, path: PathBuf, a: [u64; 8]) -> u64 {
        let low = win.rsplit('\\').next().unwrap_or(&win).to_ascii_lowercase();
        if matches!(low.as_str(), "nul" | "con" | "conout$" | "conin$") {
            self.last_error = 0;
            return self.add_handle(Handle::Std);
        }
        let write = a[1] & (0x4000_0000 | 0x1000_0000) != 0;
        let disposition = a[4] as u32;
        if write && path == self.exe_host {
            return self.fail(ERR_ACCESS_DENIED, INVALID);
        }
        let existed = path.exists();
        if existed && path.is_dir() && !write {
            return match std::fs::File::open(&path) {
                Ok(f) => { self.last_error = 0; self.add_handle(Handle::File(f)) }
                Err(e) => self.io_fail(e, INVALID),
            };
        }
        let mut o = OpenOptions::new();
        o.read(true).write(write);
        match disposition {
            1 => { o.write(true).create_new(true); }
            2 => { o.write(true).create(true).truncate(true); }
            4 => { o.write(true).create(true); }
            5 => { o.write(true).truncate(true); }
            _ => {}
        }
        match o.open(&path) {
            Ok(f) => {
                if write {
                    self.write_count += 1;
                    if self.write_count <= 25 {
                        self.host.log(&format!("zapis: {win}"));
                    }
                }
                self.last_error = if existed && matches!(disposition, 2 | 4) { ERR_ALREADY_EXISTS } else { 0 };
                self.add_handle(Handle::File(f))
            }
            Err(e) => self.io_fail(e, INVALID),
        }
    }

    fn write_handle(&mut self, h: u64, data: &[u8]) -> bool {
        match self.handles.get_mut(&h) {
            Some(Handle::File(f)) => f.write_all(data).is_ok(),
            Some(Handle::Std) => {
                let s = String::from_utf8_lossy(data).into_owned();
                self.host.log(&s);
                true
            }
            _ => false,
        }
    }

    fn seek(&mut self, h: u64, off: i64, method: u64) -> Option<u64> {
        let Some(Handle::File(f)) = self.handles.get_mut(&h) else { return None };
        let from = match method {
            0 => SeekFrom::Start(off as u64),
            1 => SeekFrom::Current(off),
            _ => SeekFrom::End(off),
        };
        f.seek(from).ok()
    }

    fn wildcard_match(pat: &str, name: &str) -> bool {
        if pat == "*" || pat == "*.*" { return true; }
        let p: Vec<char> = pat.chars().collect();
        let s: Vec<char> = name.chars().collect();
        let (mut pi, mut si) = (0usize, 0usize);
        let (mut star, mut match_i) = (None, 0usize);
        while si < s.len() {
            if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
                pi += 1; si += 1;
            } else if pi < p.len() && p[pi] == '*' {
                star = Some(pi);
                match_i = si;
                pi += 1;
            } else if let Some(sp) = star {
                pi = sp + 1;
                match_i += 1;
                si = match_i;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == '*' { pi += 1; }
        pi == p.len()
    }

    fn find_data(&mut self, out: u64, e: &(String, bool, u64)) {
        if out == 0 { return; }
        self.mem.fill(out, 592, 0);
        self.mem.w32(out, if e.1 { 0x10 } else { 0x80 });
        self.mem.w32(out + 28, (e.2 >> 32) as u32);
        self.mem.w32(out + 32, e.2 as u32);
        self.mem.put_wstr(out + 44, &e.0, 260);
    }

    fn find_data_a(&mut self, out: u64, e: &(String, bool, u64)) {
        if out == 0 { return; }
        self.mem.fill(out, 320, 0);
        self.mem.w32(out, if e.1 { 0x10 } else { 0x80 });
        self.mem.w32(out + 28, (e.2 >> 32) as u32);
        self.mem.w32(out + 32, e.2 as u32);
        self.put_cstr(out + 44, &e.0, 260);
    }

    fn find_first_ex(&mut self, pattern: u64, out: u64, is_wide: bool) -> u64 {
        let s = if is_wide { self.mem.wstr(pattern) } else { self.cstr(pattern) };
        let win = fs::normalize(&s, &self.cwd);
        let (dir, pat) = win.rsplit_once('\\').unwrap_or(("C:", "*"));
        let host = fs::host_path(&self.drive, &format!("{dir}\\"));
        let pat = pat.to_lowercase();
        let mut found: VecDeque<_> = std::fs::read_dir(host).into_iter().flatten().flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let meta = e.metadata().ok()?;
                let low = name.to_lowercase();
                Self::wildcard_match(&pat, &low).then(|| (name, meta.is_dir(), meta.len()))
            })
            .collect();
        match found.pop_front() {
            Some(first) => {
                if is_wide { self.find_data(out, &first); } else { self.find_data_a(out, &first); }
                self.add_handle(Handle::Find(found))
            }
            None => self.fail(ERR_FILE_NOT_FOUND, INVALID),
        }
    }

    // ---- okna & grafika ----

    fn fetch_lv_dispinfo(&mut self, lv: u64, parent: u64, ctrl_id: u32, idx: usize, lparam: u64, ncols: usize) -> Result<(), String> {
        let is_64 = self.img.arch.is_64();
        let disp = self.alloc(128);
        let text_buf = self.alloc(520);
        for sub in 0..ncols.max(1) {
            self.mem.fill(disp, 128, 0);
            self.mem.fill(text_buf, 520, 0);
            let (nm_sz, psz_off, cch_off, img_off, lp_off) = if is_64 {
                self.mem.w64(disp, lv);
                self.mem.w64(disp + 8, ctrl_id as u64);
                self.mem.w32(disp + 16, (-177i32) as u32);
                (24u64, 48u64, 56u64, 60u64, 64u64)
            } else {
                self.mem.w32(disp, lv as u32);
                self.mem.w32(disp + 4, ctrl_id);
                self.mem.w32(disp + 8, (-177i32) as u32);
                (12u64, 32u64, 36u64, 40u64, 44u64)
            };
            self.mem.w32(disp + nm_sz, 0x0001 | 0x0002);
            self.mem.w32(disp + nm_sz + 4, idx as u32);
            self.mem.w32(disp + nm_sz + 8, sub as u32);
            self.wptr(disp + psz_off, text_buf);
            self.mem.w32(disp + cch_off, 259);
            self.wptr(disp + lp_off, lparam);
            let _ = self.send(parent, WM_NOTIFY, ctrl_id as u64, disp)?;
            let ptr = self.rptr(disp + psz_off);
            let txt = if ptr != 0 && ptr != INVALID && ptr != 0xffff_ffff { self.mem.wstr(ptr) } else { String::new() };
            let i_img = self.mem.u32(disp + img_off);
            if let Some(w) = self.user.windows.get_mut(&lv) {
                if let Some(it) = w.list_items.get_mut(idx) {
                    if sub >= it.cols.len() { it.cols.resize(sub + 1, String::new()); }
                    it.cols[sub] = txt;
                    if sub == 0 && i_img == 0 { it.is_dir = true; }
                }
            }
        }
        self.release(text_buf);
        self.release(disp);
        Ok(())
    }

    fn refresh(&mut self) {
        let Some(top) = self.user.active_top() else { return };
        if let Some(mut d) = self.user.snapshot(top) {
            fill_toolbar_labels_from_menu(&mut d);
            if let Some(fb) = self.user.active_framebuffer() {
                self.host.framebuffer(fb.w, fb.h, &fb.pixels);
            }
            self.last_refresh = std::time::Instant::now();
            self.host.update(&d);
        }
    }

    fn refresh_throttled(&mut self) {
        if self.last_refresh.elapsed() >= std::time::Duration::from_millis(50) {
            self.refresh();
        }
    }

    fn with_dc_fb<R>(&mut self, hdc: u64, f: impl FnOnce(&mut Framebuffer, (i32, i32)) -> R) -> Option<R> {
        let dc = self.gdi.dcs.get(&hdc)?.clone();
        let org = (dc.org_x, dc.org_y);
        if dc.is_memory {
            let bmp = self.gdi.objects.get_mut(&dc.selected_bitmap)?;
            if let GdiObj::Bitmap(fb) = bmp {
                return Some(f(fb, org));
            }
            None
        } else {
            let hwnd = if dc.hwnd != 0 { dc.hwnd } else { self.user.active_top()? };
            let win = self.user.windows.get_mut(&hwnd)?;
            let bg = self.gdi.brush_color(win.hbrush, None).unwrap_or(gdi32::get_sys_color(5));
            let fb = win.ensure_fb(bg);
            Some(f(fb, org))
        }
    }

    fn get_dc_fb_clone(&self, hdc: u64) -> Option<Framebuffer> {
        let dc = self.gdi.dcs.get(&hdc)?;
        if dc.is_memory {
            match self.gdi.objects.get(&dc.selected_bitmap)? {
                GdiObj::Bitmap(fb) => Some(fb.clone()),
                _ => None,
            }
        } else {
            let hwnd = if dc.hwnd != 0 { dc.hwnd } else { self.user.active_top()? };
            self.user.windows.get(&hwnd)?.fb.clone()
        }
    }

    fn paint_window(&mut self, hwnd: u64) -> Result<(), String> {
        if self.paint_depth > 4 { return Ok(()); }
        let Some(win) = self.user.windows.get(&hwnd) else { return Ok(()) };
        if win.is_dialog || win.wndproc == 0 || !win.visible { return Ok(()); }
        self.paint_depth += 1;
        let hdc = self.gdi.create_dc(hwnd, false);
        let _ = self.send(hwnd, WM_ERASEBKGND, hdc, 0)?;
        self.gdi.delete_dc(hdc);
        let _ = self.send(hwnd, WM_PAINT, 0, 0)?;
        if let Some(w) = self.user.windows.get_mut(&hwnd) {
            w.needs_paint = false;
        }
        self.paint_depth -= 1;
        Ok(())
    }

    fn send(&mut self, hwnd: u64, msg: u32, wp: u64, lp: u64) -> Result<u64, String> {
        let Some(win) = self.user.windows.get(&hwnd).cloned() else { return Ok(0) };

        // Wewnętrzna obsługa komunikatów standardowych kontrolek i ComCtl32
        match msg {
            WM_SETTEXT => {
                let s = self.mem.wstr(lp);
                if let Some(w) = self.user.windows.get_mut(&hwnd) { w.title = s; }
                self.refresh_throttled();
                return Ok(1);
            }
            WM_GETTEXT => {
                let s = win.title;
                let n = self.mem.put_wstr(lp, &s, wp as u32 as usize);
                return Ok(n as u64);
            }
            WM_GETTEXTLENGTH => {
                return Ok(win.title.encode_utf16().count() as u64);
            }
            WM_SETFONT => {
                if let Some(w) = self.user.windows.get_mut(&hwnd) { w.hfont = wp; }
                return Ok(0);
            }
            WM_GETFONT => {
                return Ok(win.hfont);
            }
            BM_GETCHECK => return Ok(if win.checked { 1 } else { 0 }),
            BM_SETCHECK => {
                if let Some(w) = self.user.windows.get_mut(&hwnd) { w.checked = wp != 0; }
                self.refresh();
                return Ok(0);
            }
            // LISTBOX
            LB_ADDSTRING | LB_INSERTSTRING => {
                let text = self.mem.wstr(lp);
                let idx = if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    let i = w.list_items.len() as u32;
                    w.list_items.push(ListItem { index: i, cols: vec![text], is_dir: false, selected: false, lparam: 0 });
                    i as u64
                } else { 0 };
                self.refresh();
                return Ok(idx);
            }
            LB_DELETESTRING => {
                let cnt = if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    let i = wp as usize;
                    if i < w.list_items.len() { w.list_items.remove(i); }
                    w.list_items.len() as u64
                } else { 0 };
                self.refresh();
                return Ok(cnt);
            }
            LB_RESETCONTENT | CB_RESETCONTENT => {
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    w.list_items.clear();
                    w.selected_index = -1;
                }
                self.refresh();
                return Ok(0);
            }
            LB_SETCURSEL | CB_SETCURSEL => {
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    w.selected_index = wp as i32;
                }
                self.refresh();
                return Ok(wp);
            }
            LB_GETCURSEL | CB_GETCURSEL => return Ok(win.selected_index as i64 as u64),
            LB_GETCOUNT | CB_GETCOUNT | LVM_GETITEMCOUNT => return Ok(win.list_items.len() as u64),
            LB_GETTEXT | CB_GETLBTEXT => {
                let s = win.list_items.get(wp as usize)
                    .and_then(|it| it.cols.first()).cloned().unwrap_or_default();
                return Ok(self.mem.put_wstr(lp, &s, 1024) as u64);
            }
            LB_GETTEXTLEN | CB_GETLBTEXTLEN => {
                let n = win.list_items.get(wp as usize)
                    .and_then(|it| it.cols.first()).map_or(0, |s| s.encode_utf16().count());
                return Ok(n as u64);
            }
            CB_ADDSTRING | 0x014A => { // CB_ADDSTRING / CB_INSERTSTRING
                let text = self.mem.wstr(lp);
                let idx = if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    let insert_at = if msg == 0x014A && (wp as i32) >= 0 && (wp as usize) < w.list_items.len() {
                        wp as usize
                    } else {
                        w.list_items.len()
                    };
                    w.list_items.insert(insert_at, ListItem { index: insert_at as u32, cols: vec![text], is_dir: false, selected: false, lparam: 0 });
                    for (k, it) in w.list_items.iter_mut().enumerate() { it.index = k as u32; }
                    insert_at as u64
                } else { 0 };
                self.refresh_throttled();
                return Ok(idx);
            }
            0x0150 => { // CB_GETITEMDATA
                return Ok(win.list_items.get(wp as usize).map_or(INVALID, |it| it.lparam));
            }
            0x0151 => { // CB_SETITEMDATA
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    if let Some(it) = w.list_items.get_mut(wp as usize) {
                        it.lparam = lp;
                        return Ok(wp);
                    }
                }
                return Ok(INVALID);
            }
            0x0158 | 0x014C => { // CB_FINDSTRINGEXACT / CB_FINDSTRING
                let needle = self.mem.wstr(lp).to_ascii_lowercase();
                let start = if (wp as i32) < 0 { 0usize } else { (wp as usize) + 1 };
                for (i, it) in win.list_items.iter().enumerate().skip(start) {
                    let hay = it.cols.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    if (msg == 0x0158 && hay == needle) || (msg == 0x014C && hay.starts_with(&needle)) {
                        return Ok(i as u64);
                    }
                }
                return Ok(INVALID);
            }
            0x014D => { // CB_SELECTSTRING
                let needle = self.mem.wstr(lp).to_ascii_lowercase();
                let start = if (wp as i32) < 0 { 0usize } else { (wp as usize) + 1 };
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    for (i, it) in w.list_items.iter().enumerate().skip(start) {
                        let hay = it.cols.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                        if hay.starts_with(&needle) {
                            w.selected_index = i as i32;
                            self.refresh_throttled();
                            return Ok(i as u64);
                        }
                    }
                }
                return Ok(INVALID);
            }
            CB_DELETESTRING => {
                let cnt = if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    let i = wp as usize;
                    if i < w.list_items.len() { w.list_items.remove(i); }
                    w.list_items.len() as u64
                } else { 0 };
                self.refresh();
                return Ok(cnt);
            }
            // ComboBoxEx32 subcontrols
            0x0406 if win.kind == Kind::ComboBox => { return Ok(hwnd); } // CBEM_GETCOMBOCONTROL
            0x0407 if win.kind == Kind::ComboBox => { return Ok(hwnd); } // CBEM_GETEDITCONTROL
            // PROGRESS BAR / TOOLBAR (obie używają WM_USER + 1)
            WM_USER_1 if win.kind == Kind::Toolbar => {
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    if let Some(b) = w.toolbar_buttons.iter_mut().find(|b| b.id == wp as u32) {
                        b.enabled = lp & 0xffff != 0;
                    }
                }
                self.refresh();
                return Ok(1);
            }
            WM_USER_1 if win.kind == Kind::Progress => {
                let lo = (lp & 0xffff) as u32;
                let hi = ((lp >> 16) & 0xffff) as u32;
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    w.progress.0 = lo; w.progress.1 = hi.max(lo + 1);
                }
                self.refresh();
                return Ok(0);
            }
            PBM_SETRANGE32 => {
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    w.progress.0 = wp as u32; w.progress.1 = (lp as u32).max(wp as u32 + 1);
                }
                self.refresh();
                return Ok(0);
            }
            PBM_SETPOS => {
                let old = win.progress.2;
                if let Some(w) = self.user.windows.get_mut(&hwnd) { w.progress.2 = wp as u32; }
                self.refresh_throttled();
                return Ok(old as u64);
            }
            PBM_DELTAPOS => {
                let old = win.progress.2;
                if let Some(w) = self.user.windows.get_mut(&hwnd) { w.progress.2 = w.progress.2.wrapping_add(wp as u32); }
                self.refresh_throttled();
                return Ok(old as u64);
            }
            // TOOLBAR
            TB_BUTTONSTRUCTSIZE => return Ok(0),
            TB_BUTTONCOUNT => return Ok(win.toolbar_buttons.len() as u64),
            TB_ADDSTRINGW => {
                let s = self.mem.wstr(lp);
                let idx = if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    let i = w.toolbar_strings.len() as u64;
                    w.toolbar_strings.push(s);
                    i
                } else { 0 };
                return Ok(idx);
            }
            TB_ADDBUTTONSW | TB_INSERTBUTTONW => {
                let is_64 = self.img.arch.is_64();
                let count = if msg == TB_INSERTBUTTONW { 1 } else { wp as usize }.min(64);
                let mut btns = Vec::new();
                for i in 0..count {
                    let base = lp + (i as u64) * if is_64 { 32 } else { 20 };
                    let cmd = self.mem.u32(base + 4);
                    let fs_state = self.mem.read(base + 8, 1) as u8;
                    let fs_style = self.mem.read(base + 9, 1) as u8;
                    let i_str = self.rptr(base + if is_64 { 24 } else { 16 });
                    let text = if i_str == INVALID || (!is_64 && i_str == 0xffff_ffff) {
                        String::new()
                    } else if i_str < 1024 {
                        win.toolbar_strings.get(i_str as usize).cloned().unwrap_or_default()
                    } else {
                        self.mem.wstr(i_str)
                    };
                    btns.push(ToolbarBtn {
                        id: cmd,
                        text,
                        enabled: fs_state & 0x04 != 0 || fs_state == 0,
                        is_separator: fs_style & 0x01 != 0,
                    });
                }
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    w.toolbar_buttons.extend(btns);
                }
                self.refresh();
                return Ok(1);
            }
            // STATUSBAR
            SB_SETPARTS => {
                let n = (wp as usize).min(16);
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    w.status_parts.resize(n, String::new());
                }
                self.refresh();
                return Ok(1);
            }
            SB_SETTEXTW => {
                let idx = (wp & 0xff) as usize;
                let text = self.mem.wstr(lp);
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    if idx >= w.status_parts.len() { w.status_parts.resize(idx + 1, String::new()); }
                    w.status_parts[idx] = text;
                }
                self.refresh_throttled();
                return Ok(1);
            }
            // LISTVIEW (SysListView32)
            LVM_SETIMAGELIST => {
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    let old = w.image_lists[(wp as usize).min(2)];
                    w.image_lists[(wp as usize).min(2)] = lp;
                    return Ok(old);
                }
                return Ok(0);
            }
            LVM_GETIMAGELIST => return Ok(win.image_lists[(wp as usize).min(2)]),
            LVM_SETITEMCOUNT => return Ok(1),
            0x1036 => return Ok(0),
            0x108E => return Ok(1),
            0x105F => { // LVM_GETCOLUMNW
                let is_64 = self.img.arch.is_64();
                let idx = wp as usize;
                let Some((title, cx)) = win.list_columns.get(idx).cloned() else { return Ok(0) };
                if lp != 0 {
                    let mask = self.mem.u32(lp);
                    if mask & 0x02 != 0 { self.mem.w32(lp + 8, cx as u32); }
                    if mask & 0x04 != 0 {
                        let psz = self.rptr(lp + if is_64 { 16 } else { 12 });
                        let cch = self.mem.u32(lp + if is_64 { 24 } else { 16 }) as usize;
                        if psz != 0 && cch > 0 { self.mem.put_wstr(psz, &title, cch); }
                    }
                    if mask & 0x08 != 0 { self.mem.w32(lp + if is_64 { 28 } else { 20 }, idx as u32); }
                }
                return Ok(1);
            }
            0x101C => { // LVM_DELETECOLUMN
                let idx = wp as usize;
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    if idx < w.list_columns.len() {
                        w.list_columns.remove(idx);
                        return Ok(1);
                    }
                }
                return Ok(0);
            }
            0x1019 | 0x101B => { // LVM_GETCOLUMNWIDTH / LVM_SETCOLUMNWIDTH
                let idx = wp as usize;
                if msg == 0x1019 {
                    return Ok(win.list_columns.get(idx).map_or(120, |c| c.1.max(40)) as u64);
                }
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    if let Some(c) = w.list_columns.get_mut(idx) { c.1 = lp as i32; }
                }
                return Ok(1);
            }
            LVM_INSERTCOLUMNW => {
                let is_64 = self.img.arch.is_64();
                let psz = self.rptr(lp + if is_64 { 16 } else { 12 });
                let cx = self.mem.u32(lp + 8) as i32;
                let title = self.mem.wstr(psz);
                let idx = if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    let i = (wp as usize).min(w.list_columns.len());
                    w.list_columns.insert(i, (title, cx));
                    i as u64
                } else { 0 };
                self.refresh();
                return Ok(idx);
            }
            LVM_INSERTITEMW => {
                let is_64 = self.img.arch.is_64();
                let item_idx = self.mem.u32(lp + 4) as usize;
                let sub = self.mem.u32(lp + 8) as usize;
                let psz = self.rptr(lp + if is_64 { 24 } else { 20 });
                let lparam = self.rptr(lp + if is_64 { 40 } else { 32 });
                let is_cb = psz == INVALID || (!is_64 && psz == 0xffff_ffff);
                let text = if is_cb { String::new() } else { self.mem.wstr(psz) };
                let (idx, parent, ctrl_id, ncols) = {
                    let Some(w) = self.user.windows.get_mut(&hwnd) else { return Ok(0) };
                    let idx = item_idx.min(w.list_items.len());
                    let ncols = w.list_columns.len().max(sub + 1);
                    let mut cols = vec![String::new(); ncols];
                    cols[sub] = text;
                    w.list_items.insert(idx, ListItem { index: idx as u32, cols, is_dir: false, selected: false, lparam });
                    (idx, w.parent, w.id, ncols)
                };
                if is_cb && parent != 0 {
                    self.fetch_lv_dispinfo(hwnd, parent, ctrl_id, idx, lparam, ncols)?;
                }
                self.refresh();
                return Ok(idx as u64);
            }
            LVM_SETITEMW | LVM_SETITEMTEXTW => {
                let is_64 = self.img.arch.is_64();
                let item_idx = if msg == LVM_SETITEMTEXTW { wp as usize } else { self.mem.u32(lp + 4) as usize };
                let sub = self.mem.u32(lp + 8) as usize;
                let psz = self.rptr(lp + if is_64 { 24 } else { 20 });
                let text = if psz == INVALID || (!is_64 && psz == 0xffff_ffff) { String::new() } else { self.mem.wstr(psz) };
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    if let Some(it) = w.list_items.get_mut(item_idx) {
                        if sub >= it.cols.len() { it.cols.resize(sub + 1, String::new()); }
                        it.cols[sub] = text;
                    }
                }
                self.refresh();
                return Ok(1);
            }
            LVM_GETITEMW => {
                let is_64 = self.img.arch.is_64();
                let idx = self.mem.u32(lp + 4) as usize;
                let mask = self.mem.u32(lp);
                if let Some(it) = win.list_items.get(idx) {
                    if mask & 0x04 != 0 { self.wptr(lp + if is_64 { 40 } else { 32 }, it.lparam); }
                    if mask & 0x08 != 0 { self.mem.w32(lp + 12, if it.selected || win.selected_index == idx as i32 { 2 } else { 0 }); }
                    return Ok(1);
                }
                return Ok(0);
            }
            // TREEVIEW (SysTreeView32)
            TVM_INSERTITEMW | TVM_INSERTITEMA => {
                let is_64 = self.img.arch.is_64();
                let item_off = if is_64 { 16 } else { 8 };
                let psz_off = item_off + if is_64 { 24 } else { 16 };
                let lp_off = item_off + if is_64 { 48 } else { 36 };
                let psz = self.rptr(lp + psz_off);
                let lparam = self.rptr(lp + lp_off);
                let text = if psz == 0 || psz == INVALID || (!is_64 && psz == 0xffff_ffff) {
                    String::new()
                } else if msg == TVM_INSERTITEMW {
                    self.mem.wstr(psz)
                } else {
                    self.cstr(psz)
                };
                let handle = if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    let idx = w.list_items.len() as u32;
                    w.list_items.push(ListItem { index: idx, cols: vec![text], is_dir: true, selected: false, lparam });
                    0x8000_0000u64 + idx as u64 + 1
                } else { 0 };
                self.refresh();
                return Ok(handle);
            }
            TVM_DELETEITEM => {
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    if wp == 0 {
                        w.list_items.clear();
                        w.selected_index = -1;
                    } else if wp >= 0x8000_0001 {
                        let i = (wp - 0x8000_0001) as usize;
                        if i < w.list_items.len() { w.list_items.remove(i); }
                    }
                }
                self.refresh();
                return Ok(1);
            }
            TVM_GETCOUNT => return Ok(win.list_items.len() as u64),
            TVM_GETNEXTITEM => {
                if wp == 9 && win.selected_index >= 0 {
                    return Ok(0x8000_0000u64 + win.selected_index as u64 + 1);
                }
                return Ok(0);
            }
            TVM_SELECTITEM => {
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    w.selected_index = if lp >= 0x8000_0001 { (lp - 0x8000_0001) as i32 } else { -1 };
                }
                self.refresh();
                return Ok(1);
            }
            TVM_GETITEMW | TVM_SETITEMW => return Ok(1),
            // TABCONTROL (SysTabControl32)
            TCM_INSERTITEMW | TCM_INSERTITEMA => {
                let is_64 = self.img.arch.is_64();
                let psz = self.rptr(lp + if is_64 { 16 } else { 12 });
                let text = if msg == TCM_INSERTITEMW { self.mem.wstr(psz) } else { self.cstr(psz) };
                let idx = if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    let i = (wp as usize).min(w.list_items.len());
                    w.list_items.insert(i, ListItem { index: i as u32, cols: vec![text], is_dir: false, selected: i == 0, lparam: 0 });
                    if w.selected_index < 0 { w.selected_index = 0; }
                    i as u64
                } else { 0 };
                self.refresh();
                return Ok(idx);
            }
            TCM_GETCURSEL => return Ok(win.selected_index as i64 as u64),
            TCM_SETCURSEL => {
                let prev = win.selected_index;
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    w.selected_index = wp as i32;
                    for (idx, it) in w.list_items.iter_mut().enumerate() { it.selected = idx as i32 == w.selected_index; }
                }
                self.refresh();
                return Ok(prev as i64 as u64);
            }
            TCM_GETITEMCOUNT => return Ok(win.list_items.len() as u64),
            TCM_DELETEALLITEMS => {
                if let Some(w) = self.user.windows.get_mut(&hwnd) { w.list_items.clear(); w.selected_index = -1; }
                self.refresh();
                return Ok(1);
            }
            LVM_DELETEALLITEMS => {
                if let Some(w) = self.user.windows.get_mut(&hwnd) {
                    w.list_items.clear();
                    w.selected_index = -1;
                }
                self.refresh();
                return Ok(1);
            }
            LVM_GETNEXTITEM => {
                let start = wp as i64;
                let flags = lp as u32;
                if flags & 2 != 0 {
                    // LVNI_SELECTED (następny zaznaczony po `start`)
                    if win.selected_index >= 0 && (win.selected_index as i64) > start {
                        return Ok(win.selected_index as u64);
                    }
                    return Ok(INVALID);
                }
                if flags & 1 != 0 {
                    // LVNI_FOCUSED
                    if win.selected_index >= 0 && (win.selected_index as i64) > start {
                        return Ok(win.selected_index as u64);
                    }
                    return Ok(INVALID);
                }
                return Ok(INVALID);
            }
            0x102C => { // LVM_GETITEMSTATE
                let selected = win.selected_index >= 0 && wp as i32 == win.selected_index;
                return Ok(if selected { lp & 0x03 } else { 0 });
            }
            0x102B => { // LVM_SETITEMSTATE
                let state = self.mem.u32(lp + 12);
                let mask = self.mem.u32(lp + 16);
                if mask & 2 != 0 {
                    if let Some(w) = self.user.windows.get_mut(&hwnd) {
                        if state & 2 != 0 {
                            w.selected_index = wp as i32;
                        } else if w.selected_index == wp as i32 {
                            w.selected_index = -1;
                        }
                    }
                }
                return Ok(1);
            }
            0x1032 => { // LVM_GETSELECTEDCOUNT
                return Ok(if win.selected_index >= 0 { 1 } else { 0 });
            }
            _ => {}
        }

        if win.wndproc == 0 {
            if msg == WM_CLOSE {
                self.queue.push_back(Msg { hwnd, msg: WM_DESTROY, wp: 0, lp: 0 });
            }
            return Ok(0);
        }

        let handled = self.call(win.wndproc, &[hwnd, msg as u64, wp, lp])?;
        if msg == WM_CLOSE && handled as u32 == 0 {
            if win.is_dialog {
                self.queue.push_back(Msg { hwnd, msg: WM_COMMAND, wp: 2, lp: 0 });
            } else {
                self.queue.push_back(Msg { hwnd, msg: WM_QUIT, wp: 0, lp: 0 });
            }
        }
        Ok(handled)
    }

    fn module_res_for(&self, hmod: u64) -> (u64, u64) {
        if hmod == 0 || hmod == self.base {
            (self.base, self.img.resources)
        } else if let Some(img) = self.module_images.get(&hmod) {
            (img.load_base, img.resources)
        } else {
            (self.base, self.img.resources)
        }
    }

    fn rptr(&mut self, addr: u64) -> u64 {
        if self.img.arch.is_64() { self.mem.u64(addr) } else { self.mem.u32(addr) as u64 }
    }

    fn create_dialog(&mut self, hmod: u64, res_ptr: u64, parent: u64, dlg_proc: u64, init_param: u64, is_wide: bool) -> Result<u64, String> {
        let (rid, rname) = if is_wide { self.str_or_int_res(res_ptr) } else { self.str_or_int_res_a(res_ptr) };
        let (mod_base, res_root) = self.module_res_for(hmod);
        let found = pe::resource_ex_at(&mut self.mem, mod_base, res_root, Some(pe::RT_DIALOG), None, rid, rname.as_deref())
            .or_else(|| pe::resource_ex_at(&mut self.mem, self.base, self.img.resources, Some(pe::RT_DIALOG), None, rid, rname.as_deref()));
        let Some((addr, _)) = found else {
            self.host.log(&format!("[dlg] id={rid:?}/{rname:?} brak zasobu RT_DIALOG"));
            return Ok(0);
        };
        let tmpl = crate::ui::parse_dialog(&mut self.mem, addr);
        self.host.log(&format!("[dlg] id={rid:?} \"{}\" kontrolki={}", tmpl.title, tmpl.controls.len()));
        let hwnd = self.user.create_dialog_from_template(&tmpl, parent, dlg_proc);
        self.send(hwnd, WM_INITDIALOG, 0, init_param)?;
        self.refresh();
        Ok(hwnd)
    }

    fn dialog_box_param(&mut self, hmod: u64, res_ptr: u64, parent: u64, dlg_proc: u64, init_param: u64, is_wide: bool) -> Result<u64, String> {
        let hwnd = self.create_dialog(hmod, res_ptr, parent, dlg_proc, init_param, is_wide)?;
        if hwnd == 0 { return Ok(INVALID); }
        self.run_modal_dialog(hwnd)
    }

    fn run_modal_dialog(&mut self, hwnd: u64) -> Result<u64, String> {
        let msg_buf = self.alloc(48);
        while self.exit.is_none() {
            if let Some(res) = self.user.windows.get(&hwnd).and_then(|w| w.dlg_result) {
                self.user.destroy_window(hwnd);
                self.release(msg_buf);
                self.refresh();
                return Ok(res);
            }
            if self.get_message(msg_buf) == 0 { break; }
            let (h, m, wp, lp) = self.read_msg(msg_buf);
            let _ = self.send(h, m, wp, lp)?;
        }
        self.user.destroy_window(hwnd);
        self.release(msg_buf);
        self.refresh();
        Ok(0)
    }

    fn create_window_ex(&mut self, a: [u64; 8], is_wide: bool) -> Result<u64, String> {
        let ex_style = a[0] as u32;
        let class_name = if a[1] <= 0xffff {
            match a[1] as u32 {
                0x80 => "BUTTON".into(),
                0x81 => "EDIT".into(),
                0x82 => "STATIC".into(),
                0x83 => "LISTBOX".into(),
                0x85 => "COMBOBOX".into(),
                n => format!("#{n}"),
            }
        } else if is_wide {
            self.mem.wstr(a[1])
        } else {
            self.cstr(a[1])
        };
        let title = if a[2] == 0 {
            String::new()
        } else if is_wide {
            self.mem.wstr(a[2])
        } else {
            self.cstr(a[2])
        };
        let style = a[3] as u32;
        let x = a[4] as i32;
        let y = a[5] as i32;
        let w = a[6] as i32;
        let h = a[7] as i32;
        let parent = self.stack_arg(8);
        let menu_or_id = self.stack_arg(9);
        let hinstance = self.stack_arg(10);
        let lp_param = self.stack_arg(11);

        let mut actual_menu = menu_or_id;
        if parent == 0 && menu_or_id == 0 {
            if let Some(cls) = self.user.get_class(&class_name).cloned() {
                if cls.menu_id != 0 {
                    let (mod_base, res_root) = self.module_res_for(hinstance);
                    if let Some(items) = pe::load_menu_at(&mut self.mem, mod_base, res_root, cls.menu_id) {
                        self.host.log(&format!("[menu] id={} pozycje={}", cls.menu_id, items.len()));
                        actual_menu = self.user.add_menu(items);
                    }
                }
            }
        }

        let hwnd = self.user.create_window(
            ex_style, &class_name, &title, style, x, y, w, h, parent, actual_menu, hinstance, false, 0,
        );
        if parent == 0 || self.user.windows.len() <= 25 {
            let (rw, rh) = self.user.windows.get(&hwnd).map(|win| (win.w, win.h)).unwrap_or((w, h));
            let dim = if rw == i32::MIN || rh == i32::MIN { "auto".to_string() } else { format!("{rw}x{rh}") };
            self.host.log(&format!("[win] {class_name} \"{title}\" {dim} ({})", if parent == 0 { "top" } else { "child" }));
        }
        let cs = self.alloc(80);
        if self.img.arch.is_64() {
            self.mem.w64(cs, lp_param);
            self.mem.w64(cs + 8, hinstance);
            self.mem.w64(cs + 16, actual_menu);
            self.mem.w64(cs + 24, parent);
            self.mem.w32(cs + 32, h as u32);
            self.mem.w32(cs + 36, w as u32);
            self.mem.w32(cs + 40, y as u32);
            self.mem.w32(cs + 44, x as u32);
            self.mem.w32(cs + 48, style);
            self.mem.w64(cs + 56, a[2]);
            self.mem.w64(cs + 64, a[1]);
            self.mem.w32(cs + 72, ex_style);
        } else {
            self.mem.w32(cs, lp_param as u32);
            self.mem.w32(cs + 4, hinstance as u32);
            self.mem.w32(cs + 8, actual_menu as u32);
            self.mem.w32(cs + 12, parent as u32);
            self.mem.w32(cs + 16, h as u32);
            self.mem.w32(cs + 20, w as u32);
            self.mem.w32(cs + 24, y as u32);
            self.mem.w32(cs + 28, x as u32);
            self.mem.w32(cs + 32, style);
            self.mem.w32(cs + 36, a[2] as u32);
            self.mem.w32(cs + 40, a[1] as u32);
            self.mem.w32(cs + 44, ex_style);
        }

        let _ = self.send(hwnd, WM_NCCREATE, 0, cs)?;
        let _ = self.send(hwnd, WM_NCCALCSIZE, 0, cs)?;
        let create_res = self.send(hwnd, WM_CREATE, 0, cs)?;
        self.release(cs);
        if create_res as i64 == -1 {
            self.user.destroy_window(hwnd);
            return Ok(0);
        }
        let (cw, ch) = self.user.windows.get(&hwnd).map(|w| w.client_size()).unwrap_or((w, h));
        let sz_lp = ((ch as u32 as u64) << 16) | (cw as u32 as u64 & 0xffff);
        let _ = self.send(hwnd, WM_SIZE, 0, sz_lp)?;
        if parent == 0 && (style & user32::WS_VISIBLE != 0) {
            let _ = self.paint_window(hwnd);
        }
        self.refresh();
        Ok(hwnd)
    }

    fn register_class_ex(&mut self, p: u64, is_ex: bool, is_wide: bool) -> u64 {
        if p == 0 { return 0; }
        let (style, wndproc, cb_cls, cb_wnd, hinst, hicon, hcur, hbr, menu_ptr, name_ptr) = if self.img.arch.is_64() {
            (
                self.mem.u32(p + if is_ex { 4 } else { 0 }),
                self.mem.u64(p + 8),
                self.mem.u32(p + 16),
                self.mem.u32(p + 20),
                self.mem.u64(p + 24),
                self.mem.u64(p + 32),
                self.mem.u64(p + 40),
                self.mem.u64(p + 48),
                self.mem.u64(p + 56),
                self.mem.u64(p + 64),
            )
        } else if is_ex {
            (
                self.mem.u32(p + 4),
                self.mem.u32(p + 8) as u64,
                self.mem.u32(p + 12),
                self.mem.u32(p + 16),
                self.mem.u32(p + 20) as u64,
                self.mem.u32(p + 24) as u64,
                self.mem.u32(p + 28) as u64,
                self.mem.u32(p + 32) as u64,
                self.mem.u32(p + 36) as u64,
                self.mem.u32(p + 40) as u64,
            )
        } else {
            (
                self.mem.u32(p),
                self.mem.u32(p + 4) as u64,
                self.mem.u32(p + 8),
                self.mem.u32(p + 12),
                self.mem.u32(p + 16) as u64,
                self.mem.u32(p + 20) as u64,
                self.mem.u32(p + 24) as u64,
                self.mem.u32(p + 28) as u64,
                self.mem.u32(p + 32) as u64,
                self.mem.u32(p + 36) as u64,
            )
        };
        let name = if name_ptr <= 0xffff {
            format!("#{name_ptr}")
        } else if is_wide {
            self.mem.try_wstr(name_ptr).unwrap_or_default()
        } else {
            self.mem.try_cstr(name_ptr).unwrap_or_default()
        };
        let (menu_id, menu_name) = if is_wide {
            self.str_or_int_res(menu_ptr)
        } else {
            self.str_or_int_res_a(menu_ptr)
        };
        if !name.is_empty() && !self.logged_classes.iter().any(|c| c == &name) && self.logged_classes.len() < 30 {
            self.logged_classes.push(name.clone());
            self.host.log(&format!("[class] {name} (menu={})", menu_id.unwrap_or(0)));
        }
        self.user.register_class(WndClass {
            name,
            style,
            wndproc,
            cb_cls_extra: cb_cls,
            cb_wnd_extra: cb_wnd,
            hinstance: hinst,
            hicon,
            hcursor: hcur,
            hbrush: hbr,
            menu_id: menu_id.unwrap_or(0),
            menu_name: menu_name.unwrap_or_default(),
        })
    }

    fn str_or_int_res_a(&mut self, p: u64) -> (Option<u32>, Option<String>) {
        if p == 0 {
            (None, None)
        } else if p <= 0xffff {
            (Some(p as u32), None)
        } else {
            (None, Some(self.mem.try_cstr(p).unwrap_or_default()))
        }
    }

    fn write_msg(&mut self, p: u64, m: &Msg) {
        if self.img.arch.is_64() {
            self.mem.fill(p, 48, 0);
            self.mem.w64(p, m.hwnd);
            self.mem.w32(p + 8, m.msg);
            self.mem.w64(p + 16, m.wp);
            self.mem.w64(p + 24, m.lp);
        } else {
            self.mem.fill(p, 28, 0);
            self.mem.w32(p, m.hwnd as u32);
            self.mem.w32(p + 4, m.msg);
            self.mem.w32(p + 8, m.wp as u32);
            self.mem.w32(p + 12, m.lp as u32);
        }
    }

    fn read_msg(&mut self, p: u64) -> (u64, u32, u64, u64) {
        if self.img.arch.is_64() {
            (self.mem.u64(p), self.mem.u32(p + 8), self.mem.u64(p + 16), self.mem.u64(p + 24))
        } else {
            (self.mem.u32(p) as u64, self.mem.u32(p + 4), self.mem.u32(p + 8) as u64, self.mem.u32(p + 12) as u64)
        }
    }

    fn refresh_virtual_listviews(&mut self, top: u64) {
        let mut todo = Vec::new();
        let mut stack = vec![top];
        while let Some(h) = stack.pop() {
            if let Some(w) = self.user.windows.get(&h) {
                if w.kind == Kind::ListView {
                    let ncols = w.list_columns.len().max(1);
                    for (i, it) in w.list_items.iter().enumerate() {
                        if it.cols.first().is_none_or(|c| c.is_empty()) {
                            todo.push((h, w.parent, w.id, i, it.lparam, ncols));
                        }
                    }
                }
                stack.extend(&w.children);
            }
        }
        for (lv, parent, ctrl_id, idx, lparam, ncols) in todo {
            if parent != 0 {
                let _ = self.fetch_lv_dispinfo(lv, parent, ctrl_id, idx, lparam, ncols);
            }
        }
    }

    fn get_message(&mut self, p: u64) -> u64 {
        if self.queue.is_empty() {
            let Some(top) = self.user.active_top() else { return 0 };
            self.refresh_virtual_listviews(top);
            let Some(mut d) = self.user.snapshot(top) else { return 0 };
            fill_toolbar_labels_from_menu(&mut d);
            if let Some(fb) = self.user.active_framebuffer() {
                self.host.framebuffer(fb.w, fb.h, &fb.pixels);
            }
            match self.host.wait_event(&d) {
                Event::Click { id, edits } => {
                    for (eid, text) in edits {
                        if let Some(ch) = self.user.find_child_by_id(top, eid) {
                            if let Some(w) = self.user.windows.get_mut(&ch) {
                                if w.kind == Kind::Edit { w.title = text; }
                            }
                        }
                    }
                    let lp = self.user.find_child_by_id(top, id).unwrap_or(0);
                    self.queue.push_back(Msg { hwnd: top, msg: WM_COMMAND, wp: id as u64, lp });
                }
                Event::Menu { id } => {
                    self.queue.push_back(Msg { hwnd: top, msg: WM_COMMAND, wp: id as u64, lp: 0 });
                }
                Event::Select { id, index } => {
                    if let Some(ch) = self.user.find_child_by_id(top, id) {
                        if let Some(w) = self.user.windows.get_mut(&ch) {
                            w.selected_index = index;
                            for it in &mut w.list_items { it.selected = it.index as i32 == index; }
                        }
                        self.queue.push_back(Msg { hwnd: top, msg: WM_COMMAND, wp: ((1u64) << 16) | id as u64, lp: ch });
                    }
                }
                Event::Activate { id, index } => {
                    if let Some(ch) = self.user.find_child_by_id(top, id) {
                        if let Some(w) = self.user.windows.get_mut(&ch) {
                            w.selected_index = index;
                        }
                        // LVN_ITEMACTIVATE (-114) i NM_DBLCLK (-3) do rodzica kontrolki
                        let parent = self.user.windows.get(&ch).map_or(top, |w| if w.parent != 0 { w.parent } else { top });
                        let nmhdr = self.alloc(64);
                        if self.img.arch.is_64() {
                            self.mem.w64(nmhdr, ch);
                            self.mem.w64(nmhdr + 8, id as u64);
                            self.mem.w32(nmhdr + 16, (-114i32) as u32);
                            self.mem.w32(nmhdr + 24, index as u32);
                        } else {
                            self.mem.w32(nmhdr, ch as u32);
                            self.mem.w32(nmhdr + 4, id);
                            self.mem.w32(nmhdr + 8, (-114i32) as u32);
                            self.mem.w32(nmhdr + 12, index as u32);
                        }
                        self.queue.push_back(Msg { hwnd: parent, msg: WM_NOTIFY, wp: id as u64, lp: nmhdr });
                    }
                }
                Event::Key { vk } => {
                    self.queue.push_back(Msg { hwnd: top, msg: WM_KEYDOWN, wp: vk as u64, lp: 0 });
                }
                Event::Close => self.queue.push_back(Msg { hwnd: top, msg: WM_CLOSE, wp: 0, lp: 0 }),
                Event::Quit => {
                    self.exit = Some(0);
                    return 0;
                }
            }
        }
        match self.queue.pop_front() {
            Some(m) if m.msg != WM_QUIT => {
                self.write_msg(p, &m);
                1
            }
            _ => 0,
        }
    }

    fn message_box(&mut self, text: u64, caption: u64, flags: u64) -> u64 {
        let (t, c) = (self.mem.wstr(text), self.mem.wstr(caption));
        self.host.message_box(&t, &c, flags as u32) as u64
    }

    // ---- rejestr ----

    fn reg_path(&mut self, root: u64, sub: u64) -> String {
        let base = self.reg_keys.get(&root).cloned().unwrap_or_else(|| format!("{:x}", root as u32));
        let sub = if sub == 0 { String::new() } else { self.mem.wstr(sub) };
        if sub.is_empty() { base.to_lowercase() } else { format!("{base}\\{sub}").to_lowercase() }
    }

    fn reg_path_a(&mut self, root: u64, sub: u64) -> String {
        let base = self.reg_keys.get(&root).cloned().unwrap_or_else(|| format!("{:x}", root as u32));
        let sub = if sub == 0 { String::new() } else { self.cstr(sub) };
        if sub.is_empty() { base.to_lowercase() } else { format!("{base}\\{sub}").to_lowercase() }
    }

    fn reg_key_exists(&self, p: &str) -> bool {
        let prefix = format!("{p}\\");
        self.registry.contains_key(p) || self.registry.keys().any(|k| k.starts_with(&prefix))
    }

    fn reg_subkeys(&self, p: &str) -> Vec<String> {
        let prefix = format!("{p}\\");
        let mut out: Vec<String> = Vec::new();
        for k in self.registry.keys() {
            if let Some(rest) = k.strip_prefix(&prefix) {
                if let Some((first, _)) = rest.split_once('\\') {
                    if !first.is_empty() && !out.iter().any(|x| x == first) {
                        out.push(first.to_string());
                    }
                }
            }
        }
        out.sort();
        out
    }

    fn reg_values(&self, p: &str) -> Vec<(String, u32, Vec<u8>)> {
        let prefix = format!("{p}\\");
        let mut out: Vec<(String, u32, Vec<u8>)> = Vec::new();
        for (k, (kind, data)) in &self.registry {
            if let Some(rest) = k.strip_prefix(&prefix) {
                if !rest.contains('\\') && !rest.is_empty() {
                    out.push((rest.to_string(), *kind, data.clone()));
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    #[inline]
    fn wptr(&mut self, addr: u64, v: u64) {
        if self.img.arch.is_64() { self.mem.w64(addr, v); } else { self.mem.w32(addr, v as u32); }
    }

    fn reg_open(&mut self, path: String, out: u64) -> u64 {
        self.next_handle += 4;
        self.reg_keys.insert(self.next_handle, path);
        if out != 0 { self.wptr(out, self.next_handle); }
        0
    }

    fn write_rect(&mut self, p: u64, l: i32, t: i32, r: i32, b: i32) {
        if p == 0 { return; }
        self.mem.w32(p, l as u32);
        self.mem.w32(p + 4, t as u32);
        self.mem.w32(p + 8, r as u32);
        self.mem.w32(p + 12, b as u32);
    }

    fn read_rect(&mut self, p: u64) -> (i32, i32, i32, i32) {
        (
            self.mem.u32(p) as i32,
            self.mem.u32(p + 4) as i32,
            self.mem.u32(p + 8) as i32,
            self.mem.u32(p + 12) as i32,
        )
    }

    fn api(&mut self, dll: &str, name: &str, a: [u64; 8]) -> Result<u64, String> {
        Ok(match name {
            // ---- proces i wątki ----
            "ExitProcess" | "TerminateProcess" => {
                self.exit = Some(if name == "ExitProcess" { a[0] } else { a[1] } as u32);
                0
            }
            "GetCommandLineW" => self.static_strings["cmdw"],
            "GetCommandLineA" => self.static_strings["cmda"],
            "GetEnvironmentStringsW" => self.static_strings["env"],
            "FreeEnvironmentStringsW" => 1,
            "ExpandEnvironmentStringsW" => {
                let s = self.mem.wstr(a[0])
                    .replace("%SystemRoot%", "C:\\Windows")
                    .replace("%WINDIR%", "C:\\Windows")
                    .replace("%TEMP%", "C:\\Temp")
                    .replace("%TMP%", "C:\\Temp")
                    .replace("%ProgramFiles%", "C:\\Program Files");
                let len = s.encode_utf16().count() + 1;
                if a[1] != 0 && a[2] as u32 != 0 {
                    self.mem.put_wstr(a[1], &s, a[2] as u32 as usize);
                }
                len as u64
            }
            "ExpandEnvironmentStringsA" => {
                let s = self.cstr(a[0])
                    .replace("%SystemRoot%", "C:\\Windows")
                    .replace("%WINDIR%", "C:\\Windows");
                if a[1] != 0 && a[2] as u32 != 0 {
                    self.put_cstr(a[1], &s, a[2] as u32 as usize);
                }
                (s.len() + 1) as u64
            }
            "SetEnvironmentVariableW" => {
                let key = self.mem.wstr(a[0]).to_ascii_uppercase();
                if key.is_empty() {
                    self.fail(87, 0)
                } else {
                    if a[1] == 0 {
                        self.environment.remove(&key);
                    } else {
                        let value = self.mem.wstr(a[1]);
                        self.environment.insert(key, value);
                    }
                    1
                }
            }
            "GetEnvironmentVariableW" => {
                let key = self.mem.wstr(a[0]).to_ascii_uppercase();
                let fallback = match key.as_str() {
                    "TEMP" | "TMP" => Some("C:\\Temp".to_string()),
                    "WINDIR" | "SYSTEMROOT" => Some("C:\\Windows".to_string()),
                    "PROGRAMFILES" => Some("C:\\Program Files".to_string()),
                    "PROGRAMFILES(X86)" => Some("C:\\Program Files (x86)".to_string()),
                    "PROCESSOR_ARCHITECTURE" => Some(match self.preferred_arch.unwrap_or(self.img.arch) {
                        Arch::Arm64 => "ARM64",
                        Arch::X64 => "AMD64",
                        Arch::X86 => "x86",
                    }.to_string()),
                    "PATH" => Some("C:\\Windows\\System32;C:\\Windows".to_string()),
                    _ => None,
                };
                let value = self.environment.get(&key).cloned().or(fallback);
                let Some(value) = value else { return Ok(self.fail(203, 0)); };
                let needed = value.encode_utf16().count();
                let cap = a[2] as u32 as usize;
                if a[1] == 0 || cap == 0 { return Ok(self.fail(122, (needed + 1) as u64)); }
                self.mem.put_wstr(a[1], &value, cap);
                if needed >= cap { self.fail(122, (needed + 1) as u64) } else { needed as u64 }
            }
            "GetStartupInfoW" | "GetStartupInfoA" => {
                let sz = if self.img.arch.is_64() { 104usize } else { 68usize };
                if a[0] != 0 {
                    self.mem.fill(a[0], sz, 0);
                    self.mem.w32(a[0], sz as u32);
                }
                0
            }
            "GetCurrentProcess" => INVALID,
            "GetCurrentProcessId" => 1000,
            "GetCurrentThreadId" => 1001,
            "OpenProcess" => INVALID,
            "SetPriorityClass" => 1,
            "Sleep" => 0,
            "EncodePointer" | "DecodePointer" => a[0],
            "GetModuleHandleW" => {
                if a[0] == 0 {
                    self.base
                } else {
                    let s = self.mem.try_wstr(a[0]).unwrap_or_default().to_ascii_lowercase();
                    let short = s.rsplit(['\\', '/']).next().unwrap_or(&s).to_string();
                    let key = if short.contains('.') { short } else { format!("{short}.dll") };
                    self.loaded_modules.get(&key).or_else(|| self.loaded_modules.get(&s)).copied().unwrap_or(0)
                }
            }
            "GetModuleHandleA" => {
                if a[0] == 0 {
                    self.base
                } else {
                    let s = self.mem.try_cstr(a[0]).unwrap_or_default().to_ascii_lowercase();
                    let short = s.rsplit(['\\', '/']).next().unwrap_or(&s).to_string();
                    let key = if short.contains('.') { short } else { format!("{short}.dll") };
                    self.loaded_modules.get(&key).or_else(|| self.loaded_modules.get(&s)).copied().unwrap_or(0)
                }
            }
            "GetModuleHandleExW" | "GetModuleHandleExA" => {
                let h = if a[0] & 4 != 0 && a[1] != 0 {
                    let addr = a[1];
                    self.module_images.iter()
                        .find(|(&b, im)| addr >= b && addr < b + im.size)
                        .map(|(&b, _)| b)
                        .unwrap_or(self.base)
                } else if a[1] == 0 {
                    self.base
                } else {
                    let s = if name.ends_with('W') {
                        self.mem.try_wstr(a[1]).unwrap_or_default()
                    } else {
                        self.mem.try_cstr(a[1]).unwrap_or_default()
                    }.to_ascii_lowercase();
                    let short = s.rsplit(['\\', '/']).next().unwrap_or(&s).to_string();
                    let key = if short.contains('.') { short } else { format!("{short}.dll") };
                    self.loaded_modules.get(&key).copied().unwrap_or(0)
                };
                if h != 0 {
                    if a[2] != 0 { self.wptr(a[2], h); }
                    1
                } else {
                    self.fail(126, 0)
                }
            }
            "GetModuleFileNameW" => {
                let s = self.module_paths.get(&a[0]).cloned().unwrap_or_else(|| self.exe_win.clone());
                self.mem.put_wstr(a[1], &s, a[2] as u32 as usize) as u64
            }
            "GetModuleFileNameA" => {
                let s = self.module_paths.get(&a[0]).cloned().unwrap_or_else(|| self.exe_win.clone());
                self.put_cstr(a[1], &s, a[2] as u32 as usize) as u64
            }
            "LoadLibraryW" => self.load_library_ex(a[0], true, 0)?,
            "LoadLibraryExW" => self.load_library_ex(a[0], true, a[2])?,
            "LoadLibraryA" => self.load_library_ex(a[0], false, 0)?,
            "LoadLibraryExA" => self.load_library_ex(a[0], false, a[2])?,
            "GetProcAddress" => self.get_proc_address(a[0], a[1], 0)?,
            "FreeLibrary" => 1,
            "CharNextW" => {
                let p = a[0];
                if p == 0 || self.mem.u16(p) == 0 { p } else { p + 2 }
            }
            "CharPrevW" => {
                let start = a[0];
                let current = a[1];
                if start == 0 || current <= start { start } else { current.saturating_sub(2).max(start) }
            }
            "MulDiv" => {
                let x = a[0] as u32 as i32 as i64;
                let y = a[1] as u32 as i32 as i64;
                let divisor = a[2] as u32 as i32 as i64;
                if divisor == 0 {
                    u32::MAX as u64
                } else {
                    let product = x * y;
                    let mut q = product / divisor;
                    let rem = product % divisor;
                    if rem != 0 && rem.abs() * 2 >= divisor.abs() {
                        q += if (product < 0) ^ (divisor < 0) { -1 } else { 1 };
                    }
                    if q < i32::MIN as i64 || q > i32::MAX as i64 {
                        u32::MAX as u64
                    } else {
                        (q as i32 as u32) as u64
                    }
                }
            }
            "GetLastError" => self.last_error as u64,
            "SetLastError" => { self.last_error = a[0] as u32; 0 }
            "SetUnhandledExceptionFilter" => 0,
            "IsProcessorFeaturePresent" => 0,
            "IsDebuggerPresent" => 0,
            "RtlUnwindEx" => return Err("program zgłosił wyjątek (SEH nie jest obsługiwany)".into()),
            "RtlLookupFunctionEntry" | "RtlPcToFileHeader" => 0,
            "RaiseException" => return Err(format!("program zgłosił wyjątek {:#x}", a[0] as u32)),
            "GetVersion" => (19045u64 << 16) | 10,
            "VerSetConditionMask" => if self.img.arch.is_64() { a[0] } else { a[0] | (a[1] << 32) },
            "VerifyVersionInfoW" | "VerifyVersionInfoA" => 1,
            "GetSystemInfo" => {
                if a[0] != 0 {
                    let arch_id = match self.preferred_arch.unwrap_or(self.img.arch) {
                        Arch::Arm64 => 12,
                        Arch::X64 => 9,
                        Arch::X86 => 0,
                    };
                    if self.img.arch.is_64() {
                        self.mem.fill(a[0], 48, 0);
                        self.mem.w16(a[0], arch_id);
                        self.mem.w32(a[0] + 4, 4096);
                        self.mem.w64(a[0] + 8, self.base);
                        self.mem.w64(a[0] + 16, self.heap_end);
                        self.mem.w32(a[0] + 32, 4);
                        self.mem.w32(a[0] + 36, 4096);
                    } else {
                        self.mem.fill(a[0], 36, 0);
                        self.mem.w16(a[0], arch_id);
                        self.mem.w32(a[0] + 4, 4096);
                        self.mem.w32(a[0] + 8, self.base as u32);
                        self.mem.w32(a[0] + 12, self.heap_end as u32);
                        self.mem.w32(a[0] + 20, 4);
                        self.mem.w32(a[0] + 24, 4096);
                    }
                }
                0
            }
            "GlobalMemoryStatusEx" => {
                if a[0] != 0 {
                    let len = self.mem.u32(a[0]).min(64);
                    self.mem.fill(a[0], len as usize, 0);
                    self.mem.w32(a[0], 64);
                    self.mem.w32(a[0] + 4, 40);
                    self.mem.w64(a[0] + 8, 2u64 << 30);
                    self.mem.w64(a[0] + 16, 1u64 << 30);
                }
                1
            }
            "GetSystemDefaultLangID" | "GetUserDefaultLangID" => 0x0409,
            "GetLargePageMinimum" => 0,
            "InitializeSListHead" => { self.mem.fill(a[0], 16, 0); 0 }
            "InitializeCriticalSection" => { self.mem.fill(a[0], 40, 0); 0 }
            "InitializeCriticalSectionAndSpinCount" | "InitializeCriticalSectionEx" => {
                self.mem.fill(a[0], 40, 0);
                1
            }
            "EnterCriticalSection" | "LeaveCriticalSection" | "DeleteCriticalSection" => 0,
            "CreateEventW" => self.add_handle(Handle::Event { signaled: a[2] != 0 }),
            "SetEvent" => {
                if let Some(Handle::Event { signaled }) = self.handles.get_mut(&a[0]) { *signaled = true; }
                1
            }
            "WaitForSingleObject" | "WaitForMultipleObjects" => 0, // WAIT_OBJECT_0
            "CreateThread" => {
                let tid = 1002 + self.in_thread_depth;
                if a[5] != 0 { self.mem.w32(a[5], tid); }
                if a[4] & 0x0000_0004 != 0 {
                    self.add_handle(Handle::SuspendedThread { start: a[2], param: a[3], _tid: tid })
                } else {
                    let code = self.run_thread(a[2], a[3])?;
                    self.add_handle(Handle::Thread { exit_code: code })
                }
            }
            "ResumeThread" => {
                let info = match self.handles.get(&a[0]) {
                    Some(Handle::SuspendedThread { start, param, .. }) => Some((*start, *param)),
                    _ => None,
                };
                if let Some((start, param)) = info {
                    let code = self.run_thread(start, param)?;
                    self.handles.insert(a[0], Handle::Thread { exit_code: code });
                    1
                } else { 0 }
            }
            "GetExitCodeThread" => {
                let code = match self.handles.get(&a[0]) {
                    Some(Handle::Thread { exit_code }) => *exit_code,
                    _ => 0,
                };
                if a[1] != 0 { self.mem.w32(a[1], code); }
                1
            }
            "ExitThread" | "FreeLibraryAndExitThread" => {
                if self.in_thread_depth > 0 {
                    self.thread_exit = Some(a[0] as u32);
                } else {
                    self.exit = Some(a[0] as u32);
                }
                0
            }
            "CreateToolhelp32Snapshot" => self.add_handle(Handle::Snapshot),
            "Process32FirstW" | "Process32NextW" => 0,
            "TlsAlloc" | "FlsAlloc" => {
                let k = (1..self.tls.len()).find(|&k| self.tls[k] == 0).unwrap_or(0);
                self.tls[k] = INVALID;
                k as u64
            }
            "TlsGetValue" | "FlsGetValue" => {
                self.last_error = 0;
                self.tls.get(a[0] as usize).map_or(0, |&v| if v == INVALID { 0 } else { v })
            }
            "TlsSetValue" | "FlsSetValue" => {
                if let Some(s) = self.tls.get_mut(a[0] as usize) { *s = a[1]; }
                1
            }
            "TlsFree" | "FlsFree" => {
                if let Some(s) = self.tls.get_mut(a[0] as usize) { *s = 0; }
                1
            }
            // ---- pamięć ----
            "GetProcessHeap" => 0x5000,
            "HeapAlloc" => self.alloc(a[2]),
            "HeapReAlloc" => self.realloc(a[2], a[3]),
            "HeapFree" => { self.release(a[2]); 1 }
            "HeapSize" => self.sizes.get(&a[2]).copied().unwrap_or(INVALID),
            "GlobalAlloc" => self.alloc(a[1]),
            "GlobalFree" | "LocalFree" => { self.release(a[0]); 0 }
            "GlobalLock" => a[0],
            "GlobalUnlock" => 1,
            "GlobalSize" => self.sizes.get(&a[0]).copied().unwrap_or(0),
            "VirtualAlloc" => if a[0] != 0 { a[0] } else { self.alloc(a[1]) },
            "VirtualFree" => { if a[2] & 0x8000 != 0 { self.release(a[0]); } 1 }
            "VirtualProtect" => { if a[3] != 0 { self.mem.w32(a[3], 0x40); } 1 }
            "VirtualQuery" => {
                if self.img.arch.is_64() {
                    if a[1] != 0 {
                        self.mem.fill(a[1], 48, 0);
                        self.mem.w64(a[1], a[0] & !0xfff);
                        self.mem.w64(a[1] + 24, 0x10000);
                        self.mem.w32(a[1] + 32, 0x1000);
                        self.mem.w32(a[1] + 36, 0x04);
                    }
                    48
                } else {
                    if a[1] != 0 {
                        self.mem.fill(a[1], 28, 0);
                        self.mem.w32(a[1], (a[0] & !0xfff) as u32);
                        self.mem.w32(a[1] + 12, 0x10000);
                        self.mem.w32(a[1] + 16, 0x1000);
                        self.mem.w32(a[1] + 20, 0x04);
                    }
                    28
                }
            }
            "CreateFileMappingW" => self.add_handle(Handle::Mapping),
            "MapViewOfFile" => self.alloc(1024 * 64),
            "UnmapViewOfFile" => 1,
            // ---- zasoby PE ----
            "FindResourceW" | "FindResourceExW" | "FindResourceA" | "FindResourceExA" => {
                let is_wide = name.ends_with('W');
                let (tid, tname) = if is_wide { self.str_or_int_res(a[2]) } else { self.str_or_int_res_a(a[2]) };
                let (nid, nname) = if is_wide { self.str_or_int_res(a[1]) } else { self.str_or_int_res_a(a[1]) };
                let (mod_base, root) = self.module_res_for(a[0]);
                pe::resource_ex_at(&mut self.mem, mod_base, root, tid, tname.as_deref(), nid, nname.as_deref())
                    .map(|(addr, sz)| {
                        let res = self.alloc(16);
                        self.mem.w64(res, addr);
                        self.mem.w32(res + 8, sz);
                        res
                    })
                    .unwrap_or_else(|| self.fail(1813, 0))
            }
            "LoadResource" => if a[1] != 0 { self.mem.u64(a[1]) } else { 0 },
            "LockResource" => a[0],
            "SizeofResource" => if a[1] != 0 { self.mem.u32(a[1] + 8) as u64 } else { 0 },
            // ---- czas ----
            "QueryPerformanceCounter" => { let c = self.x86.as_ref().map_or(self.cpu.count, |x| x.count); self.mem.w64(a[0], c); 1 }
            "GetTickCount" | "GetTickCount64" => self.start_instant.elapsed().as_millis() as u64,
            "GetSystemTimeAsFileTime" => {
                let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                self.mem.w64(a[0], (t.as_nanos() / 100) as u64 + 116_444_736_000_000_000);
                0
            }
            "FileTimeToLocalFileTime" => { if a[1] != 0 { let v = self.mem.u64(a[0]); self.mem.w64(a[1], v); } 1 }
            "FileTimeToSystemTime" => {
                if a[1] != 0 {
                    self.mem.fill(a[1], 16, 0);
                    self.mem.w16(a[1], 2026);
                    self.mem.w16(a[1] + 2, 1);
                    self.mem.w16(a[1] + 6, 1);
                }
                1
            }
            "FileTimeToDosDateTime" => {
                if a[1] != 0 { self.mem.w16(a[1], 0x5C21); }
                if a[2] != 0 { self.mem.w16(a[2], 0); }
                1
            }
            "CompareFileTime" => {
                let x = self.mem.u64(a[0]);
                let y = self.mem.u64(a[1]);
                if x < y { INVALID } else if x > y { 1 } else { 0 }
            }
            // ---- teksty ----
            "lstrlenW" => self.mem.wstr(a[0]).encode_utf16().count() as u64,
            "lstrlenA" => self.cstr(a[0]).len() as u64,
            "lstrcpynW" => {
                // cchMax jest signed INT; wartość ujemna oznacza niepoprawne
                // wywołanie, a nie ogromny bufor po rzutowaniu na usize.
                let cap = a[2] as u32 as i32;
                if a[0] == 0 || a[1] == 0 || cap <= 0 {
                    0
                } else {
                    let src = self.mem.wstr(a[1]);
                    self.mem.put_wstr(a[0], &src, (cap as usize).min(32768));
                    a[0]
                }
            }
            "lstrcmpiW" => {
                let left = self.mem.wstr(a[0]).to_lowercase();
                let right = self.mem.wstr(a[1]).to_lowercase();
                left.cmp(&right) as i32 as u64
            }
            "SetErrorMode" => 0,
            "GetVersionExW" | "GetVersionExA" => {
                let p = a[0];
                if p == 0 { 0 } else {
                    let size = self.mem.u32(p) as usize;
                    if size < 20 { 0 } else {
                        self.mem.w32(p + 4, 10);
                        self.mem.w32(p + 8, 0);
                        self.mem.w32(p + 12, 19045);
                        self.mem.w32(p + 16, 2);
                        if name.ends_with('W') {
                            let cap = size.saturating_sub(20).min(256);
                            for i in 0..cap { self.mem.w8(p + 20 + i as u64, 0); }
                            if size >= 284 {
                                self.mem.w16(p + 276, 1);
                                self.mem.w16(p + 278, 0x0100);
                                self.mem.w8(p + 280, 0);
                            }
                        } else {
                            let cap = size.saturating_sub(20).min(128);
                            for i in 0..cap { self.mem.w8(p + 20 + i as u64, 0); }
                            if size >= 156 {
                                self.mem.w8(p + 148, 1);
                                self.mem.w16(p + 150, 0x0100);
                                self.mem.w8(p + 152, 0);
                            }
                        }
                        1
                    }
                }
            }
            "wsprintfW" => {
                if a[0] == 0 || a[1] == 0 { 0 } else {
                    let fmt = self.mem.wstr(a[1]);
                    let mut out = String::new();
                    let mut chars = fmt.chars().peekable();
                    let mut arg = 2usize;
                    while let Some(ch) = chars.next() {
                        if ch != '%' { out.push(ch); continue; }
                        if chars.peek() == Some(&'%') { chars.next(); out.push('%'); continue; }
                        let mut spec = String::new();
                        while let Some(&c) = chars.peek() {
                            if c.is_ascii_alphabetic() { spec.push(c); chars.next(); break; }
                            spec.push(c); chars.next();
                        }
                        let conv = spec.chars().last().unwrap_or(' ');
                        let value = a.get(arg).copied().unwrap_or(0);
                        arg += 1;
                        match conv {
                            's' | 'S' => out.push_str(&self.mem.wstr(value)),
                            'c' | 'C' => out.push(char::from_u32(value as u32 & 0xffff).unwrap_or(char::from_u32(0xfffd).unwrap())),
                            'd' | 'i' => out.push_str(&(value as u32 as i32).to_string()),
                            'u' => out.push_str(&(value as u32).to_string()),
                            'x' => out.push_str(&format!("{:x}", value as u32)),
                            'X' => out.push_str(&format!("{:X}", value as u32)),
                            'p' => out.push_str(&format!("{:x}", value as u32)),
                            _ => { out.push('%'); out.push_str(&spec); }
                        }
                    }
                    self.mem.put_wstr(a[0], &out, 32768) as u64
                }
            }
            "lstrcpyW" | "lstrcatW" => {
                let s = self.mem.wstr(a[1]);
                let at = if name == "lstrcatW" { a[0] + 2 * self.mem.wstr(a[0]).encode_utf16().count() as u64 } else { a[0] };
                self.mem.put_wstr(at, &s, 32768);
                a[0]
            }
            "CharUpperW" => {
                if a[0] <= 0xffff {
                    (a[0] as u8 as char).to_ascii_uppercase() as u64
                } else {
                    let s = self.mem.wstr(a[0]).to_uppercase();
                    self.mem.put_wstr(a[0], &s, s.encode_utf16().count() + 1);
                    a[0]
                }
            }
            "GetACP" | "GetOEMCP" | "GetConsoleOutputCP" => 65001,
            "IsValidCodePage" => 1,
            "GetCPInfo" => {
                self.mem.fill(a[1], 18, 0);
                self.mem.w32(a[1], 4);
                self.mem.write(a[1] + 4, 1, b'?' as u128);
                1
            }
            "MultiByteToWideChar" => {
                let src = self.bytes_arg(a[2], a[3] as i32);
                let wide: Vec<u16> = String::from_utf8_lossy(&src).encode_utf16().collect();
                if a[5] as u32 != 0 {
                    if wide.len() > a[5] as u32 as usize { return Ok(self.fail(122, 0)); }
                    for (i, c) in wide.iter().enumerate() { self.mem.w16(a[4] + 2 * i as u64, *c); }
                }
                wide.len() as u64
            }
            "WideCharToMultiByte" => {
                let src = self.wide_arg(a[2], a[3] as i32);
                let out = String::from_utf16_lossy(&src).into_bytes();
                if a[5] as u32 != 0 {
                    if out.len() > a[5] as u32 as usize { return Ok(self.fail(122, 0)); }
                    self.mem.write_bytes(a[4], &out);
                }
                out.len() as u64
            }
            "LCMapStringW" => {
                let src = self.wide_arg(a[2], a[3] as i32);
                if a[5] as u32 != 0 {
                    for (i, &c) in src.iter().take(a[5] as u32 as usize).enumerate() {
                        let c = match (a[1] & 0x300, u8::try_from(c)) {
                            (0x100, Ok(b)) => b.to_ascii_lowercase() as u16,
                            (0x200, Ok(b)) => b.to_ascii_uppercase() as u16,
                            _ => c,
                        };
                        self.mem.w16(a[4] + 2 * i as u64, c);
                    }
                }
                src.len() as u64
            }
            "GetStringTypeW" => {
                let src = self.wide_arg(a[1], a[2] as i32);
                for (i, &c) in src.iter().enumerate() {
                    let ch = char::from_u32(c as u32).unwrap_or(' ');
                    let mut t = 0u16;
                    if ch.is_uppercase() { t |= 1 | 0x100; }
                    if ch.is_lowercase() { t |= 2 | 0x100; }
                    if ch.is_ascii_digit() { t |= 4; }
                    if ch.is_whitespace() { t |= 8; }
                    if ch.is_ascii_punctuation() { t |= 0x10; }
                    if ch.is_control() { t |= 0x20; }
                    self.mem.w16(a[3] + 2 * i as u64, t);
                }
                1
            }
            "FormatMessageW" => {
                let s = format!("Błąd Windows {}", a[2] as u32);
                if a[0] & 0x100 != 0 {
                    let p = self.new_wstr(&s);
                    self.wptr(a[4], p);
                } else {
                    self.mem.put_wstr(a[4], &s, a[5] as u32 as usize);
                }
                s.encode_utf16().count() as u64
            }
            // ---- pliki ----
            "CreateFileW" => self.create_file(a),
            "ReadFile" => {
                let want = (a[2] as u32 as usize).min(64 << 20);
                if want == 0 {
                    if a[3] != 0 { self.mem.w32(a[3], 0); }
                    return Ok(1);
                }
                let direct_res = match self.mem.bytes_mut(a[1], want) {
                    Some(dst) => match self.handles.get_mut(&a[0]) {
                        Some(Handle::File(f)) => Some(f.read(dst)),
                        _ => Some(Ok(0)),
                    },
                    None => None,
                };
                let n = match direct_res {
                    Some(r) => r,
                    None => {
                        self.io_buf.resize(want.min(1 << 20), 0);
                        let r = match self.handles.get_mut(&a[0]) {
                            Some(Handle::File(f)) => f.read(&mut self.io_buf),
                            _ => Ok(0),
                        };
                        if let Ok(read_n) = r {
                            self.mem.write_bytes(a[1], &self.io_buf[..read_n]);
                            Ok(read_n)
                        } else {
                            r
                        }
                    }
                };
                match n {
                    Ok(n) => {
                        if a[3] != 0 { self.mem.w32(a[3], n as u32); }
                        1
                    }
                    Err(e) => self.io_fail(e, 0),
                }
            }
            "WriteFile" | "WriteConsoleW" => {
                let len = a[2] as u32 as usize;
                let ok = if name == "WriteFile" {
                    let data = self.mem.bytes(a[1], len);
                    match self.handles.get_mut(&a[0]) {
                        Some(Handle::File(f)) => f.write_all(data).is_ok(),
                        Some(Handle::Std) => {
                            let s = String::from_utf8_lossy(data).into_owned();
                            self.host.log(&s);
                            true
                        }
                        _ => false,
                    }
                } else {
                    let data = String::from_utf16_lossy(&self.wide_arg(a[1], len as i32)).into_bytes();
                    self.write_handle(a[0], &data)
                };
                if a[3] != 0 { self.mem.w32(a[3], if ok { len as u32 } else { 0 }); }
                ok as u64
            }
            "SetFilePointer" => {
                let high = if a[2] != 0 { self.mem.u32(a[2]) as i32 as i64 } else { (a[1] as u32 as i32 as i64) >> 32 };
                match self.seek(a[0], (high << 32) | a[1] as u32 as i64, a[3]) {
                    Some(p) => {
                        if a[2] != 0 { self.mem.w32(a[2], (p >> 32) as u32); }
                        self.last_error = 0;
                        p & 0xffff_ffff
                    }
                    None => self.fail(ERR_ACCESS_DENIED, 0xffff_ffff),
                }
            }
            "SetFilePointerEx" => {
                let (dist, out_ptr, method) = if self.img.arch.is_64() {
                    (a[1] as i64, a[2], a[3])
                } else {
                    (((a[1] & 0xffff_ffff) | (a[2] << 32)) as i64, a[3], a[4])
                };
                match self.seek(a[0], dist, method) {
                    Some(p) => {
                        if out_ptr != 0 { self.mem.w64(out_ptr, p); }
                        1
                    }
                    None => self.fail(ERR_ACCESS_DENIED, 0),
                }
            }
            "GetFileSize" => {
                let sz = match self.handles.get(&a[0]) {
                    Some(Handle::File(f)) => f.metadata().map(|m| m.len()).ok(),
                    _ => None,
                };
                match sz {
                    Some(len) => {
                        if a[1] != 0 { self.mem.w32(a[1], (len >> 32) as u32); }
                        len & 0xffff_ffff
                    }
                    None => INVALID & 0xffff_ffff,
                }
            }
            "GetFileInformationByHandle" => {
                let meta = match self.handles.get(&a[0]) {
                    Some(Handle::File(f)) => f.metadata().ok(),
                    _ => None,
                };
                if let Some(m) = meta {
                    self.mem.fill(a[1], 52, 0);
                    self.mem.w32(a[1], if m.is_dir() { 0x10 } else { 0x80 });
                    self.mem.w32(a[1] + 32, (m.len() >> 32) as u32);
                    self.mem.w32(a[1] + 36, m.len() as u32);
                    self.mem.w32(a[1] + 40, 1);
                    1
                } else { 0 }
            }
            "SetEndOfFile" => {
                let ok = match self.handles.get_mut(&a[0]) {
                    Some(Handle::File(f)) => match f.stream_position() {
                        Ok(pos) => f.set_len(pos).is_ok(),
                        Err(_) => false,
                    },
                    _ => false,
                };
                ok as u64
            }
            "CloseHandle" | "FindClose" | "FindCloseChangeNotification" => self.handles.remove(&a[0]).is_some() as u64,
            "FlushFileBuffers" | "SetFileTime" | "SetFileAttributesW" => 1,
            "GetFileType" => match self.handles.get(&a[0]) {
                Some(Handle::File(_)) => 1,
                _ => 2,
            },
            "GetStdHandle" => match a[0] as u32 as i32 { -10 => 1, -11 => 2, -12 => 3, _ => INVALID },
            "SetStdHandle" => 1,
            "GetConsoleMode" => 0,
            "GetFileAttributesW" => {
                let (_, p) = self.path(a[0]);
                match std::fs::metadata(p) {
                    Ok(m) => if m.is_dir() { 0x10 } else { 0x80 },
                    Err(e) => self.io_fail(e, 0xffff_ffff),
                }
            }
            "CreateDirectoryW" => {
                let (_, p) = self.path(a[0]);
                match std::fs::create_dir(p) {
                    Ok(()) => 1,
                    Err(e) => self.io_fail(e, 0),
                }
            }
            "RemoveDirectoryW" => {
                let (_, p) = self.path(a[0]);
                match std::fs::remove_dir(p) {
                    Ok(()) => 1,
                    Err(e) => self.io_fail(e, 0),
                }
            }
            "DeleteFileW" => {
                let (_, p) = self.path(a[0]);
                if p == self.exe_host { return Ok(self.fail(ERR_ACCESS_DENIED, 0)); }
                match std::fs::remove_file(p) {
                    Ok(()) => 1,
                    Err(e) => self.io_fail(e, 0),
                }
            }
            "MoveFileW" | "MoveFileExW" | "MoveFileWithProgressW" => {
                let (_, from) = self.path(a[0]);
                if a[1] == 0 || from == self.exe_host { return Ok(1); }
                let (_, to) = self.path(a[1]);
                match std::fs::rename(from, to) {
                    Ok(()) => 1,
                    Err(e) => self.io_fail(e, 0),
                }
            }
            "CopyFileExW" => {
                let (_, from) = self.path(a[0]);
                let (_, to) = self.path(a[1]);
                match std::fs::copy(from, to) {
                    Ok(_) => 1,
                    Err(e) => self.io_fail(e, 0),
                }
            }
            "CreateHardLinkW" => {
                let (_, to) = self.path(a[0]);
                let (_, from) = self.path(a[1]);
                match std::fs::hard_link(from, to) {
                    Ok(()) => 1,
                    Err(e) => self.io_fail(e, 0),
                }
            }
            "FindFirstFileW" => self.find_first_ex(a[0], a[1], true),
            "FindFirstFileA" => self.find_first_ex(a[0], a[1], false),
            "FindFirstFileExW" => self.find_first_ex(a[0], a[2], true),
            "FindFirstFileExA" => self.find_first_ex(a[0], a[2], false),
            "FindNextFileW" | "FindNextFileA" => {
                let next = match self.handles.get_mut(&a[0]) {
                    Some(Handle::Find(q)) => q.pop_front(),
                    _ => None,
                };
                match next {
                    Some(e) => {
                        if name.ends_with('W') { self.find_data(a[1], &e); } else { self.find_data_a(a[1], &e); }
                        1
                    }
                    None => self.fail(ERR_NO_MORE_FILES, 0),
                }
            }
            "FindFirstStreamW" | "FindNextStreamW" => self.fail(ERR_NO_MORE_FILES, if name == "FindFirstStreamW" { INVALID } else { 0 }),
            "FindFirstChangeNotificationW" => INVALID,
            "FindNextChangeNotification" => 0,
            "GetSystemDirectoryW" => self.mem.put_wstr(a[0], "C:\\Windows\\System32", a[1] as u32 as usize) as u64,
            "GetWindowsDirectoryW" => self.mem.put_wstr(a[0], "C:\\Windows", a[1] as u32 as usize) as u64,
            "GetTempPathW" => self.mem.put_wstr(a[1], "C:\\Temp\\", a[0] as u32 as usize) as u64,
            "GetTempFileNameW" => {
                let dir = if a[0] != 0 { self.mem.wstr(a[0]) } else { "C:\\Temp\\".to_string() };
                let prefix = if a[1] != 0 { self.mem.wstr(a[1]) } else { "WLT".to_string() };
                let prefix: String = prefix.chars().filter(|c| c.is_ascii_alphanumeric()).take(3).collect();
                let id = if a[2] != 0 { a[2] as u32 } else {
                    (self.start_instant.elapsed().as_nanos() as u32).max(1)
                };
                let prefix = if prefix.is_empty() { "WLT" } else { &prefix };
                let name = format!("{prefix}{id:08X}.tmp");
                let full = format!("{}{}", if dir.ends_with('\\') || dir.ends_with('/') { dir } else { format!("{dir}\\") }, name);
                let host_path = fs::host_path(&self.drive, &fs::normalize(&full, &self.cwd));
                if a[3] == 0 { return Ok(self.fail(87, 0)); }
                if a[2] == 0 {
                    if let Err(e) = OpenOptions::new().write(true).create_new(true).open(&host_path) {
                        return Ok(self.io_fail(e, 0));
                    }
                }
                self.mem.put_wstr(a[3], &full, 260);
                id as u64
            },
            "GetCurrentDirectoryW" => {
                let c = self.cwd.clone();
                self.mem.put_wstr(a[1], &c, a[0] as u32 as usize) as u64
            }
            "GetLogicalDriveStringsW" => {
                if a[0] as u32 >= 4 && a[1] != 0 {
                    for (i, ch) in "C:\\\0\0".encode_utf16().enumerate() {
                        self.mem.w16(a[1] + 2 * i as u64, ch);
                    }
                }
                4
            }
            "GetDriveTypeW" => 3, // DRIVE_FIXED
            "GetDiskFreeSpaceW" => {
                if a[1] != 0 { self.mem.w32(a[1], 8); }
                if a[2] != 0 { self.mem.w32(a[2], 512); }
                if a[3] != 0 { self.mem.w32(a[3], 1024 * 256); }
                if a[4] != 0 { self.mem.w32(a[4], 1024 * 512); }
                1
            }
            "GetDiskFreeSpaceExW" => {
                if a[1] != 0 { self.mem.w64(a[1], 4u64 << 30); }
                if a[2] != 0 { self.mem.w64(a[2], 8u64 << 30); }
                if a[3] != 0 { self.mem.w64(a[3], 4u64 << 30); }
                1
            }
            "GetVolumeInformationW" => {
                if a[1] != 0 { self.mem.put_wstr(a[1], "WinLite", a[2] as u32 as usize); }
                if a[3] != 0 { self.mem.w32(a[3], 0x1234_5678); }
                if a[4] != 0 { self.mem.w32(a[4], 255); }
                if a[6] != 0 { self.mem.put_wstr(a[6], "NTFS", a[7] as u32 as usize); }
                1
            }
            "GetCompressedFileSizeW" => {
                let (_, p) = self.path(a[0]);
                match std::fs::metadata(p) {
                    Ok(m) => {
                        if a[1] != 0 { self.mem.w32(a[1], (m.len() >> 32) as u32); }
                        m.len() & 0xffff_ffff
                    }
                    Err(e) => self.io_fail(e, 0xffff_ffff),
                }
            }
            "DeviceIoControl" => 0,
            "CreateProcessW" | "CreateProcessA" => {
                let is_wide = name.ends_with('W');
                let app = if a[0] == 0 { String::new() } else if is_wide { self.mem.wstr(a[0]) } else { self.cstr(a[0]) };
                let cmd = if a[1] == 0 { String::new() } else if is_wide { self.mem.wstr(a[1]) } else { self.cstr(a[1]) };
                let pi = self.stack_arg(9);
                match self.spawn_child(&app, &cmd)? {
                    Some(code) => {
                        let hp = self.add_handle(Handle::Process { exit_code: code });
                        let ht = self.add_handle(Handle::Thread { exit_code: code });
                        if pi != 0 {
                            if self.img.arch.is_64() {
                                self.mem.w64(pi, hp);
                                self.mem.w64(pi + 8, ht);
                                self.mem.w32(pi + 16, 1002);
                                self.mem.w32(pi + 20, 1003);
                            } else {
                                self.mem.w32(pi, hp as u32);
                                self.mem.w32(pi + 4, ht as u32);
                                self.mem.w32(pi + 8, 1002);
                                self.mem.w32(pi + 12, 1003);
                            }
                        }
                        1
                    }
                    None => self.fail(ERR_FILE_NOT_FOUND, 0),
                }
            }
            "GetExitCodeProcess" => {
                let code = match self.handles.get(&a[0]) {
                    Some(Handle::Process { exit_code }) => *exit_code,
                    _ => 0,
                };
                if a[1] != 0 { self.mem.w32(a[1], code); }
                1
            }
            // ---- powłoka i COM ----
            "SHGetFolderPathW" | "SHGetSpecialFolderPathW" => {
                let csidl = if name == "SHGetFolderPathW" { a[1] } else { a[2] };
                let out = if name == "SHGetFolderPathW" { a[4] } else { a[1] };
                let s = match csidl & 0xff {
                    0x26 | 0x2a => "C:\\Program Files",
                    0x02 | 0x17 => "C:\\Users\\Public\\Start Menu\\Programs",
                    0x00 | 0x10 | 0x19 => "C:\\Users\\Public\\Desktop",
                    0x05 => "C:\\Users\\Public\\Documents",
                    _ => "C:\\Users\\Public",
                };
                self.mem.put_wstr(out, s, 260);
                if name == "SHGetFolderPathW" { 0 } else { 1 }
            }
            "SHGetSpecialFolderLocation" => { if a[2] != 0 { self.wptr(a[2], 0); } 0x8000_4005 }
            "SHGetDesktopFolder" => { if a[0] != 0 { self.wptr(a[0], 0); } 0x8000_4005 }
            "SHBrowseForFolderW" | "SHGetPathFromIDListW" | "SHGetPathFromIDListEx" => 0,
            "SHGetFileInfoW" => 0,
            "SHChangeNotify" | "SHFileOperationW" => 0,
            "ShellExecuteW" | "ShellExecuteA" => {
                let is_wide = name.ends_with('W');
                let file = if a[2] == 0 { String::new() } else if is_wide { self.mem.wstr(a[2]) } else { self.cstr(a[2]) };
                let parms = if a[3] == 0 { String::new() } else if is_wide { self.mem.wstr(a[3]) } else { self.cstr(a[3]) };
                if file.is_empty() { 2 } else if self.spawn_child(&file, &parms)?.is_some() { 42 } else { 2 }
            }
            "ShellExecuteExW" | "ShellExecuteExA" => {
                let p = a[0];
                if p == 0 { 0 } else {
                    let is_wide = name.ends_with('W');
                    let is_64 = self.img.arch.is_64();
                    let lp_file = self.rptr(p + if is_64 { 24 } else { 16 });
                    let lp_parm = self.rptr(p + if is_64 { 32 } else { 20 });
                    let file = if lp_file == 0 { String::new() } else if is_wide { self.mem.wstr(lp_file) } else { self.cstr(lp_file) };
                    let parms = if lp_parm == 0 { String::new() } else if is_wide { self.mem.wstr(lp_parm) } else { self.cstr(lp_parm) };
                    match self.spawn_child(&file, &parms)? {
                        Some(code) => {
                            let hp = self.add_handle(Handle::Process { exit_code: code });
                            self.wptr(p + if is_64 { 56 } else { 32 }, 42);
                            self.wptr(p + if is_64 { 104 } else { 56 }, hp);
                            1
                        }
                        None => {
                            self.wptr(p + if is_64 { 56 } else { 32 }, 2);
                            self.fail(ERR_FILE_NOT_FOUND, 0)
                        }
                    }
                }
            }
            "ExtractIconExW" => 0,
            "CoInitialize" | "OleInitialize" | "CoUninitialize" | "OleUninitialize" => 0,
            "CoTaskMemAlloc" => self.alloc(a[0]),
            "CoTaskMemFree" => { self.release(a[0]); 0 }
            "ReleaseStgMedium" | "RegisterDragDrop" | "RevokeDragDrop" | "DoDragDrop" => 0,
            "CoCreateInstance" => {
                if a[4] != 0 { self.wptr(a[4], 0); }
                0x8004_0154 // REGDB_E_CLASSNOTREG
            }
            // ---- rejestr i bezpieczeństwo ----
            "RegOpenKeyExW" | "RegOpenKeyW" => {
                let p = self.reg_path(a[0], a[1]);
                let out = if name == "RegOpenKeyW" { a[2] } else { a[4] };
                if self.reg_key_exists(&p) || (self.reg_keys.contains_key(&a[0]) && a[1] == 0) {
                    self.reg_open(p, out)
                } else {
                    2
                }
            }
            "RegOpenKeyExA" | "RegOpenKeyA" => {
                let p = self.reg_path_a(a[0], a[1]);
                let out = if name == "RegOpenKeyA" { a[2] } else { a[4] };
                if self.reg_key_exists(&p) || (self.reg_keys.contains_key(&a[0]) && a[1] == 0) {
                    self.reg_open(p, out)
                } else {
                    2
                }
            }
            "RegCreateKeyExW" | "RegCreateKeyW" => {
                let p = self.reg_path(a[0], a[1]);
                let existed = self.reg_key_exists(&p);
                self.registry.entry(format!("{p}\\")).or_insert((0, Vec::new()));
                if name == "RegCreateKeyW" {
                    self.reg_open(p, a[2])
                } else {
                    let disp = self.stack_arg(8); if disp != 0 { self.mem.w32(disp, if existed { 2 } else { 1 }); }
                    self.reg_open(p, a[7])
                }
            }
            "RegCreateKeyExA" | "RegCreateKeyA" => {
                let p = self.reg_path_a(a[0], a[1]);
                let existed = self.reg_key_exists(&p);
                self.registry.entry(format!("{p}\\")).or_insert((0, Vec::new()));
                if name == "RegCreateKeyA" {
                    self.reg_open(p, a[2])
                } else {
                    let disp = self.stack_arg(8); if disp != 0 { self.mem.w32(disp, if existed { 2 } else { 1 }); }
                    self.reg_open(p, a[7])
                }
            }
            "RegSetValueExW" => {
                let base = self.reg_keys.get(&a[0]).cloned().unwrap_or_else(|| format!("{:x}", a[0] as u32));
                let val_name = if a[1] == 0 { String::new() } else { self.mem.wstr(a[1]) };
                let key = format!("{base}\\{val_name}").to_lowercase();
                let data = if a[4] != 0 { self.mem.bytes(a[4], (a[5] as u32 as usize).min(1 << 20)).to_vec() } else { Vec::new() };
                self.registry.insert(key, (a[3] as u32, data));
                0
            }
            "RegSetValueExA" => {
                let base = self.reg_keys.get(&a[0]).cloned().unwrap_or_else(|| format!("{:x}", a[0] as u32));
                let val_name = if a[1] == 0 { String::new() } else { self.cstr(a[1]) };
                let key = format!("{base}\\{val_name}").to_lowercase();
                let kind = a[3] as u32;
                let data = if a[4] != 0 {
                    let raw = self.mem.bytes(a[4], (a[5] as u32 as usize).min(1 << 20)).to_vec();
                    if kind == 1 || kind == 2 {
                        let s = String::from_utf8_lossy(&raw);
                        let mut w = Vec::with_capacity(s.len() * 2 + 2);
                        for u in s.encode_utf16() { w.extend_from_slice(&u.to_le_bytes()); }
                        w
                    } else { raw }
                } else { Vec::new() };
                self.registry.insert(key, (kind, data));
                0
            }
            "RegSetValueW" => {
                let key = format!("{}\\", self.reg_path(a[0], a[1]));
                let s = self.mem.wstr(a[3]);
                let w: Vec<u8> = s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect();
                self.registry.insert(key, (1, w));
                0
            }
            "RegSetValueA" => {
                let key = format!("{}\\", self.reg_path_a(a[0], a[1]));
                let s = self.cstr(a[3]);
                let w: Vec<u8> = s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect();
                self.registry.insert(key, (1, w));
                0
            }
            "RegQueryValueExW" => {
                let base = self.reg_keys.get(&a[0]).cloned().unwrap_or_else(|| format!("{:x}", a[0] as u32));
                let val_name = if a[1] == 0 { String::new() } else { self.mem.wstr(a[1]) };
                let key = format!("{base}\\{val_name}").to_lowercase();
                match self.registry.get(&key).cloned() {
                    Some((kind, data)) => {
                        if a[3] != 0 { self.mem.w32(a[3], kind); }
                        let cap = if a[5] != 0 { self.mem.u32(a[5]) as usize } else { 0 };
                        if a[5] != 0 { self.mem.w32(a[5], data.len() as u32); }
                        if a[4] != 0 && data.len() > cap { 234 } else {
                            if a[4] != 0 { self.mem.write_bytes(a[4], &data); }
                            0
                        }
                    }
                    None => 2,
                }
            }
            "RegQueryValueExA" => {
                let base = self.reg_keys.get(&a[0]).cloned().unwrap_or_else(|| format!("{:x}", a[0] as u32));
                let val_name = if a[1] == 0 { String::new() } else { self.cstr(a[1]) };
                let key = format!("{base}\\{val_name}").to_lowercase();
                match self.registry.get(&key).cloned() {
                    Some((kind, data)) => {
                        let out = if kind == 1 || kind == 2 {
                            let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                            let s = String::from_utf16_lossy(&units);
                            let mut b = s.into_bytes();
                            if !b.ends_with(&[0]) { b.push(0); }
                            b
                        } else { data };
                        if a[3] != 0 { self.mem.w32(a[3], kind); }
                        let cap = if a[5] != 0 { self.mem.u32(a[5]) as usize } else { 0 };
                        if a[5] != 0 { self.mem.w32(a[5], out.len() as u32); }
                        if a[4] != 0 && out.len() > cap { 234 } else {
                            if a[4] != 0 { self.mem.write_bytes(a[4], &out); }
                            0
                        }
                    }
                    None => 2,
                }
            }
            "RegQueryValueW" | "RegQueryValueA" => {
                let p = if name == "RegQueryValueW" { self.reg_path(a[0], a[1]) } else { self.reg_path_a(a[0], a[1]) };
                let key = format!("{p}\\");
                match self.registry.get(&key).cloned() {
                    Some((_, data)) => {
                        let out = if name == "RegQueryValueA" {
                            let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                            let mut b = String::from_utf16_lossy(&units).into_bytes();
                            if !b.ends_with(&[0]) { b.push(0); }
                            b
                        } else { data };
                        let cap = if a[3] != 0 { self.mem.u32(a[3]) as usize } else { 0 };
                        if a[3] != 0 { self.mem.w32(a[3], out.len() as u32); }
                        if a[2] != 0 && out.len() > cap { 234 } else {
                            if a[2] != 0 { self.mem.write_bytes(a[2], &out); }
                            0
                        }
                    }
                    None => 2,
                }
            }
            "RegDeleteValueW" | "RegDeleteValueA" => {
                let key = if name == "RegDeleteValueW" { self.reg_path(a[0], a[1]) } else { self.reg_path_a(a[0], a[1]) };
                if self.registry.remove(&key).is_some() { 0 } else { 2 }
            }
            "RegDeleteKeyW" | "RegDeleteKeyA" | "RegDeleteKeyExW" | "RegDeleteKeyExA" => {
                let p = if name.ends_with('W') { self.reg_path(a[0], a[1]) } else { self.reg_path_a(a[0], a[1]) };
                let prefix = format!("{p}\\");
                let before = self.registry.len();
                self.registry.retain(|k, _| k != &p && !k.starts_with(&prefix));
                if self.registry.len() < before { 0 } else { 2 }
            }
            "RegEnumKeyExW" | "RegEnumKeyExA" | "RegEnumKeyW" | "RegEnumKeyA" => {
                let base = self.reg_keys.get(&a[0]).cloned().unwrap_or_else(|| format!("{:x}", a[0] as u32));
                let subs = self.reg_subkeys(&base);
                let idx = a[1] as usize;
                let Some(sub) = subs.get(idx) else { return Ok(259); };
                if name == "RegEnumKeyW" {
                    self.mem.put_wstr(a[2], sub, a[3] as usize);
                } else if name == "RegEnumKeyA" {
                    self.put_cstr(a[2], sub, a[3] as usize);
                } else if name == "RegEnumKeyExW" {
                    let cap = if a[3] != 0 { self.mem.u32(a[3]) as usize } else { 0 };
                    let n = self.mem.put_wstr(a[2], sub, cap);
                    if a[3] != 0 { self.mem.w32(a[3], n as u32); }
                } else {
                    let cap = if a[3] != 0 { self.mem.u32(a[3]) as usize } else { 0 };
                    let n = self.put_cstr(a[2], sub, cap);
                    if a[3] != 0 { self.mem.w32(a[3], n as u32); }
                }
                0
            }
            "RegEnumValueW" | "RegEnumValueA" => {
                let base = self.reg_keys.get(&a[0]).cloned().unwrap_or_else(|| format!("{:x}", a[0] as u32));
                let vals = self.reg_values(&base);
                let idx = a[1] as usize;
                let Some((vname, kind, data)) = vals.get(idx) else { return Ok(259); };
                let cap = if a[3] != 0 { self.mem.u32(a[3]) as usize } else { 0 };
                let n = if name == "RegEnumValueW" {
                    self.mem.put_wstr(a[2], vname, cap)
                } else {
                    self.put_cstr(a[2], vname, cap)
                };
                if a[3] != 0 { self.mem.w32(a[3], n as u32); }
                if a[5] != 0 { self.mem.w32(a[5], *kind); }
                if a[7] != 0 {
                    let dcap = self.mem.u32(a[7]) as usize;
                    self.mem.w32(a[7], data.len() as u32);
                    if a[6] != 0 && dcap >= data.len() { self.mem.write_bytes(a[6], data); }
                }
                0
            }
            "RegQueryInfoKeyW" | "RegQueryInfoKeyA" => {
                let base = self.reg_keys.get(&a[0]).cloned().unwrap_or_else(|| format!("{:x}", a[0] as u32));
                let subs = self.reg_subkeys(&base);
                let vals = self.reg_values(&base);
                if a[4] != 0 { self.mem.w32(a[4], subs.len() as u32); }
                if a[5] != 0 { self.mem.w32(a[5], subs.iter().map(|s| s.len()).max().unwrap_or(0) as u32); }
                if a[7] != 0 { self.mem.w32(a[7], vals.len() as u32); }
                let max_vname = self.stack_arg(8);
                let max_vdata = self.stack_arg(9);
                if max_vname != 0 { self.mem.w32(max_vname, vals.iter().map(|(n, _, _)| n.len()).max().unwrap_or(0) as u32); }
                if max_vdata != 0 { self.mem.w32(max_vdata, vals.iter().map(|(_, _, d)| d.len()).max().unwrap_or(0) as u32); }
                0
            }
            "RegCloseKey" => 0,
            "GetUserNameW" => {
                let cap = self.mem.u32(a[1]) as usize; let n = self.mem.put_wstr(a[0], "User", cap);
                if a[1] != 0 { self.mem.w32(a[1], (n + 1) as u32); }
                1
            }
            "OpenProcessToken" => { if a[2] != 0 { self.wptr(a[2], 0x200); } 1 }
            "LookupPrivilegeValueW" | "AdjustTokenPrivileges" | "LookupAccountNameW" => 1,
            "GetFileSecurityW" | "SetFileSecurityW" | "LsaOpenPolicy" | "LsaClose" | "LsaAddAccountRights" => 0,
            // ---- COMCTL32 ----
            "InitCommonControlsEx" | "#17" => 1,
            "ImageList_Create" => self.user.create_image_list(a[0] as i32, a[1] as i32),
            "ImageList_Destroy" => self.user.image_lists.remove(&a[0]).is_some() as u64,
            "ImageList_AddMasked" | "ImageList_ReplaceIcon" => {
                let idx = if let Some(il) = self.user.image_lists.get_mut(&a[0]) {
                    let i = il.count; il.count += 1; i as u64
                } else { 0 };
                idx
            }
            "ImageList_GetImageCount" => self.user.image_lists.get(&a[0]).map_or(0, |il| il.count as u64),
            "CreateStatusWindowW" => {
                let title = self.mem.wstr(a[1]);
                self.user.create_window(0, "msctls_statusbar32", &title, a[0] as u32, 0, 0, 0, 22, a[2], a[3], 0, false, 0)
            }
            "CreateToolbarEx" => {
                self.user.create_window(0, "ToolbarWindow32", "", a[1] as u32, 0, 0, 0, 28, a[0], a[2], 0, false, 0)
            }
            "PropertySheetW" => 0,
            // ---- COMDLG32 ----
            "GetOpenFileNameW" | "GetSaveFileNameW" | "CommDlgExtendedError" => 0,
            // ---- USER32: klasy i okna ----
            "RegisterClassW" => self.register_class_ex(a[0], false, true),
            "RegisterClassExW" => self.register_class_ex(a[0], true, true),
            "RegisterClassA" => self.register_class_ex(a[0], false, false),
            "RegisterClassExA" => self.register_class_ex(a[0], true, false),
            "GetClassInfoW" | "GetClassInfoA" | "GetClassInfoExW" | "GetClassInfoExA" => {
                let is_wide = name.ends_with('W');
                let is_ex = name.contains("Ex");
                let cname = if a[1] <= 0xffff {
                    format!("#{}", a[1])
                } else if is_wide {
                    self.mem.try_wstr(a[1]).unwrap_or_default()
                } else {
                    self.mem.try_cstr(a[1]).unwrap_or_default()
                };
                if let Some(cls) = self.user.get_class(&cname).cloned() {
                    if a[2] != 0 {
                        if self.img.arch.is_64() {
                            self.mem.fill(a[2], if is_ex { 80 } else { 72 }, 0);
                            if is_ex { self.mem.w32(a[2], 80); }
                            self.mem.w32(a[2] + if is_ex { 4 } else { 0 }, cls.style);
                            self.mem.w64(a[2] + 8, cls.wndproc);
                            self.mem.w32(a[2] + 16, cls.cb_cls_extra);
                            self.mem.w32(a[2] + 20, cls.cb_wnd_extra);
                            self.mem.w64(a[2] + 24, cls.hinstance);
                            self.mem.w64(a[2] + 48, cls.hbrush);
                        } else if is_ex {
                            self.mem.fill(a[2], 48, 0);
                            self.mem.w32(a[2], 48);
                            self.mem.w32(a[2] + 4, cls.style);
                            self.mem.w32(a[2] + 8, cls.wndproc as u32);
                            self.mem.w32(a[2] + 12, cls.cb_cls_extra);
                            self.mem.w32(a[2] + 16, cls.cb_wnd_extra);
                            self.mem.w32(a[2] + 20, cls.hinstance as u32);
                            self.mem.w32(a[2] + 32, cls.hbrush as u32);
                        } else {
                            self.mem.fill(a[2], 40, 0);
                            self.mem.w32(a[2], cls.style);
                            self.mem.w32(a[2] + 4, cls.wndproc as u32);
                            self.mem.w32(a[2] + 8, cls.cb_cls_extra);
                            self.mem.w32(a[2] + 12, cls.cb_wnd_extra);
                            self.mem.w32(a[2] + 16, cls.hinstance as u32);
                            self.mem.w32(a[2] + 28, cls.hbrush as u32);
                        }
                    }
                    1
                } else { 0 }
            }
            "CreateWindowExW" => self.create_window_ex(a, true)?,
            "CreateWindowExA" => self.create_window_ex(a, false)?,
            "DefWindowProcW" | "DefWindowProcA" | "DefDlgProcW" | "DefDlgProcA" => match a[1] as u32 {
                WM_CLOSE => { self.queue.push_back(Msg { hwnd: a[0], msg: WM_DESTROY, wp: 0, lp: 0 }); 0 }
                WM_DESTROY => { self.user.destroy_window(a[0]); 0 }
                WM_NCCREATE | WM_ERASEBKGND => 1,
                _ => 0,
            },
            "CallWindowProcW" | "CallWindowProcA" => if a[0] != 0 { self.call(a[0], &[a[1], a[2], a[3], a[4]])? } else { 0 },
            "CreateDialogParamW" => self.create_dialog(a[0], a[1], a[2], a[3], a[4], true)?,
            "CreateDialogParamA" => self.create_dialog(a[0], a[1], a[2], a[3], a[4], false)?,
            "DialogBoxParamW" => self.dialog_box_param(a[0], a[1], a[2], a[3], a[4], true)?,
            "DialogBoxParamA" => self.dialog_box_param(a[0], a[1], a[2], a[3], a[4], false)?,
            "EndDialog" => {
                if let Some(w) = self.user.windows.get_mut(&a[0]) {
                    w.dlg_result = Some(a[1]);
                }
                1
            }
            "DestroyWindow" => {
                let _ = self.send(a[0], WM_DESTROY, 0, 0);
                let _ = self.send(a[0], WM_NCDESTROY, 0, 0);
                self.user.destroy_window(a[0]);
                self.queue.clear();
                self.refresh();
                1
            }
            "GetDlgItem" => self.user.find_child_by_id(a[0], a[1] as u32).unwrap_or(0),
            "SetDlgItemTextW" => {
                let s = self.mem.wstr(a[2]);
                if let Some(ch) = self.user.find_child_by_id(a[0], a[1] as u32) {
                    if let Some(w) = self.user.windows.get_mut(&ch) { w.title = s; }
                }
                self.refresh();
                1
            }
            "GetDlgItemTextW" => {
                let s = self.user.find_child_by_id(a[0], a[1] as u32)
                    .and_then(|ch| self.user.windows.get(&ch))
                    .map(|w| w.title.clone()).unwrap_or_default();
                self.mem.put_wstr(a[2], &s, a[3] as u32 as usize) as u64
            }
            "CheckDlgButton" => {
                if let Some(ch) = self.user.find_child_by_id(a[0], a[1] as u32) {
                    if let Some(w) = self.user.windows.get_mut(&ch) { w.checked = a[2] != 0; }
                }
                self.refresh();
                1
            }
            "IsDlgButtonChecked" => self.user.find_child_by_id(a[0], a[1] as u32)
                .and_then(|ch| self.user.windows.get(&ch))
                .map_or(0, |w| if w.checked { 1 } else { 0 }),
            "CheckRadioButton" => {
                for id in (a[1] as u32)..=(a[2] as u32) {
                    if let Some(ch) = self.user.find_child_by_id(a[0], id) {
                        if let Some(w) = self.user.windows.get_mut(&ch) { w.checked = id == a[3] as u32; }
                    }
                }
                self.refresh();
                1
            }
            "SendDlgItemMessageW" => {
                if let Some(ch) = self.user.find_child_by_id(a[0], a[1] as u32) {
                    self.send(ch, a[2] as u32, a[3], a[4])?
                } else { 0 }
            }
            "SetWindowTextW" => {
                let s = self.mem.wstr(a[1]);
                if let Some(w) = self.user.windows.get_mut(&a[0]) { w.title = s; }
                self.refresh();
                1
            }
            "GetWindowTextW" => {
                let s = self.user.windows.get(&a[0]).map(|w| w.title.clone()).unwrap_or_default();
                self.mem.put_wstr(a[1], &s, a[2] as u32 as usize) as u64
            }
            "GetWindowTextLengthW" => self.user.windows.get(&a[0])
                .map_or(0, |w| w.title.encode_utf16().count() as u64),
            "EnableWindow" => {
                let prev = self.user.windows.get(&a[0]).map_or(false, |w| !w.enabled);
                if let Some(w) = self.user.windows.get_mut(&a[0]) { w.enabled = a[1] != 0; }
                self.refresh();
                prev as u64
            }
            "IsWindowEnabled" => self.user.windows.get(&a[0]).map_or(0, |w| w.enabled as u64),
            "ShowWindow" => {
                let cmd = a[1] as u32;
                let prev = self.user.windows.get(&a[0]).map_or(false, |w| w.visible);
                if let Some(w) = self.user.windows.get_mut(&a[0]) {
                    w.visible = cmd != 0;
                    if cmd == 3 { w.maximized = true; }
                    if cmd == 9 { w.maximized = false; }
                }
                if cmd != 0 && self.user.windows.get(&a[0]).is_some_and(|w| w.parent == 0) {
                    let _ = self.paint_window(a[0]);
                }
                self.refresh();
                prev as u64
            }
            "IsZoomed" => self.user.windows.get(&a[0]).map_or(0, |w| w.maximized as u64),
            "UpdateWindow" => {
                if self.user.windows.get(&a[0]).is_some_and(|w| w.needs_paint) {
                    let _ = self.paint_window(a[0]);
                    self.refresh();
                }
                1
            }
            "InvalidateRect" => {
                if let Some(w) = self.user.windows.get_mut(&a[0]) { w.needs_paint = true; }
                1
            }
            "MoveWindow" => {
                if let Some(w) = self.user.windows.get_mut(&a[0]) {
                    let (mut nw, mut nh) = (a[3] as i32, a[4] as i32);
                    if w.is_dialog && w.parent == 0 {
                        // Dialogi przechowują wymiary w DLU (~1 DLU = 2 px jak w MapDialogRect).
                        nw = ((nw + 1) / 2).clamp(80, 1200);
                        nh = ((nh + 1) / 2).clamp(40, 900);
                    }
                    w.x = a[1] as i32; w.y = a[2] as i32; w.w = nw; w.h = nh;
                    w.needs_paint = true;
                }
                let sz = ((a[4] as u32 as u64) << 16) | (a[3] as u32 as u64 & 0xffff);
                let _ = self.send(a[0], WM_SIZE, 0, sz);
                self.refresh();
                1
            }
            "GetWindowRect" => {
                let (x, y, w, h) = self.user.windows.get(&a[0]).map_or((0, 0, 640, 480), |win| (win.x, win.y, win.w, win.h));
                self.write_rect(a[1], x, y, x + w, y + h);
                1
            }
            "GetClientRect" => {
                let (cw, ch) = self.user.windows.get(&a[0]).map_or((640, 480), |win| win.client_size());
                self.write_rect(a[1], 0, 0, cw, ch);
                1
            }
            "ClientToScreen" | "ScreenToClient" => 1,
            "GetParent" => self.user.windows.get(&a[0]).map_or(0, |w| w.parent),
            "GetWindowLongPtrW" | "GetWindowLongPtrA" | "GetWindowLongW" | "GetWindowLongA" => {
                self.user.get_window_long_ex(a[0], a[1] as i32, self.img.arch.is_64())
            }
            "SetWindowLongPtrW" | "SetWindowLongPtrA" | "SetWindowLongW" | "SetWindowLongA" => {
                self.user.set_window_long_ex(a[0], a[1] as i32, a[2], self.img.arch.is_64())
            }
            "GetWindowPlacement" => {
                if a[1] != 0 {
                    let (x, y, w, h) = self.user.windows.get(&a[0]).map_or((40, 40, 640, 480), |win| (win.x, win.y, win.w, win.h));
                    self.mem.fill(a[1], 44, 0);
                    self.mem.w32(a[1], 44);
                    self.mem.w32(a[1] + 8, 1); // SW_SHOWNORMAL
                    self.write_rect(a[1] + 28, x, y, x + w, y + h);
                }
                1
            }
            "SetWindowPlacement" => 1,
            "GetDialogBaseUnits" => (16u64 << 16) | 8,
            "MapDialogRect" => {
                if a[1] != 0 {
                    let (l, t, r, b) = self.read_rect(a[1]);
                    self.write_rect(a[1], l * 2, t * 2, r * 2, b * 2);
                }
                1
            }
            "SetFocus" => { let old = self.user.focus; self.user.focus = a[0]; let _ = self.send(a[0], WM_SETFOCUS, old, 0); old }
            "GetFocus" => self.user.focus,
            "SetCapture" => { let old = self.user.capture; self.user.capture = a[0]; old }
            "GetCapture" => self.user.capture,
            "ReleaseCapture" => { self.user.capture = 0; 1 }
            "GetKeyState" => 0,
            "MapVirtualKeyW" => a[0],
            "GetCursorPos" => { if a[0] != 0 { self.mem.w64(a[0], 0); } 1 }
            "WindowFromPoint" | "ChildWindowFromPointEx" => self.user.active_top().unwrap_or(0),
            "MonitorFromWindow" => 1,
            "GetMonitorInfoA" | "GetMonitorInfoW" => {
                if a[1] != 0 {
                    self.mem.fill(a[1], 40, 0);
                    self.mem.w32(a[1], 40);
                    self.write_rect(a[1] + 4, 0, 0, 1024, 768);
                    self.write_rect(a[1] + 20, 0, 0, 1024, 728);
                    self.mem.w32(a[1] + 36, 1); // MONITORINFOF_PRIMARY
                }
                1
            }
            "SystemParametersInfoW" => 1,
            "SendMessageW" => self.send(a[0], a[1] as u32, a[2], a[3])?,
            "PostMessageW" => {
                self.queue.push_back(Msg { hwnd: a[0], msg: a[1] as u32, wp: a[2], lp: a[3] });
                1
            }
            "PostQuitMessage" => {
                self.queue.push_back(Msg { hwnd: 0, msg: WM_QUIT, wp: a[0], lp: 0 });
                0
            }
            "GetMessageW" => self.get_message(a[0]),
            "PeekMessageW" => {
                if let Some(m) = self.queue.front().cloned() {
                    self.write_msg(a[0], &m);
                    if a[4] & 1 != 0 { self.queue.pop_front(); }
                    1
                } else { 0 }
            }
            "IsDialogMessageW" | "TranslateMessage" | "TranslateAcceleratorW" => 0,
            "DispatchMessageW" | "DispatchMessageA" => {
                let (hwnd, msg, wp, lp) = self.read_msg(a[0]);
                self.send(hwnd, msg, wp, lp)?
            }
            "MessageBoxW" => self.message_box(a[1], a[2], a[3]),
            "MessageBoxIndirectW" | "MessageBoxIndirectA" => {
                let p = a[0];
                let is_64 = self.img.arch.is_64();
                let min_sz = if is_64 { 80 } else { 40 };
                if p == 0 || self.mem.u32(p) < min_sz {
                    0
                } else if is_64 {
                    let text_ptr = self.mem.u64(p + 24);
                    let caption_ptr = self.mem.u64(p + 32);
                    let style = self.mem.u32(p + 40);
                    if name.ends_with('W') {
                        self.message_box(text_ptr, caption_ptr, style as u64)
                    } else {
                        let t = self.cstr(text_ptr);
                        let c = self.cstr(caption_ptr);
                        self.host.message_box(&t, &c, style) as u64
                    }
                } else {
                    let text_ptr = self.mem.u32(p + 12) as u64;
                    let caption_ptr = self.mem.u32(p + 16) as u64;
                    let style = self.mem.u32(p + 20);
                    if name.ends_with('W') {
                        self.message_box(text_ptr, caption_ptr, style as u64)
                    } else {
                        let t = self.cstr(text_ptr);
                        let c = self.cstr(caption_ptr);
                        self.host.message_box(&t, &c, style) as u64
                    }
                }
            }
            "MessageBoxA" => {
                let text = self.cstr(a[1]);
                let caption = self.cstr(a[2]);
                self.host.message_box(&text, &caption, a[3] as u32) as u64
            }
            // ---- USER32: zasoby, menu, timery, schowek ----
            "LoadStringW" => {
                let id = a[1] as u32;
                let (mod_base, res) = self.module_res_for(a[0]);
                let s = pe::load_string_at(&mut self.mem, mod_base, res, id).unwrap_or_default();
                if a[3] as u32 == 0 {
                    let p = self.new_wstr(&s);
                    self.wptr(a[2], p);
                    s.encode_utf16().count() as u64
                } else {
                    self.mem.put_wstr(a[2], &s, a[3] as u32 as usize) as u64
                }
            }
            "LoadStringA" => {
                let id = a[1] as u32;
                let (mod_base, res) = self.module_res_for(a[0]);
                let s = pe::load_string_at(&mut self.mem, mod_base, res, id).unwrap_or_default();
                self.put_cstr(a[2], &s, a[3] as u32 as usize) as u64
            }
            "LoadMenuW" | "LoadMenuA" => {
                let (id, _) = if name.ends_with('W') { self.str_or_int_res(a[1]) } else { self.str_or_int_res_a(a[1]) };
                if let Some(id) = id {
                    let (mod_base, res) = self.module_res_for(a[0]);
                    if let Some(items) = pe::load_menu_at(&mut self.mem, mod_base, res, id) {
                        self.host.log(&format!("[menu] id={id} pozycje={}", items.len()));
                        return Ok(self.user.add_menu(items));
                    }
                }
                self.user.add_menu(Vec::new())
            }
            "CreateMenu" | "CreatePopupMenu" => self.user.add_menu(Vec::new()),
            "DestroyMenu" => self.user.menus.remove(&a[0]).is_some() as u64,
            "SetMenu" => {
                if let Some(w) = self.user.windows.get_mut(&a[0]) { w.menu = a[1]; }
                self.refresh();
                1
            }
            "GetMenu" => self.user.windows.get(&a[0]).map_or(0, |w| w.menu),
            "DrawMenuBar" => { self.refresh(); 1 }
            "GetSubMenu" => self.user.get_sub_menu(a[0], a[1] as usize),
            "GetMenuItemCount" => self.user.menus.get(&a[0]).map_or(0, |m| m.items.len() as u64),
            "AppendMenuW" => {
                let flags = a[1] as u32;
                let id = a[2] as u32;
                let text = if flags & 0x0800 != 0 || a[3] == 0 { String::new() } else { self.mem.wstr(a[3]) };
                let is_popup = flags & 0x10 != 0;
                let children = if is_popup {
                    self.user.menus.get(&a[2]).map(|m| m.items.clone()).unwrap_or_default()
                } else { Vec::new() };
                if let Some(m) = self.user.menus.get_mut(&a[0]) {
                    m.items.push(MenuItem {
                        id, text, is_popup,
                        is_separator: flags & 0x0800 != 0,
                        enabled: flags & 0x03 == 0,
                        checked: flags & 0x08 != 0,
                        children,
                    });
                }
                1
            }
            "InsertMenuItemW" | "InsertMenuItemA" => {
                let is_64 = self.img.arch.is_64();
                let is_wide = name.ends_with('W');
                let cb = self.mem.u32(a[3]);
                let fmask = self.mem.u32(a[3] + 4);
                let ftype = self.mem.u32(a[3] + 8);
                let fstate = self.mem.u32(a[3] + 12);
                let wid = self.mem.u32(a[3] + 16);
                let hsub = self.rptr(a[3] + 20 + if is_64 { 4 } else { 0 });
                let td_off = if is_64 { 56 } else { 36 };
                let min_cb = if is_64 { 64 } else { 40 };
                let dw_type_data = if cb >= min_cb { self.rptr(a[3] + td_off) } else { 0 };
                let text = if (fmask & 0x40 != 0 || fmask & 0x10 != 0) && dw_type_data != 0 {
                    if is_wide { self.mem.wstr(dw_type_data) } else { self.cstr(dw_type_data) }
                } else { String::new() };
                let is_popup = hsub != 0;
                let children = if is_popup {
                    self.user.menus.get(&hsub).map(|m| m.items.clone()).unwrap_or_default()
                } else { Vec::new() };
                if let Some(m) = self.user.menus.get_mut(&a[0]) {
                    let pos = if a[2] != 0 { (a[1] as usize).min(m.items.len()) } else { m.items.len() };
                    m.items.insert(pos, MenuItem {
                        id: wid, text, is_popup,
                        is_separator: ftype & 0x800 != 0,
                        enabled: fstate & 0x03 == 0,
                        checked: fstate & 0x08 != 0,
                        children,
                    });
                }
                1
            }
            "GetMenuItemInfoW" | "GetMenuItemInfoA" => {
                let is_64 = self.img.arch.is_64();
                let Some(menu) = self.user.menus.get(&a[0]).cloned() else { return Ok(0) };
                let found = if a[2] != 0 {
                    menu.items.get(a[1] as usize).cloned()
                } else {
                    menu.items.iter().find(|it| it.id == a[1] as u32).cloned()
                };
                let Some(it) = found else { return Ok(0) };
                let info = a[3];
                if info == 0 { return Ok(0); }
                let cb = self.mem.u32(info);
                let fmask = self.mem.u32(info + 4);
                if fmask & 0x01 != 0 {
                    let mut st = 0u32;
                    if !it.enabled { st |= 0x03; }
                    if it.checked { st |= 0x08; }
                    self.mem.w32(info + 12, st);
                }
                if fmask & 0x02 != 0 { self.mem.w32(info + 16, it.id); }
                if fmask & 0x04 != 0 {
                    let sub = if it.is_popup { self.user.add_menu(it.children.clone()) } else { 0 };
                    self.wptr(info + if is_64 { 24 } else { 20 }, sub);
                }
                if fmask & 0x10 != 0 || fmask & 0x100 != 0 {
                    self.mem.w32(info + 8, if it.is_separator { 0x0800 } else { 0 });
                }
                let td_off = if is_64 { 56 } else { 36 };
                let cch_off = if is_64 { 64 } else { 40 };
                let min_cb = if is_64 { 68 } else { 44 };
                if (fmask & 0x10 != 0 || fmask & 0x40 != 0) && cb >= min_cb {
                    let buf = self.rptr(info + td_off);
                    let cch = self.mem.u32(info + cch_off) as usize;
                    if name.ends_with('W') {
                        let len = it.text.encode_utf16().count();
                        if buf != 0 && cch > 0 {
                            let written = self.mem.put_wstr(buf, &it.text, cch);
                            self.mem.w32(info + cch_off, written as u32);
                        } else {
                            self.mem.w32(info + cch_off, len as u32);
                        }
                    } else if buf != 0 && cch > 0 {
                        let written = self.put_cstr(buf, &it.text, cch);
                        self.mem.w32(info + cch_off, written as u32);
                    } else {
                        self.mem.w32(info + cch_off, it.text.len() as u32);
                    }
                }
                1
            }
            "SetMenuItemInfoW" | "SetMenuItemInfoA" => {
                let is_64 = self.img.arch.is_64();
                let info = a[3];
                if info == 0 { return Ok(0); }
                let fmask = self.mem.u32(info + 4);
                let fstate = self.mem.u32(info + 12);
                let wid = self.mem.u32(info + 16);
                let td_off = if is_64 { 56 } else { 36 };
                let text = if fmask & 0x40 != 0 || fmask & 0x10 != 0 {
                    let buf = self.rptr(info + td_off);
                    if buf != 0 {
                        Some(if name.ends_with('W') { self.mem.wstr(buf) } else { self.cstr(buf) })
                    } else { None }
                } else { None };
                let Some(menu) = self.user.menus.get_mut(&a[0]) else { return Ok(0) };
                let idx = if a[2] != 0 {
                    ((a[1] as usize) < menu.items.len()).then_some(a[1] as usize)
                } else {
                    menu.items.iter().position(|it| it.id == a[1] as u32)
                };
                let Some(idx) = idx else { return Ok(0) };
                let it = &mut menu.items[idx];
                if fmask & 0x01 != 0 {
                    it.enabled = fstate & 0x03 == 0;
                    it.checked = fstate & 0x08 != 0;
                }
                if fmask & 0x02 != 0 { it.id = wid; }
                if let Some(t) = text { it.text = t; }
                1
            }
            "RemoveMenu" => {
                let Some(menu) = self.user.menus.get_mut(&a[0]) else { return Ok(0) };
                if a[2] & 0x400 != 0 { // MF_BYPOSITION
                    let idx = a[1] as usize;
                    if idx < menu.items.len() { menu.items.remove(idx); 1 } else { 0 }
                } else if let Some(idx) = menu.items.iter().position(|it| it.id == a[1] as u32) {
                    menu.items.remove(idx); 1
                } else { 0 }
            }
            "EnableMenuItem" => {
                let Some(menu) = self.user.menus.get_mut(&a[0]) else { return Ok(INVALID) };
                let idx = if a[2] & 0x400 != 0 {
                    ((a[1] as usize) < menu.items.len()).then_some(a[1] as usize)
                } else {
                    menu.items.iter().position(|it| it.id == a[1] as u32)
                };
                if let Some(idx) = idx {
                    let prev = if menu.items[idx].enabled { 0 } else { 1 };
                    menu.items[idx].enabled = a[2] & 0x03 == 0;
                    prev
                } else { INVALID }
            }
            "CheckMenuItem" => {
                let Some(menu) = self.user.menus.get_mut(&a[0]) else { return Ok(INVALID) };
                let idx = if a[2] & 0x400 != 0 {
                    ((a[1] as usize) < menu.items.len()).then_some(a[1] as usize)
                } else {
                    menu.items.iter().position(|it| it.id == a[1] as u32)
                };
                if let Some(idx) = idx {
                    let prev = if menu.items[idx].checked { 8 } else { 0 };
                    menu.items[idx].checked = a[2] & 0x08 != 0;
                    prev
                } else { INVALID }
            }
            "CheckMenuRadioItem" => {
                let Some(menu) = self.user.menus.get_mut(&a[0]) else { return Ok(0) };
                let by_pos = a[4] & 0x400 != 0;
                for (i, it) in menu.items.iter_mut().enumerate() {
                    let key = if by_pos { i as u32 } else { it.id };
                    if key >= a[1] as u32 && key <= a[2] as u32 {
                        it.checked = key == a[3] as u32;
                    }
                }
                1
            }
            "TrackPopupMenuEx" => 0,
            "LoadAcceleratorsW" => 0,
            "LoadIconW" | "LoadCursorW" | "SetCursor" | "DestroyIcon" => 1,
            "LoadImageW" => {
                // IMAGE_BITMAP resources are supported; unsupported image types return NULL.
                if a[2] == 0 {
                    let (id, _) = self.str_or_int_res(a[1]);
                    if let Some(id) = id {
                        let (mod_base, res) = self.module_res_for(a[0]);
                        if let Some(bmp) = pe::load_bitmap_at(&mut self.mem, mod_base, res, id) {
                            self.gdi.add_bitmap_data(bmp)
                        } else { 0 }
                    } else { 0 }
                } else { 0 }
            }
            "LoadBitmapW" => {
                let (id, _) = self.str_or_int_res(a[1]);
                if let Some(id) = id {
                    let (mod_base, res) = self.module_res_for(a[0]);
                    if let Some(bmp) = pe::load_bitmap_at(&mut self.mem, mod_base, res, id) {
                        return Ok(self.gdi.add_bitmap_data(bmp));
                    }
                }
                0
            }
            "SetTimer" => {
                self.user.timers.insert((a[0], a[1]), user32::Timer {
                    hwnd: a[0], id: a[1], elapse_ms: a[2] as u32, proc_addr: a[3],
                });
                a[1].max(1)
            }
            "KillTimer" => self.user.timers.remove(&(a[0], a[1])).is_some() as u64,
            "OpenClipboard" | "CloseClipboard" | "EmptyClipboard" => 1,
            "SetClipboardData" => {
                if a[0] == 13 && a[1] != 0 { self.user.clipboard_text = self.mem.wstr(a[1]); }
                a[1]
            }
            "GetClipboardData" => if a[0] == 13 && !self.user.clipboard_text.is_empty() {
                let s = self.user.clipboard_text.clone();
                self.new_wstr(&s)
            } else { 0 },
            "RegisterClipboardFormatW" => {
                let s = self.mem.wstr(a[0]);
                self.user.register_clipboard_format(&s) as u64
            }
            "ExitWindowsEx" => 1,
            // ---- USER32: malowanie (Paint & DC) ----
            "GetDC" => self.gdi.create_dc(a[0], false),
            "ReleaseDC" => self.gdi.delete_dc(a[1]) as u64,
            "BeginPaint" => {
                let hdc = self.gdi.create_dc(a[0], false);
                let (cw, ch) = self.user.windows.get(&a[0]).map_or((640, 480), |w| w.client_size());
                if a[1] != 0 {
                    if self.img.arch.is_64() {
                        self.mem.fill(a[1], 72, 0);
                        self.mem.w64(a[1], hdc);
                        self.mem.w32(a[1] + 8, 1);
                        self.write_rect(a[1] + 12, 0, 0, cw, ch);
                    } else {
                        self.mem.fill(a[1], 64, 0);
                        self.mem.w32(a[1], hdc as u32);
                        self.mem.w32(a[1] + 4, 1);
                        self.write_rect(a[1] + 8, 0, 0, cw, ch);
                    }
                }
                hdc
            }
            "EndPaint" => {
                if a[1] != 0 {
                    let hdc = self.rptr(a[1]);
                    self.gdi.delete_dc(hdc);
                }
                if let Some(fb) = self.user.active_framebuffer() {
                    let (fw, fh, dirty) = (fb.w, fb.h, fb.dirty);
                    self.host.framebuffer(fw, fh, &fb.pixels);
                    if dirty && !self.gdi_logged {
                        self.gdi_logged = true;
                        self.host.log(&format!("[gdi] pierwsza klatka {fw}x{fh} px"));
                    }
                }
                1
            }
            "GetSystemMetrics" => match a[0] as i32 {
                0 | 16 | 61 | 78 => 1024, // SM_CXSCREEN / SM_CXFULLSCREEN / SM_CXVIRTUALSCREEN
                1 | 17 | 62 | 79 => 768,  // SM_CYSCREEN / SM_CYFULLSCREEN / SM_CYVIRTUALSCREEN
                2 | 20 => 17,             // SM_CXVSCROLL / SM_CYVSCROLL
                3 | 21 => 17,             // SM_CYHSCROLL / SM_CXHSCROLL
                4 | 51 => 24,             // SM_CYCAPTION / SM_CYSMCAPTION
                5 | 6 | 45 | 46 => 1,     // SM_CXBORDER / SM_CYBORDER / EDGE
                7 | 8 => 3,               // SM_CXFIXEDFRAME / SM_CYFIXEDFRAME
                11 => 32,                 // SM_CXICON
                12 => 32,                 // SM_CYICON
                15 => 20,                 // SM_CYMENU
                32 | 33 => 4,             // SM_CXSIZEFRAME / SM_CYSIZEFRAME
                49 => 16,                 // SM_CXSMICON
                50 => 16,                 // SM_CYSMICON
                80 => 1,                  // SM_CMONITORS
                _ => 0,
            },
            "GetSysColor" => gdi32::get_sys_color(a[0] as u32) as u64,
            "GetSysColorBrush" => a[0] + 1,
            "FillRect" => {
                let (l, t, r, b) = self.read_rect(a[1]);
                let color = self.gdi.brush_color(a[2], self.gdi.dcs.get(&a[0])).unwrap_or(0x00FF_FFFF);
                self.with_dc_fb(a[0], |fb, (ox, oy)| fb.fill_rect(l + ox, t + oy, r + ox, b + oy, color));
                1
            }
            "FrameRect" => {
                let (l, t, r, b) = self.read_rect(a[1]);
                let color = self.gdi.brush_color(a[2], self.gdi.dcs.get(&a[0])).unwrap_or(0);
                self.with_dc_fb(a[0], |fb, (ox, oy)| fb.frame_rect(l + ox, t + oy, r + ox, b + oy, color, 1));
                1
            }
            "InvertRect" => {
                let (l, t, r, b) = self.read_rect(a[1]);
                self.with_dc_fb(a[0], |fb, (ox, oy)| fb.invert_rect(l + ox, t + oy, r + ox, b + oy));
                1
            }
            "DrawEdge" => {
                let (l, t, r, b) = self.read_rect(a[1]);
                let gdi_ref = &self.gdi as *const GdiState;
                self.with_dc_fb(a[0], |fb, (ox, oy)| unsafe { (*gdi_ref).draw_edge(fb, l + ox, t + oy, r + ox, b + oy, a[2] as u32) });
                1
            }
            "DrawTextW" => {
                let text = self.wide_arg(a[1], a[2] as i32);
                let s = String::from_utf16_lossy(&text);
                let (l, t, r, b) = self.read_rect(a[3]);
                let fmt = a[4] as u32;
                let scale = self.gdi.font_scale(a[0]);
                let (tw, th) = gdi32::measure_text(&s, scale);
                if fmt & 0x0400 != 0 {
                    // DT_CALCRECT
                    self.write_rect(a[3], l, t, l + tw, t + th);
                } else {
                    let tx = if fmt & 1 != 0 { l + ((r - l - tw) / 2).max(0) }
                        else if fmt & 2 != 0 { (r - tw).max(l) } else { l };
                    let ty = if fmt & 4 != 0 && fmt & 0x20 != 0 { t + ((b - t - th) / 2).max(0) } else { t };
                    let dc = self.gdi.dcs.get(&a[0]).cloned();
                    let fg = dc.as_ref().map_or(0, |d| d.text_color);
                    let bg = dc.as_ref().and_then(|d| (d.bk_mode == gdi32::OPAQUE).then_some(d.bk_color));
                    self.with_dc_fb(a[0], |fb, (ox, oy)| fb.draw_text(tx + ox, ty + oy, &s, fg, bg, scale));
                }
                th as u64
            }
            // ---- GDI32 ----
            "GetStockObject" => gdi32::stock_object(a[0] as u32),
            "CreateSolidBrush" => self.gdi.add_obj(GdiObj::Brush { color: Some(a[0] as u32) }),
            "CreatePen" => self.gdi.add_obj(GdiObj::Pen { style: a[0] as u32, width: a[1] as i32, color: a[2] as u32 }),
            "CreateFontW" => {
                let face_ptr = self.stack_arg(13); let face = if face_ptr != 0 { self.mem.wstr(face_ptr) } else { "Segoe UI".into() };
                self.gdi.add_obj(GdiObj::Font { height: a[0] as i32, weight: a[4] as i32, face })
            }
            "CreateFontIndirectW" => {
                let h = self.mem.u32(a[0]) as i32;
                let w = self.mem.u32(a[0] + 16) as i32;
                let face = self.mem.wstr(a[0] + 28);
                self.gdi.add_obj(GdiObj::Font { height: h, weight: w, face })
            }
            "CreateRectRgn" => self.gdi.add_obj(GdiObj::Region {
                x: a[0] as i32, y: a[1] as i32, w: (a[2] as i32 - a[0] as i32).max(0), h: (a[3] as i32 - a[1] as i32).max(0),
            }),
            "CreateCompatibleDC" => self.gdi.create_dc(0, true),
            "DeleteDC" => self.gdi.delete_dc(a[0]) as u64,
            "SelectObject" => self.gdi.select_object(a[0], a[1]),
            "DeleteObject" => self.gdi.delete_obj(a[0]) as u64,
            "SaveDC" => self.gdi.save_dc(a[0]),
            "RestoreDC" => self.gdi.restore_dc(a[0], a[1] as i32) as u64,
            "CreateCompatibleBitmap" | "CreateBitmap" => {
                let w = (a[1] as i32).max(1) as u32;
                let h = (a[2] as i32).max(1) as u32;
                self.gdi.add_obj(GdiObj::Bitmap(Framebuffer::new(w, h, 0)))
            }
            "CreateDIBSection" => {
                let w = (self.mem.u32(a[1] + 4) as i32).max(1) as u32;
                let h = (self.mem.u32(a[1] + 8) as i32).unsigned_abs().max(1);
                let bits = self.alloc((w as u64) * (h as u64) * 4);
                if a[3] != 0 { self.wptr(a[3], bits); }
                self.gdi.add_obj(GdiObj::Bitmap(Framebuffer::new(w, h, 0)))
            }
            "SetDIBits" => {
                if let Some(bmp) = self.gdi.read_dib_from_mem(&mut self.mem, a[5], a[4]) {
                    let h = bmp.h as u64;
                    if let Some(GdiObj::Bitmap(fb)) = self.gdi.objects.get_mut(&a[1]) {
                        *fb = Framebuffer { w: bmp.w, h: bmp.h, pixels: bmp.pixels, dirty: true };
                    }
                    h
                } else { 0 }
            }
            "StretchDIBits" => {
                let dx = a[1] as i32; let dy = a[2] as i32;
                let dw = a[3] as i32; let dh = a[4] as i32;
                let sx = a[5] as i32; let sy = a[6] as i32;
                let sw = a[7] as i32;
                let sh = self.stack_arg(8) as u32 as i32;
                let lpbits = self.stack_arg(9);
                let lpbmi = self.stack_arg(10);
                let rop = self.stack_arg(12) as u32;
                if let Some(bmp) = self.gdi.read_dib_from_mem(&mut self.mem, lpbmi, lpbits) {
                    let src = Framebuffer { w: bmp.w, h: bmp.h, pixels: bmp.pixels, dirty: false };
                    let gdi_ptr = &mut self.gdi as *mut GdiState;
                    self.with_dc_fb(a[0], |fb, (ox, oy)| unsafe {
                        (*gdi_ptr).blit(fb, dx + ox, dy + oy, dw, dh, Some(&src), sx, sy, sw, sh, rop, 0);
                    });
                    sh.max(0) as u64
                } else { 0 }
            }
            "BitBlt" => {
                let dx = a[1] as i32; let dy = a[2] as i32;
                let dw = a[3] as i32; let dh = a[4] as i32;
                let src_dc = a[5];
                let sx = a[6] as i32; let sy = a[7] as i32;
                let rop = self.stack_arg(8) as u32;
                let src_fb = self.get_dc_fb_clone(src_dc);
                let brush = self.gdi.dcs.get(&a[0]).and_then(|d| self.gdi.brush_color(d.selected_brush, Some(d))).unwrap_or(0);
                let gdi_ptr = &mut self.gdi as *mut GdiState;
                self.with_dc_fb(a[0], |fb, (ox, oy)| unsafe {
                    (*gdi_ptr).blit(fb, dx + ox, dy + oy, dw, dh, src_fb.as_ref(), sx, sy, dw, dh, rop, brush);
                });
                1
            }
            "StretchBlt" => {
                let dx = a[1] as i32; let dy = a[2] as i32;
                let dw = a[3] as i32; let dh = a[4] as i32;
                let src_dc = a[5];
                let sx = a[6] as i32; let sy = a[7] as i32;
                let sw = self.stack_arg(8) as u32 as i32;
                let sh = self.stack_arg(9) as u32 as i32;
                let rop = self.stack_arg(10) as u32;
                let src_fb = self.get_dc_fb_clone(src_dc);
                let brush = self.gdi.dcs.get(&a[0]).and_then(|d| self.gdi.brush_color(d.selected_brush, Some(d))).unwrap_or(0);
                let gdi_ptr = &mut self.gdi as *mut GdiState;
                self.with_dc_fb(a[0], |fb, (ox, oy)| unsafe {
                    (*gdi_ptr).blit(fb, dx + ox, dy + oy, dw, dh, src_fb.as_ref(), sx, sy, sw, sh, rop, brush);
                });
                1
            }
            "PatBlt" => {
                let brush = self.gdi.dcs.get(&a[0]).and_then(|d| self.gdi.brush_color(d.selected_brush, Some(d))).unwrap_or(0);
                let gdi_ptr = &mut self.gdi as *mut GdiState;
                self.with_dc_fb(a[0], |fb, (ox, oy)| unsafe {
                    (*gdi_ptr).blit(fb, a[1] as i32 + ox, a[2] as i32 + oy, a[3] as i32, a[4] as i32, None, 0, 0, 0, 0, a[5] as u32, brush);
                });
                1
            }
            "Rectangle" => {
                let (l, t, r, b) = (a[1] as i32, a[2] as i32, a[3] as i32, a[4] as i32);
                let dc = self.gdi.dcs.get(&a[0]).cloned();
                let fill = dc.as_ref().and_then(|d| self.gdi.brush_color(d.selected_brush, Some(d)));
                let pen = dc.as_ref().and_then(|d| self.gdi.pen_info(d.selected_pen, Some(d)));
                self.with_dc_fb(a[0], |fb, (ox, oy)| {
                    if let Some(c) = fill { fb.fill_rect(l + ox, t + oy, r + ox, b + oy, c); }
                    if let Some((pc, pw)) = pen { fb.frame_rect(l + ox, t + oy, r + ox, b + oy, pc, pw); }
                });
                1
            }
            "Ellipse" => {
                let dc = self.gdi.dcs.get(&a[0]).cloned();
                let fill = dc.as_ref().and_then(|d| self.gdi.brush_color(d.selected_brush, Some(d)));
                let pen = dc.as_ref().and_then(|d| self.gdi.pen_info(d.selected_pen, Some(d)));
                self.with_dc_fb(a[0], |fb, (ox, oy)| {
                    fb.draw_ellipse(a[1] as i32 + ox, a[2] as i32 + oy, a[3] as i32 + ox, a[4] as i32 + oy, fill, pen);
                });
                1
            }
            "MoveToEx" => {
                if let Some(dc) = self.gdi.dcs.get_mut(&a[0]) {
                    if a[3] != 0 { self.mem.w32(a[3], dc.cur_x as u32); self.mem.w32(a[3] + 4, dc.cur_y as u32); }
                    dc.cur_x = a[1] as i32; dc.cur_y = a[2] as i32;
                }
                1
            }
            "LineTo" => {
                let (x0, y0, pen) = {
                    let Some(dc) = self.gdi.dcs.get(&a[0]).cloned() else { return Ok(0) };
                    let pen = self.gdi.pen_info(dc.selected_pen, Some(&dc));
                    (dc.cur_x, dc.cur_y, pen)
                };
                let (x1, y1) = (a[1] as i32, a[2] as i32);
                if let Some((pc, pw)) = pen {
                    self.with_dc_fb(a[0], |fb, (ox, oy)| fb.draw_line(x0 + ox, y0 + oy, x1 + ox, y1 + oy, pc, pw));
                }
                if let Some(dc) = self.gdi.dcs.get_mut(&a[0]) { dc.cur_x = x1; dc.cur_y = y1; }
                1
            }
            "SetPixel" | "SetPixelV" => {
                let (r, g, b) = gdi32::colorref_to_rgb(a[3] as u32);
                self.with_dc_fb(a[0], |fb, (ox, oy)| fb.set_px(a[1] as i32 + ox, a[2] as i32 + oy, r, g, b, 255));
                a[3]
            }
            "GetPixel" => {
                let px = self.with_dc_fb(a[0], |fb, (ox, oy)| fb.get_px(a[1] as i32 + ox, a[2] as i32 + oy))
                    .unwrap_or((0, 0, 0, 255));
                gdi32::rgb_to_colorref(px.0, px.1, px.2) as u64
            }
            "SetTextColor" => {
                let old = self.gdi.dcs.get(&a[0]).map_or(0, |d| d.text_color);
                if let Some(d) = self.gdi.dcs.get_mut(&a[0]) { d.text_color = a[1] as u32; }
                old as u64
            }
            "GetTextColor" => self.gdi.dcs.get(&a[0]).map_or(0, |d| d.text_color as u64),
            "SetBkColor" => {
                let old = self.gdi.dcs.get(&a[0]).map_or(0x00FF_FFFF, |d| d.bk_color);
                if let Some(d) = self.gdi.dcs.get_mut(&a[0]) { d.bk_color = a[1] as u32; }
                old as u64
            }
            "GetBkColor" => self.gdi.dcs.get(&a[0]).map_or(0x00FF_FFFF, |d| d.bk_color as u64),
            "SetBkMode" => {
                let old = self.gdi.dcs.get(&a[0]).map_or(gdi32::OPAQUE, |d| d.bk_mode);
                if let Some(d) = self.gdi.dcs.get_mut(&a[0]) { d.bk_mode = a[1] as i32; }
                old as u64
            }
            "GetBkMode" => self.gdi.dcs.get(&a[0]).map_or(gdi32::OPAQUE as u64, |d| d.bk_mode as u64),
            "TextOutW" => {
                let text = self.wide_arg(a[3], a[4] as i32);
                let s = String::from_utf16_lossy(&text);
                let scale = self.gdi.font_scale(a[0]);
                let dc = self.gdi.dcs.get(&a[0]).cloned();
                let fg = dc.as_ref().map_or(0, |d| d.text_color);
                let bg = dc.as_ref().and_then(|d| (d.bk_mode == gdi32::OPAQUE).then_some(d.bk_color));
                self.with_dc_fb(a[0], |fb, (ox, oy)| fb.draw_text(a[1] as i32 + ox, a[2] as i32 + oy, &s, fg, bg, scale));
                1
            }
            "ExtTextOutW" => {
                let text = self.wide_arg(a[5], a[6] as i32);
                let s = String::from_utf16_lossy(&text);
                let scale = self.gdi.font_scale(a[0]);
                let dc = self.gdi.dcs.get(&a[0]).cloned();
                let fg = dc.as_ref().map_or(0, |d| d.text_color);
                let bg = dc.as_ref().and_then(|d| (d.bk_mode == gdi32::OPAQUE).then_some(d.bk_color));
                self.with_dc_fb(a[0], |fb, (ox, oy)| fb.draw_text(a[1] as i32 + ox, a[2] as i32 + oy, &s, fg, bg, scale));
                1
            }
            "GetTextExtentPoint32W" => {
                let text = self.wide_arg(a[1], a[2] as i32);
                let s = String::from_utf16_lossy(&text);
                let (w, h) = gdi32::measure_text(&s, self.gdi.font_scale(a[0]));
                if a[3] != 0 { self.mem.w32(a[3], w as u32); self.mem.w32(a[3] + 4, h as u32); }
                1
            }
            "GetTextMetricsW" => {
                let scale = self.gdi.font_scale(a[0]);
                self.gdi.write_text_metrics(&mut self.mem, a[1], scale);
                1
            }
            "GetDeviceCaps" => self.gdi.get_device_caps(a[1] as i32) as u64,
            "GetObjectW" => {
                match self.gdi.get_obj(a[0], None) {
                    Some(GdiObj::Bitmap(fb)) if a[2] != 0 && a[1] as usize >= 24 => {
                        self.mem.fill(a[2], 32, 0);
                        self.mem.w32(a[2] + 4, fb.w);
                        self.mem.w32(a[2] + 8, fb.h);
                        self.mem.w32(a[2] + 12, fb.w * 4);
                        self.mem.w16(a[2] + 16, 1);
                        self.mem.w16(a[2] + 18, 32);
                        32
                    }
                    _ => 0,
                }
            }
            "SetViewportOrgEx" => {
                if let Some(dc) = self.gdi.dcs.get_mut(&a[0]) {
                    if a[3] != 0 { self.mem.w32(a[3], dc.org_x as u32); self.mem.w32(a[3] + 4, dc.org_y as u32); }
                    dc.org_x = a[1] as i32; dc.org_y = a[2] as i32;
                }
                1
            }
            "SetMapMode" => {
                let old = self.gdi.dcs.get(&a[0]).map_or(1, |d| d.map_mode);
                if let Some(dc) = self.gdi.dcs.get_mut(&a[0]) { dc.map_mode = a[1] as i32; }
                old as u64
            }
            // ---- OLEAUT32 ordinals (prawdziwy format BSTR z prefiksem długości u32) ----
            "#2" => { // SysAllocString
                if a[0] == 0 { 0 } else {
                    let s = self.mem.wstr(a[0]);
                    let units: Vec<u16> = s.encode_utf16().collect();
                    let byte_len = (units.len() * 2) as u32;
                    let base = self.alloc(4 + byte_len as u64 + 2);
                    if base == 0 { 0 } else {
                        self.mem.w32(base, byte_len);
                        for (i, c) in units.iter().enumerate() { self.mem.w16(base + 4 + 2 * i as u64, *c); }
                        base + 4
                    }
                }
            }
            "#4" => { // SysAllocStringLen
                let n = (a[1] as u32 as usize).min(1 << 20);
                let byte_len = (n * 2) as u32;
                let base = self.alloc(4 + byte_len as u64 + 2);
                if base == 0 { 0 } else {
                    self.mem.w32(base, byte_len);
                    if a[0] != 0 {
                        for i in 0..n {
                            let c = self.mem.u16(a[0] + 2 * i as u64);
                            self.mem.w16(base + 4 + 2 * i as u64, c);
                        }
                    }
                    base + 4
                }
            }
            "#6" => { // SysFreeString
                if a[0] >= 4 { self.release(a[0] - 4); }
                0
            }
            "#7" => { // SysStringLen
                if a[0] >= 4 { (self.mem.u32(a[0] - 4) / 2) as u64 } else { 0 }
            }
            "#149" => { // SysStringByteLen
                if a[0] >= 4 { self.mem.u32(a[0] - 4) as u64 } else { 0 }
            }
            "#9" => { // VariantClear
                if a[0] != 0 { self.mem.fill(a[0], 24, 0); }
                0
            }
            "#10" => { // VariantCopy
                if a[0] != 0 && a[1] != 0 { self.mem.copy(a[0], a[1], 24); }
                0
            }
            // ---- podstawowy CRT msvcrt.dll (x86 / x64) ----
            "__set_app_type" | "__setusermatherr" | "_controlfp" | "_setmbcp" | "_XcptFilter" => 0,
            "__p__fmode" | "__p__commode" | "__p___initenv" | "__p__acmdln" | "__p__wcmdln"
            | "__p___argc" | "__p___argv" | "__p___wargv" | "_adjust_fdiv" => {
                let key: &'static str = match name {
                    "__p__fmode" => "crt_fmode",
                    "__p__commode" => "crt_commode",
                    "__p___initenv" => "crt_initenv",
                    "__p__acmdln" => "crt_acmdln",
                    "__p__wcmdln" => "crt_wcmdln",
                    "__p___argc" => "crt_argc",
                    "__p___argv" => "crt_argv",
                    "__p___wargv" => "crt_wargv",
                    _ => "crt_fdiv",
                };
                if let Some(&p) = self.static_strings.get(key) {
                    p
                } else {
                    let p = self.alloc(16);
                    if name == "__p__acmdln" {
                        let cmda = self.static_strings["cmda"];
                        if self.img.arch.is_64() { self.mem.w64(p, cmda); } else { self.mem.w32(p, cmda as u32); }
                    } else if name == "__p__wcmdln" {
                        let cmdw = self.static_strings["cmdw"];
                        if self.img.arch.is_64() { self.mem.w64(p, cmdw); } else { self.mem.w32(p, cmdw as u32); }
                    } else if name == "__p___argc" {
                        self.mem.w32(p, 1);
                    } else if name == "__p___argv" {
                        let argv = self.alloc(16);
                        let cmda = self.static_strings["cmda"];
                        if self.img.arch.is_64() { self.mem.w64(argv, cmda); self.mem.w64(p, argv); }
                        else { self.mem.w32(argv, cmda as u32); self.mem.w32(p, argv as u32); }
                    } else if name == "__p___wargv" {
                        let argv = self.alloc(16);
                        let cmdw = self.static_strings["cmdw"];
                        if self.img.arch.is_64() { self.mem.w64(argv, cmdw); self.mem.w64(p, argv); }
                        else { self.mem.w32(argv, cmdw as u32); self.mem.w32(p, argv as u32); }
                    }
                    self.static_strings.insert(key, p);
                    p
                }
            }
            "__getmainargs" => {
                // (int *argc, char ***argv, char ***env, int doWildCard, void *startinfo)
                let argv = self.alloc(16);
                let envp = self.alloc(16);
                let cmda = self.static_strings["cmda"];
                if self.img.arch.is_64() {
                    self.mem.w64(argv, cmda);
                    if a[0] != 0 { self.mem.w32(a[0], 1); }
                    if a[1] != 0 { self.mem.w64(a[1], argv); }
                    if a[2] != 0 { self.mem.w64(a[2], envp); }
                } else {
                    self.mem.w32(argv, cmda as u32);
                    if a[0] != 0 { self.mem.w32(a[0], 1); }
                    if a[1] != 0 { self.mem.w32(a[1], argv as u32); }
                    if a[2] != 0 { self.mem.w32(a[2], envp as u32); }
                }
                0
            }
            "__wgetmainargs" => {
                let argv = self.alloc(16);
                let envp = self.alloc(16);
                let cmdw = self.static_strings["cmdw"];
                if self.img.arch.is_64() {
                    self.mem.w64(argv, cmdw);
                    if a[0] != 0 { self.mem.w32(a[0], 1); }
                    if a[1] != 0 { self.mem.w64(a[1], argv); }
                    if a[2] != 0 { self.mem.w64(a[2], envp); }
                } else {
                    self.mem.w32(argv, cmdw as u32);
                    if a[0] != 0 { self.mem.w32(a[0], 1); }
                    if a[1] != 0 { self.mem.w32(a[1], argv as u32); }
                    if a[2] != 0 { self.mem.w32(a[2], envp as u32); }
                }
                0
            }
            "_initterm" => {
                let step = if self.img.arch.is_64() { 8u64 } else { 4u64 };
                let mut cur = a[0];
                let end = a[1];
                while cur < end && self.exit.is_none() {
                    let f = if self.img.arch.is_64() { self.mem.u64(cur) } else { self.mem.u32(cur) as u64 };
                    if f != 0 {
                        let _ = self.call(f, &[])?;
                    }
                    cur += step;
                }
                0
            }
            "_initterm_e" => {
                let step = if self.img.arch.is_64() { 8u64 } else { 4u64 };
                let mut cur = a[0];
                let end = a[1];
                while cur < end && self.exit.is_none() {
                    let f = if self.img.arch.is_64() { self.mem.u64(cur) } else { self.mem.u32(cur) as u64 };
                    if f != 0 {
                        let r = self.call(f, &[])?;
                        if r as i32 != 0 { return Ok(r); }
                    }
                    cur += step;
                }
                0
            }
            "_onexit" | "__dllonexit" => a[0],
            "exit" | "_exit" | "_cexit" | "_c_exit" => {
                if name == "exit" || name == "_exit" { self.exit = Some(a[0] as u32); }
                0
            }
            "malloc" => self.alloc(a[0]),
            "calloc" => self.alloc(a[0].saturating_mul(a[1])),
            "realloc" => self.realloc(a[0], a[1]),
            "free" => { self.release(a[0]); 0 }
            "memset" => {
                if a[0] != 0 { self.mem.fill(a[0], (a[2] as usize).min(64 << 20), a[1] as u8); }
                a[0]
            }
            "memcpy" | "memmove" => {
                if a[0] != 0 && a[1] != 0 {
                    let n = (a[2] as usize).min(64 << 20);
                    let tmp = self.mem.bytes(a[1], n).to_vec();
                    self.mem.write_bytes(a[0], &tmp);
                }
                a[0]
            }
            "strlen" => self.cstr(a[0]).len() as u64,
            "wcslen" => self.mem.wstr(a[0]).encode_utf16().count() as u64,
            "_wcsicmp" => {
                let s1 = self.mem.wstr(a[0]).to_lowercase();
                let s2 = self.mem.wstr(a[1]).to_lowercase();
                s1.cmp(&s2) as i32 as u64
            }
            "strcmp" => self.cstr(a[0]).cmp(&self.cstr(a[1])) as i32 as u64,
            "wcscmp" => self.mem.wstr(a[0]).cmp(&self.mem.wstr(a[1])) as i32 as u64,
            "memcmp" => {
                let n = (a[2] as usize).min(64 << 20);
                let b1 = self.mem.bytes(a[0], n).to_vec();
                let b2 = self.mem.bytes(a[1], n).to_vec();
                b1.cmp(&b2) as i32 as u64
            }
            // ---- brakujące API ANSI / instalatory / CRT / GDI / okna ----
            "CreateFileA" => self.create_file_a(a),
            "DeleteFileA" => {
                let (_, p) = self.path_a(a[0]);
                if std::fs::remove_file(p).is_ok() { 1 } else { self.fail(ERR_FILE_NOT_FOUND, 0) }
            }
            "GetFileAttributesA" => {
                let (_, p) = self.path_a(a[0]);
                if p.is_dir() { 0x10 } else if p.exists() { 0x80 } else { self.fail(ERR_FILE_NOT_FOUND, INVALID) }
            }
            "GetFileAttributesExW" => {
                let (_, p) = self.path(a[0]);
                if let Ok(m) = std::fs::metadata(&p) {
                    if a[2] != 0 {
                        let attr = if m.is_dir() { 0x10u32 } else { 0x80u32 };
                        self.mem.fill(a[2], 36, 0);
                        self.mem.w32(a[2], attr);
                        let sz = m.len();
                        self.mem.w32(a[2] + 28, (sz >> 32) as u32);
                        self.mem.w32(a[2] + 32, sz as u32);
                    }
                    1
                } else { self.fail(ERR_FILE_NOT_FOUND, 0) }
            }
            "GetFileAttributesExA" => {
                let (_, p) = self.path_a(a[0]);
                if let Ok(m) = std::fs::metadata(&p) {
                    if a[2] != 0 {
                        let attr = if m.is_dir() { 0x10u32 } else { 0x80u32 };
                        self.mem.fill(a[2], 36, 0);
                        self.mem.w32(a[2], attr);
                        let sz = m.len();
                        self.mem.w32(a[2] + 28, (sz >> 32) as u32);
                        self.mem.w32(a[2] + 32, sz as u32);
                    }
                    1
                } else { self.fail(ERR_FILE_NOT_FOUND, 0) }
            }
            "SetFileAttributesA" => 1,
            "CreateDirectoryA" => {
                let (_, p) = self.path_a(a[0]);
                if p.exists() { self.fail(ERR_ALREADY_EXISTS, 0) }
                else if std::fs::create_dir_all(p).is_ok() { 1 }
                else { self.fail(ERR_ACCESS_DENIED, 0) }
            }
            "RemoveDirectoryA" => {
                let (_, p) = self.path_a(a[0]);
                if std::fs::remove_dir(p).is_ok() { 1 } else { self.fail(ERR_FILE_NOT_FOUND, 0) }
            }
            "MoveFileA" | "MoveFileExA" | "MoveFileWithProgressA" => {
                let (_, from) = self.path_a(a[0]);
                let (_, to) = self.path_a(a[1]);
                if std::fs::rename(&from, &to).is_ok() { 1 } else {
                    let _ = std::fs::remove_file(&to);
                    if std::fs::rename(from, to).is_ok() { 1 } else { 0 }
                }
            }
            "CopyFileW" => {
                let (_, from) = self.path(a[0]);
                let (_, to) = self.path(a[1]);
                if a[2] != 0 && to.exists() { self.fail(ERR_ALREADY_EXISTS, 0) }
                else if std::fs::copy(from, to).is_ok() { 1 }
                else { self.fail(ERR_FILE_NOT_FOUND, 0) }
            }
            "CopyFileA" | "CopyFileExA" => {
                let (_, from) = self.path_a(a[0]);
                let (_, to) = self.path_a(a[1]);
                if name == "CopyFileA" && a[2] != 0 && to.exists() { self.fail(ERR_ALREADY_EXISTS, 0) }
                else if std::fs::copy(from, to).is_ok() { 1 }
                else { self.fail(ERR_FILE_NOT_FOUND, 0) }
            }
            "GetFileSizeEx" => {
                let sz = match self.handles.get(&a[0]) {
                    Some(Handle::File(f)) => f.metadata().map(|m| m.len()).ok(),
                    _ => None,
                };
                match sz {
                    Some(len) => {
                        if a[1] != 0 { self.mem.w64(a[1], len); }
                        1
                    }
                    None => self.fail(ERR_ACCESS_DENIED, 0),
                }
            }
            "GetFullPathNameW" => {
                let (w, _) = self.path(a[0]);
                let cap = a[1] as u32 as usize;
                let n = self.mem.put_wstr(a[2], &w, cap);
                if a[3] != 0 && cap > n {
                    if let Some(pos) = w.rfind('\\') {
                        self.wptr(a[3], a[2] + (pos as u64 + 1) * 2);
                    } else { self.wptr(a[3], 0); }
                }
                n as u64
            }
            "GetFullPathNameA" => {
                let (w, _) = self.path_a(a[0]);
                let cap = a[1] as u32 as usize;
                let n = self.put_cstr(a[2], &w, cap);
                if a[3] != 0 && cap > n {
                    if let Some(pos) = w.rfind('\\') {
                        self.wptr(a[3], a[2] + pos as u64 + 1);
                    } else { self.wptr(a[3], 0); }
                }
                n as u64
            }
            "GetShortPathNameW" | "GetLongPathNameW" => {
                let s = self.mem.wstr(a[0]);
                let cap = a[2] as u32 as usize;
                self.mem.put_wstr(a[1], &s, cap) as u64
            }
            "GetShortPathNameA" | "GetLongPathNameA" => {
                let s = self.cstr(a[0]);
                let cap = a[2] as u32 as usize;
                self.put_cstr(a[1], &s, cap) as u64
            }
            "SearchPathW" | "SearchPathA" => {
                let is_w = name.ends_with('W');
                let fname = if is_w { self.mem.wstr(a[1]) } else { self.cstr(a[1]) };
                let ext = if a[2] != 0 {
                    if is_w { self.mem.wstr(a[2]) } else { self.cstr(a[2]) }
                } else { String::new() };
                let q = if !ext.is_empty() && !fname.contains('.') { format!("{fname}{ext}") } else { fname };
                let dirs = [
                    self.cwd.clone(),
                    "C:\\Windows\\System32".to_string(),
                    "C:\\Windows".to_string(),
                ];
                let mut found = None;
                for d in &dirs {
                    let cand = fs::normalize(&q, d);
                    let hp = fs::host_path(&self.drive, &cand);
                    if hp.is_file() { found = Some(cand); break; }
                }
                if let Some(cand) = found {
                    let cap = a[3] as u32 as usize;
                    let n = if is_w { self.mem.put_wstr(a[4], &cand, cap) } else { self.put_cstr(a[4], &cand, cap) };
                    if a[5] != 0 && a[4] != 0 {
                        if let Some(pos) = cand.rfind('\\') {
                            let mult = if is_w { 2u64 } else { 1u64 };
                            self.wptr(a[5], a[4] + (pos as u64 + 1) * mult);
                        }
                    }
                    n as u64
                } else { self.fail(ERR_FILE_NOT_FOUND, 0) }
            }
            "GetTempPathA" => self.put_cstr(a[1], "C:\\Temp\\", a[0] as u32 as usize) as u64,
            "GetTempFileNameA" => {
                let dir = self.cstr(a[0]);
                let pfx = self.cstr(a[1]);
                let id = if a[2] != 0 { a[2] as u32 } else {
                    (self.start_instant.elapsed().as_nanos() as u32).max(1)
                };
                let short: String = pfx.chars().take(3).collect();
                let fname = format!("{}\\{short}{id:04X}.tmp", dir.trim_end_matches('\\'));
                let win = fs::normalize(&fname, &self.cwd);
                let host = fs::host_path(&self.drive, &win);
                let _ = std::fs::File::create(host);
                self.put_cstr(a[3], &win, 260);
                id as u64
            }
            "GetCurrentDirectoryA" => self.put_cstr(a[1], &self.cwd.clone(), a[0] as u32 as usize) as u64,
            "SetCurrentDirectoryW" => {
                let (w, h) = self.path(a[0]);
                if h.is_dir() { self.cwd = w; 1 } else { self.fail(ERR_FILE_NOT_FOUND, 0) }
            }
            "SetCurrentDirectoryA" => {
                let (w, h) = self.path_a(a[0]);
                if h.is_dir() { self.cwd = w; 1 } else { self.fail(ERR_FILE_NOT_FOUND, 0) }
            }
            "GetSystemDirectoryA" => self.put_cstr(a[0], "C:\\Windows\\System32", a[1] as u32 as usize) as u64,
            "GetWindowsDirectoryA" => self.put_cstr(a[0], "C:\\Windows", a[1] as u32 as usize) as u64,
            "GetEnvironmentVariableA" => {
                let key = self.cstr(a[0]).to_ascii_uppercase();
                let fallback = match key.as_str() {
                    "TEMP" | "TMP" => Some("C:\\Temp".to_string()),
                    "WINDIR" | "SYSTEMROOT" => Some("C:\\Windows".to_string()),
                    "PROGRAMFILES" => Some("C:\\Program Files".to_string()),
                    "PROGRAMFILES(X86)" => Some("C:\\Program Files (x86)".to_string()),
                    "PROCESSOR_ARCHITECTURE" => Some(match self.preferred_arch.unwrap_or(self.img.arch) {
                        Arch::Arm64 => "ARM64",
                        Arch::X64 => "AMD64",
                        Arch::X86 => "x86",
                    }.to_string()),
                    "PATH" => Some("C:\\Windows\\System32;C:\\Windows".to_string()),
                    _ => None,
                };
                let value = self.environment.get(&key).cloned().or(fallback);
                let Some(value) = value else { return Ok(self.fail(203, 0)); };
                let needed = value.len();
                let cap = a[2] as u32 as usize;
                if a[1] == 0 || cap == 0 { return Ok(self.fail(122, (needed + 1) as u64)); }
                self.put_cstr(a[1], &value, cap);
                if needed >= cap { self.fail(122, (needed + 1) as u64) } else { needed as u64 }
            }
            "SetEnvironmentVariableA" => {
                let key = self.cstr(a[0]).to_ascii_uppercase();
                if key.is_empty() { self.fail(87, 0) } else {
                    if a[1] == 0 { self.environment.remove(&key); }
                    else { let v = self.cstr(a[1]); self.environment.insert(key, v); }
                    1
                }
            }
            "GetLogicalDriveStringsA" => {
                let buf = b"C:\\\0\0";
                let cap = a[0] as u32 as usize;
                if a[1] != 0 && cap >= buf.len() {
                    self.mem.write_bytes(a[1], buf);
                    4
                } else { 5 }
            }
            "GetDriveTypeA" => 3,
            "GetDiskFreeSpaceA" => {
                if a[1] != 0 { self.mem.w32(a[1], 8); }
                if a[2] != 0 { self.mem.w32(a[2], 512); }
                if a[3] != 0 { self.mem.w32(a[3], 10_000_000); }
                if a[4] != 0 { self.mem.w32(a[4], 20_000_000); }
                1
            }
            "GetDiskFreeSpaceExA" => {
                let free = 40u64 << 30;
                let total = 80u64 << 30;
                if a[1] != 0 { self.mem.w64(a[1], free); }
                if a[2] != 0 { self.mem.w64(a[2], total); }
                if a[3] != 0 { self.mem.w64(a[3], free); }
                1
            }
            "GetVolumeInformationA" => {
                if a[1] != 0 && a[2] > 0 { self.put_cstr(a[1], "WINLITE", a[2] as usize); }
                if a[3] != 0 { self.mem.w32(a[3], 0x1234_5678); }
                if a[4] != 0 { self.mem.w32(a[4], 255); }
                if a[5] != 0 { self.mem.w32(a[5], 0x0007_00FF); }
                if a[6] != 0 && a[7] > 0 { self.put_cstr(a[6], "NTFS", a[7] as usize); }
                1
            }
            "GetPrivateProfileStringW" => {
                let sec = if a[0] != 0 { Some(self.mem.wstr(a[0])) } else { None };
                let key = if a[1] != 0 { Some(self.mem.wstr(a[1])) } else { None };
                let def = if a[2] != 0 { self.mem.wstr(a[2]) } else { String::new() };
                let fname = if a[5] != 0 { self.mem.wstr(a[5]) } else { String::new() };
                let val = if let (Some(s), Some(k)) = (sec, key) {
                    self.ini_read(&fname, &s, Some(&k)).unwrap_or(def)
                } else { def };
                self.mem.put_wstr(a[3], &val, a[4] as u32 as usize) as u64
            }
            "GetPrivateProfileStringA" => {
                let sec = if a[0] != 0 { Some(self.cstr(a[0])) } else { None };
                let key = if a[1] != 0 { Some(self.cstr(a[1])) } else { None };
                let def = if a[2] != 0 { self.cstr(a[2]) } else { String::new() };
                let fname = if a[5] != 0 { self.cstr(a[5]) } else { String::new() };
                let val = if let (Some(s), Some(k)) = (sec, key) {
                    self.ini_read(&fname, &s, Some(&k)).unwrap_or(def)
                } else { def };
                self.put_cstr(a[3], &val, a[4] as u32 as usize) as u64
            }
            "WritePrivateProfileStringW" => {
                let sec = self.mem.wstr(a[0]);
                let key = if a[1] != 0 { Some(self.mem.wstr(a[1])) } else { None };
                let val = if a[2] != 0 { Some(self.mem.wstr(a[2])) } else { None };
                let fname = self.mem.wstr(a[3]);
                self.ini_write(&fname, &sec, key.as_deref(), val.as_deref()) as u64
            }
            "WritePrivateProfileStringA" => {
                let sec = self.cstr(a[0]);
                let key = if a[1] != 0 { Some(self.cstr(a[1])) } else { None };
                let val = if a[2] != 0 { Some(self.cstr(a[2])) } else { None };
                let fname = self.cstr(a[3]);
                self.ini_write(&fname, &sec, key.as_deref(), val.as_deref()) as u64
            }
            "GetPrivateProfileIntW" => {
                let sec = self.mem.wstr(a[0]);
                let key = self.mem.wstr(a[1]);
                let fname = self.mem.wstr(a[3]);
                self.ini_read(&fname, &sec, Some(&key))
                    .and_then(|v| v.trim().parse::<i32>().ok())
                    .map(|v| v as u32 as u64)
                    .unwrap_or(a[2] as u32 as u64)
            }
            "GetPrivateProfileIntA" => {
                let sec = self.cstr(a[0]);
                let key = self.cstr(a[1]);
                let fname = self.cstr(a[3]);
                self.ini_read(&fname, &sec, Some(&key))
                    .and_then(|v| v.trim().parse::<i32>().ok())
                    .map(|v| v as u32 as u64)
                    .unwrap_or(a[2] as u32 as u64)
            }
            "lstrcpynA" => {
                let s = self.cstr(a[1]);
                self.put_cstr(a[0], &s, a[2] as usize);
                a[0]
            }
            "lstrcpyA" | "lstrcatA" => {
                let s = self.cstr(a[1]);
                let mut cur = if name == "lstrcatA" { self.cstr(a[0]) } else { String::new() };
                cur.push_str(&s);
                let bytes: Vec<u8> = cur.bytes().chain(std::iter::once(0)).collect();
                self.mem.write_bytes(a[0], &bytes);
                a[0]
            }
            "lstrcmpA" => self.cstr(a[0]).cmp(&self.cstr(a[1])) as i32 as u64,
            "lstrcmpiA" => self.cstr(a[0]).to_ascii_lowercase().cmp(&self.cstr(a[1]).to_ascii_lowercase()) as i32 as u64,
            "lstrcmpW" => self.mem.wstr(a[0]).cmp(&self.mem.wstr(a[1])) as i32 as u64,
            "wvsprintfW" => {
                let fmt = self.mem.wstr(a[1]);
                let mut va = [0u64; 8];
                let step = if self.img.arch.is_64() { 8u64 } else { 4u64 };
                if a[2] != 0 {
                    for i in 0..8 {
                        va[i] = if self.img.arch.is_64() { self.mem.u64(a[2] + i as u64 * step) } else { self.mem.u32(a[2] + i as u64 * step) as u64 };
                    }
                }
                let mut out = String::new();
                let mut idx = 0usize;
                let mut ch = fmt.chars().peekable();
                while let Some(c) = ch.next() {
                    if c != '%' { out.push(c); continue; }
                    if ch.peek() == Some(&'%') { ch.next(); out.push('%'); continue; }
                    let mut spec = String::new();
                    while let Some(&nc) = ch.peek() {
                        spec.push(nc); ch.next();
                        if nc.is_ascii_alphabetic() { break; }
                    }
                    let v = *va.get(idx).unwrap_or(&0);
                    idx += 1;
                    match spec.chars().last() {
                        Some('s') => if spec.starts_with('h') || spec.starts_with('S') { out.push_str(&self.cstr(v)); } else { out.push_str(&self.mem.wstr(v)); }
                        Some('d') | Some('i') => out.push_str(&(v as i32).to_string()),
                        Some('u') => out.push_str(&(v as u32).to_string()),
                        Some('x') => out.push_str(&format!("{:x}", v as u32)),
                        Some('X') => out.push_str(&format!("{:X}", v as u32)),
                        Some('p') => out.push_str(&format!("{v:08X}")),
                        Some('c') => if let Some(cc) = char::from_u32(v as u32) { out.push(cc); }
                        _ => { out.push('%'); out.push_str(&spec); }
                    }
                }
                self.mem.put_wstr(a[0], &out, 4096) as u64
            }
            "wsprintfA" | "wvsprintfA" => {
                let fmt = self.cstr(a[1]);
                let mut va = [0u64; 8];
                if name == "wvsprintfA" {
                    let step = if self.img.arch.is_64() { 8u64 } else { 4u64 };
                    if a[2] != 0 {
                        for i in 0..8 {
                            va[i] = if self.img.arch.is_64() { self.mem.u64(a[2] + i as u64 * step) } else { self.mem.u32(a[2] + i as u64 * step) as u64 };
                        }
                    }
                } else {
                    va[0] = a[2]; va[1] = a[3]; va[2] = a[4]; va[3] = a[5]; va[4] = a[6]; va[5] = a[7];
                }
                let mut out = String::new();
                let mut idx = 0usize;
                let mut ch = fmt.chars().peekable();
                while let Some(c) = ch.next() {
                    if c != '%' { out.push(c); continue; }
                    if ch.peek() == Some(&'%') { ch.next(); out.push('%'); continue; }
                    let mut spec = String::new();
                    while let Some(&nc) = ch.peek() {
                        spec.push(nc); ch.next();
                        if nc.is_ascii_alphabetic() { break; }
                    }
                    let v = *va.get(idx).unwrap_or(&0);
                    idx += 1;
                    match spec.chars().last() {
                        Some('s') => out.push_str(&self.cstr(v)),
                        Some('S') => out.push_str(&self.mem.wstr(v)),
                        Some('d') | Some('i') => out.push_str(&(v as i32).to_string()),
                        Some('u') => out.push_str(&(v as u32).to_string()),
                        Some('x') => out.push_str(&format!("{:x}", v as u32)),
                        Some('X') => out.push_str(&format!("{:X}", v as u32)),
                        Some('p') => out.push_str(&format!("{v:08X}")),
                        Some('c') => out.push((v as u8) as char),
                        _ => { out.push('%'); out.push_str(&spec); }
                    }
                }
                let n = out.len();
                let mut b = out.into_bytes();
                b.push(0);
                self.mem.write_bytes(a[0], &b);
                n as u64
            }
            "CharUpperA" => {
                if a[0] < 0x10000 { (a[0] as u8 as char).to_ascii_uppercase() as u64 }
                else {
                    let s = self.cstr(a[0]).to_ascii_uppercase();
                    let bytes: Vec<u8> = s.bytes().chain(std::iter::once(0)).collect();
                    self.mem.write_bytes(a[0], &bytes);
                    a[0]
                }
            }
            "CharLowerW" => {
                if a[0] < 0x10000 { (a[0] as u32).to_le_bytes()[0].to_ascii_lowercase() as u64 }
                else { let s = self.mem.wstr(a[0]).to_lowercase(); self.mem.put_wstr(a[0], &s, s.len() + 1); a[0] }
            }
            "CharLowerA" => {
                if a[0] < 0x10000 { (a[0] as u8 as char).to_ascii_lowercase() as u64 }
                else {
                    let s = self.cstr(a[0]).to_ascii_lowercase();
                    let bytes: Vec<u8> = s.bytes().chain(std::iter::once(0)).collect();
                    self.mem.write_bytes(a[0], &bytes);
                    a[0]
                }
            }
            "CharNextA" => {
                if a[0] == 0 || self.mem.read(a[0], 1) == 0 { a[0] } else { a[0] + 1 }
            }
            "CharPrevA" => if a[1] > a[0] { a[1] - 1 } else { a[0] },
            "InterlockedIncrement" => {
                let v = (self.mem.u32(a[0]) as i32).wrapping_add(1);
                self.mem.w32(a[0], v as u32);
                v as i64 as u64
            }
            "InterlockedDecrement" => {
                let v = (self.mem.u32(a[0]) as i32).wrapping_sub(1);
                self.mem.w32(a[0], v as u32);
                v as i64 as u64
            }
            "InterlockedExchange" => {
                let old = self.mem.u32(a[0]) as i32;
                self.mem.w32(a[0], a[1] as u32);
                old as i64 as u64
            }
            "InterlockedCompareExchange" => {
                let cur = self.mem.u32(a[0]) as u32;
                if cur == a[2] as u32 { self.mem.w32(a[0], a[1] as u32); }
                cur as u64
            }
            "GlobalMemoryStatus" => {
                if a[0] != 0 {
                    self.mem.fill(a[0], 32, 0);
                    self.mem.w32(a[0], 32);
                    self.mem.w32(a[0] + 4, 25);
                    self.mem.w32(a[0] + 8, 2u32 << 30);
                    self.mem.w32(a[0] + 12, 1500 << 20);
                }
                0
            }
            "QueryPerformanceFrequency" => {
                if a[0] != 0 { self.mem.w64(a[0], 10_000_000); }
                1
            }
            "GetSystemTime" | "GetLocalTime" => {
                if a[0] != 0 {
                    self.mem.fill(a[0], 16, 0);
                    self.mem.w16(a[0], 2026);
                    self.mem.w16(a[0] + 2, 1);
                    self.mem.w16(a[0] + 6, 1);
                    self.mem.w16(a[0] + 8, 12);
                }
                0
            }
            "SystemTimeToFileTime" => {
                if a[1] != 0 { self.mem.w64(a[1], 133_800_000_000_000_000); }
                1
            }
            "IsWow64Process" => {
                let eff = self.preferred_arch.unwrap_or(self.img.arch);
                if a[1] != 0 { self.mem.w32(a[1], if eff.is_64() { 0 } else { 1 }); }
                1
            }
            "SetDllDirectoryW" | "SetDllDirectoryA" | "SetDefaultDllDirectories" | "AddDllDirectory" => 1,
            "GetNativeSystemInfo" => {
                if a[0] != 0 {
                    self.mem.fill(a[0], 48, 0);
                    let arch_id = match self.preferred_arch.unwrap_or(self.img.arch) {
                        Arch::Arm64 => 12,
                        Arch::X64 => 9,
                        Arch::X86 => 0,
                    };
                    self.mem.w16(a[0], arch_id);
                    self.mem.w32(a[0] + 4, 4096);
                    self.mem.w32(a[0] + 20, 4);
                }
                0
            }
            "RtlGetVersion" => {
                if a[0] != 0 {
                    let sz = self.mem.u32(a[0]).max(276) as usize;
                    self.mem.fill(a[0], sz.min(284), 0);
                    self.mem.w32(a[0], sz as u32);
                    self.mem.w32(a[0] + 4, 10);
                    self.mem.w32(a[0] + 8, 0);
                    self.mem.w32(a[0] + 12, 19045);
                    self.mem.w32(a[0] + 16, 2);
                }
                0
            }
            "RtlNtStatusToDosError" => 0,
            "IsUserAnAdmin" | "AllocateAndInitializeSid" | "CheckTokenMembership" | "FreeSid" => {
                if name == "CheckTokenMembership" && a[2] != 0 { self.mem.w32(a[2], 1); }
                if name == "AllocateAndInitializeSid" { let psid = self.stack_arg(10); if psid != 0 { let p = self.alloc(16); self.wptr(psid, p); } }
                1
            }
            "GetFileVersionInfoSizeW" | "GetFileVersionInfoSizeA" => {
                if a[1] != 0 { self.mem.w32(a[1], 0); }
                64
            }
            "GetFileVersionInfoW" | "GetFileVersionInfoA" => {
                if a[3] != 0 && a[2] >= 52 {
                    self.mem.fill(a[3], (a[2] as usize).min(256), 0);
                    self.mem.w32(a[3], 0xFEEF_04BD);
                    self.mem.w32(a[3] + 8, 0x0001_0000);
                    self.mem.w32(a[3] + 12, 0x0001_0000);
                }
                1
            }
            "VerQueryValueW" | "VerQueryValueA" => {
                let block = self.alloc(64);
                self.mem.w32(block, 0xFEEF_04BD);
                self.mem.w32(block + 8, 0x0001_0000);
                self.mem.w32(block + 12, 0x0001_0000);
                if a[2] != 0 { self.wptr(a[2], block); }
                if a[3] != 0 { self.mem.w32(a[3], 52); }
                1
            }
            "SHGetFolderPathA" | "SHGetSpecialFolderPathA" => {
                let is_ex = name == "SHGetFolderPathA";
                let csidl = (if is_ex { a[1] } else { a[2] }) as u32 & 0xff;
                let dir = match csidl {
                    0x00 | 0x10 => "C:\\Users\\User\\Desktop",
                    0x05 => "C:\\Users\\User\\Documents",
                    0x1a => "C:\\Users\\User\\AppData\\Roaming",
                    0x1c => "C:\\Users\\User\\AppData\\Local",
                    0x23 => "C:\\ProgramData",
                    0x24 => "C:\\Windows",
                    0x25 => "C:\\Windows\\System32",
                    0x26 => "C:\\Program Files",
                    0x2a => "C:\\Program Files (x86)",
                    _ => "C:\\Users\\User",
                };
                self.put_cstr(if is_ex { a[4] } else { a[1] }, dir, 260);
                if is_ex { 0 } else { 1 }
            }
            "SHGetKnownFolderPath" => {
                if a[3] != 0 {
                    let p = self.new_wstr("C:\\Users\\User\\Documents");
                    self.wptr(a[3], p);
                }
                0
            }
            "PathFindFileNameW" => {
                let s = self.mem.wstr(a[0]);
                if let Some(pos) = s.rfind(['\\', '/']) {
                    a[0] + s[..=pos].encode_utf16().count() as u64 * 2
                } else { a[0] }
            }
            "PathFindFileNameA" => {
                let s = self.cstr(a[0]);
                if let Some(pos) = s.rfind(['\\', '/']) { a[0] + pos as u64 + 1 } else { a[0] }
            }
            "PathRemoveFileSpecW" => {
                let mut s = self.mem.wstr(a[0]);
                if let Some(pos) = s.rfind(['\\', '/']) {
                    s.truncate(pos);
                    self.mem.put_wstr(a[0], &s, s.len() + 2);
                    1
                } else { 0 }
            }
            "PathRemoveFileSpecA" => {
                let mut s = self.cstr(a[0]);
                if let Some(pos) = s.rfind(['\\', '/']) {
                    s.truncate(pos);
                    self.put_cstr(a[0], &s, s.len() + 2);
                    1
                } else { 0 }
            }
            "PathFileExistsW" => {
                let (_, p) = self.path(a[0]);
                p.exists() as u64
            }
            "PathFileExistsA" => {
                let (_, p) = self.path_a(a[0]);
                p.exists() as u64
            }
            "PathAddBackslashW" => {
                let mut s = self.mem.wstr(a[0]);
                if !s.ends_with('\\') { s.push('\\'); self.mem.put_wstr(a[0], &s, s.len() + 2); }
                a[0] + s.encode_utf16().count() as u64 * 2
            }
            "PathAddBackslashA" => {
                let mut s = self.cstr(a[0]);
                if !s.ends_with('\\') { s.push('\\'); self.put_cstr(a[0], &s, s.len() + 2); }
                a[0] + s.len() as u64
            }
            "PathAppendW" => {
                let base = self.mem.wstr(a[0]);
                let more = self.mem.wstr(a[1]);
                let joined = format!("{}\\{}", base.trim_end_matches('\\'), more.trim_start_matches('\\'));
                self.mem.put_wstr(a[0], &joined, 260);
                1
            }
            "PathAppendA" => {
                let base = self.cstr(a[0]);
                let more = self.cstr(a[1]);
                let joined = format!("{}\\{}", base.trim_end_matches('\\'), more.trim_start_matches('\\'));
                self.put_cstr(a[0], &joined, 260);
                1
            }
            "SetPropW" | "SetPropA" => {
                let k = if name == "SetPropW" {
                    if a[1] <= 0xffff { format!("#{}", a[1]) } else { self.mem.wstr(a[1]) }
                } else if a[1] <= 0xffff { format!("#{}", a[1]) } else { self.cstr(a[1]) };
                self.user.set_prop(a[0], &k, a[2]) as u64
            }
            "GetPropW" | "GetPropA" => {
                let k = if name == "GetPropW" {
                    if a[1] <= 0xffff { format!("#{}", a[1]) } else { self.mem.wstr(a[1]) }
                } else if a[1] <= 0xffff { format!("#{}", a[1]) } else { self.cstr(a[1]) };
                self.user.get_prop(a[0], &k)
            }
            "RemovePropW" | "RemovePropA" => {
                let k = if name == "RemovePropW" {
                    if a[1] <= 0xffff { format!("#{}", a[1]) } else { self.mem.wstr(a[1]) }
                } else if a[1] <= 0xffff { format!("#{}", a[1]) } else { self.cstr(a[1]) };
                self.user.remove_prop(a[0], &k)
            }
            "SetWindowPos" => {
                let flags = self.stack_arg(6) as u32;
                let x = a[2] as i32;
                let y = a[3] as i32;
                let cx = a[4] as i32;
                let cy = a[5] as i32;
                if let Some(w) = self.user.windows.get_mut(&a[0]) {
                    if flags & 0x0002 == 0 { w.x = x; w.y = y; }
                    if flags & 0x0001 == 0 && cx > 0 && cy > 0 {
                        if w.is_dialog && w.parent == 0 {
                            w.w = ((cx + 1) / 2).clamp(80, 1200);
                            w.h = ((cy + 1) / 2).clamp(40, 900);
                        } else {
                            w.w = cx;
                            w.h = cy;
                        }
                    }
                    if flags & 0x0040 != 0 { w.visible = true; }
                    if flags & 0x0080 != 0 { w.visible = false; }
                }
                self.refresh();
                1
            }
            "GetWindow" => {
                let cmd = a[1] as u32;
                let w = self.user.windows.get(&a[0]);
                match cmd {
                    4 => w.map(|x| x.parent).unwrap_or(0),
                    5 => self.user.windows.values().find(|x| x.parent == a[0]).map(|x| x.hwnd).unwrap_or(0),
                    2 => {
                        let parent = w.map(|x| x.parent).unwrap_or(0);
                        let mut siblings: Vec<u64> = self.user.windows.values().filter(|x| x.parent == parent).map(|x| x.hwnd).collect();
                        siblings.sort();
                        siblings.iter().position(|&h| h == a[0]).and_then(|i| siblings.get(i + 1).copied()).unwrap_or(0)
                    }
                    _ => 0,
                }
            }
            "EnumWindows" => {
                let tops: Vec<u64> = self.user.windows.values().filter(|w| w.parent == 0).map(|w| w.hwnd).collect();
                for hwnd in tops {
                    if self.call(a[0], &[hwnd, a[1]])? == 0 { break; }
                }
                1
            }
            "EnumChildWindows" => {
                let kids: Vec<u64> = self.user.windows.values().filter(|w| w.parent == a[0]).map(|w| w.hwnd).collect();
                for hwnd in kids {
                    if self.call(a[1], &[hwnd, a[2]])? == 0 { break; }
                }
                1
            }
            "FindWindowW" | "FindWindowA" | "FindWindowExW" | "FindWindowExA" => {
                let is_ex = name.contains("Ex");
                let is_w = name.ends_with('W');
                let (parent, cls_p, ttl_p) = if is_ex { (a[0], a[2], a[3]) } else { (0, a[0], a[1]) };
                let cls = if cls_p > 0xffff {
                    Some(if is_w { self.mem.wstr(cls_p) } else { self.cstr(cls_p) })
                } else { None };
                let ttl = if ttl_p != 0 {
                    Some(if is_w { self.mem.wstr(ttl_p) } else { self.cstr(ttl_p) })
                } else { None };
                self.user.windows.values()
                    .find(|w| (parent == 0 || w.parent == parent)
                        && cls.as_ref().map_or(true, |c| w.class.eq_ignore_ascii_case(c))
                        && ttl.as_ref().map_or(true, |t| w.title == *t))
                    .map(|w| w.hwnd)
                    .unwrap_or(0)
            }
            "GetClassNameW" => {
                let cls = self.user.windows.get(&a[0]).map(|w| w.class.clone()).unwrap_or_default();
                self.mem.put_wstr(a[1], &cls, a[2] as u32 as usize) as u64
            }
            "GetClassNameA" => {
                let cls = self.user.windows.get(&a[0]).map(|w| w.class.clone()).unwrap_or_default();
                self.put_cstr(a[1], &cls, a[2] as u32 as usize) as u64
            }
            "IsWindow" => self.user.windows.contains_key(&a[0]) as u64,
            "IsWindowVisible" => self.user.windows.get(&a[0]).map_or(0, |w| w.visible as u64),
            "IsWindowUnicode" => 1,
            "IsIconic" => 0,
            "GetDlgCtrlID" => self.user.windows.get(&a[0]).map_or(0, |w| w.id as u64),
            "GetActiveWindow" | "GetForegroundWindow" | "GetDesktopWindow" => self.user.active_top().unwrap_or(0),
            "LoadIconA" | "LoadCursorA" | "LoadBitmapA" | "LoadImageA" | "LoadAcceleratorsA" => 1,
            "SendMessageA" => {
                let m = a[1] as u32;
                match m {
                    0x000C | 0x0180 | 0x0181 | 0x0143 | 0x014A => {
                        let s = self.cstr(a[3]);
                        let w = self.new_wstr(&s);
                        let r = self.send(a[0], m, a[2], w)?;
                        self.release(w);
                        r
                    }
                    0x000D => {
                        let txt = self.user.windows.get(&a[0]).map(|w| w.title.clone()).unwrap_or_default();
                        self.put_cstr(a[3], &txt, a[2] as usize) as u64
                    }
                    0x000E => self.user.windows.get(&a[0]).map_or(0, |w| w.title.len() as u64),
                    _ => self.send(a[0], m, a[2], a[3])?,
                }
            }
            "PostMessageA" => {
                self.queue.push_back(Msg { hwnd: a[0], msg: a[1] as u32, wp: a[2], lp: a[3] });
                1
            }
            "SendDlgItemMessageA" => {
                if let Some(ch) = self.user.find_child_by_id(a[0], a[1] as u32) {
                    let m = a[2] as u32;
                    match m {
                        0x000C | 0x0180 | 0x0181 | 0x0143 | 0x014A => {
                            let s = self.cstr(a[4]);
                            let w = self.new_wstr(&s);
                            let r = self.send(ch, m, a[3], w)?;
                            self.release(w);
                            r
                        }
                        _ => self.send(ch, m, a[3], a[4])?,
                    }
                } else { 0 }
            }
            "SetWindowTextA" => {
                let s = self.cstr(a[1]);
                if let Some(w) = self.user.windows.get_mut(&a[0]) { w.title = s; }
                self.refresh_throttled();
                1
            }
            "GetWindowTextA" => {
                let s = self.user.windows.get(&a[0]).map(|w| w.title.clone()).unwrap_or_default();
                self.put_cstr(a[1], &s, a[2] as u32 as usize) as u64
            }
            "GetWindowTextLengthA" => self.user.windows.get(&a[0]).map_or(0, |w| w.title.len() as u64),
            "SetDlgItemTextA" => {
                let s = self.cstr(a[2]);
                if let Some(ch) = self.user.find_child_by_id(a[0], a[1] as u32) {
                    if let Some(w) = self.user.windows.get_mut(&ch) { w.title = s; }
                    self.refresh_throttled();
                    1
                } else { 0 }
            }
            "GetDlgItemTextA" => {
                let s = self.user.find_child_by_id(a[0], a[1] as u32)
                    .and_then(|ch| self.user.windows.get(&ch))
                    .map(|w| w.title.clone())
                    .unwrap_or_default();
                self.put_cstr(a[2], &s, a[3] as u32 as usize) as u64
            }
            "CreateDialogIndirectParamW" | "CreateDialogIndirectParamA" => {
                if a[1] == 0 { return Ok(0); }
                let tmpl = crate::ui::parse_dialog(&mut self.mem, a[1]);
                let hwnd = self.user.create_dialog_from_template(&tmpl, a[2], a[3]);
                if hwnd != 0 {
                    let _ = self.send(hwnd, WM_INITDIALOG, self.user.focus, a[4])?;
                    self.refresh();
                }
                hwnd
            }
            "DialogBoxIndirectParamW" | "DialogBoxIndirectParamA" => {
                if a[1] == 0 { return Ok(INVALID); }
                let tmpl = crate::ui::parse_dialog(&mut self.mem, a[1]);
                let hwnd = self.user.create_dialog_from_template(&tmpl, a[2], a[3]);
                if hwnd != 0 {
                    let _ = self.send(hwnd, WM_INITDIALOG, self.user.focus, a[4])?;
                    self.refresh();
                    self.run_modal_dialog(hwnd)?
                } else { INVALID }
            }
            "SendMessageTimeoutW" | "SendMessageTimeoutA" => {
                let r = self.send(a[0], a[1] as u32, a[2], a[3])?;
                let out_p = self.stack_arg(6); if out_p != 0 { self.wptr(out_p, r); }
                1
            }
            "RegisterWindowMessageW" | "RegisterWindowMessageA" => {
                let s = if name.ends_with('W') { self.mem.wstr(a[0]) } else { self.cstr(a[0]) };
                let h = s.bytes().fold(0xC000u32, |acc, b| acc.wrapping_mul(31).wrapping_add(b as u32));
                (0xC000 | (h & 0x3FFF)) as u64
            }
            "DrawTextA" => {
                let bytes = self.bytes_arg(a[1], a[2] as i32);
                let s = String::from_utf8_lossy(&bytes).into_owned();
                let (l, t, r, b) = self.read_rect(a[3]);
                let fmt = a[4] as u32;
                let scale = self.gdi.font_scale(a[0]);
                let (tw, th) = gdi32::measure_text(&s, scale);
                if fmt & 0x0400 != 0 {
                    self.write_rect(a[3], l, t, l + tw, t + th);
                } else {
                    let tx = if fmt & 1 != 0 { l + ((r - l - tw) / 2).max(0) }
                        else if fmt & 2 != 0 { (r - tw).max(l) } else { l };
                    let ty = if fmt & 4 != 0 && fmt & 0x20 != 0 { t + ((b - t - th) / 2).max(0) } else { t };
                    let dc = self.gdi.dcs.get(&a[0]).cloned();
                    let fg = dc.as_ref().map_or(0, |d| d.text_color);
                    let bg = dc.as_ref().and_then(|d| (d.bk_mode == gdi32::OPAQUE).then_some(d.bk_color));
                    self.with_dc_fb(a[0], |fb, (ox, oy)| fb.draw_text(tx + ox, ty + oy, &s, fg, bg, scale));
                }
                th as u64
            }
            "TextOutA" => {
                let bytes = self.bytes_arg(a[3], a[4] as i32);
                let s = String::from_utf8_lossy(&bytes).into_owned();
                let scale = self.gdi.font_scale(a[0]);
                let dc = self.gdi.dcs.get(&a[0]).cloned();
                let fg = dc.as_ref().map_or(0, |d| d.text_color);
                let bg = dc.as_ref().and_then(|d| (d.bk_mode == gdi32::OPAQUE).then_some(d.bk_color));
                self.with_dc_fb(a[0], |fb, (ox, oy)| fb.draw_text(a[1] as i32 + ox, a[2] as i32 + oy, &s, fg, bg, scale));
                1
            }
            "GetTextExtentPoint32A" | "GetTextExtentPointA" | "GetTextExtentPointW" => {
                let len = if name.ends_with('W') {
                    self.mem.wstr(a[1]).chars().take(a[2] as usize).count() as i32
                } else {
                    self.cstr(a[1]).chars().take(a[2] as usize).count() as i32
                };
                if a[3] != 0 {
                    self.mem.w32(a[3], (len * 7) as u32);
                    self.mem.w32(a[3] + 4, 16);
                }
                1
            }
            "GetTextMetricsA" => {
                if a[1] != 0 {
                    self.mem.fill(a[1], 56, 0);
                    self.mem.w32(a[1], 16);
                    self.mem.w32(a[1] + 4, 13);
                    self.mem.w32(a[1] + 8, 3);
                    self.mem.w32(a[1] + 20, 7);
                    self.mem.w32(a[1] + 24, 14);
                }
                1
            }
            "CreateFontA" => {
                let face_ptr = self.stack_arg(13);
                let face = if face_ptr != 0 { self.cstr(face_ptr) } else { "Segoe UI".into() };
                self.gdi.add_obj(GdiObj::Font { height: a[0] as i32, weight: a[4] as i32, face })
            }
            "CreateFontIndirectA" => {
                let h = self.mem.u32(a[0]) as i32;
                let w = self.mem.u32(a[0] + 16) as i32;
                let face = self.cstr(a[0] + 28);
                self.gdi.add_obj(GdiObj::Font { height: h, weight: w, face })
            }
            "GetObjectA" => {
                if let Some(obj) = self.gdi.objects.get(&a[0]).cloned() {
                    if a[2] != 0 {
                        match obj {
                            GdiObj::Bitmap(fb) => {
                                self.mem.w32(a[2] + 4, fb.w);
                                self.mem.w32(a[2] + 8, fb.h);
                                self.mem.w16(a[2] + 18, 32);
                                return Ok(24);
                            }
                            GdiObj::Font { height, .. } => {
                                self.mem.w32(a[2], height as u32);
                                return Ok(60);
                            }
                            _ => {}
                        }
                    }
                }
                0
            }
            "Polygon" | "Polyline" | "RoundRect" | "DrawFocusRect" | "DrawIcon" | "DrawIconEx" => 1,
            "InitCommonControls" => 0,
            "_beginthreadex" => {
                let tid = 1002 + self.in_thread_depth;
                let entry = a[2];
                let arg = a[3];
                let suspended = a[4] & 4 != 0;
                if a[5] != 0 { self.mem.w32(a[5], tid); }
                if suspended {
                    self.add_handle(Handle::SuspendedThread { start: entry, param: arg, _tid: tid })
                } else {
                    let code = self.run_thread(entry, arg)?;
                    self.add_handle(Handle::Thread { exit_code: code })
                }
            }
            "_beginthread" => {
                let code = if a[0] != 0 { self.run_thread(a[0], a[2])? } else { 0 };
                self.add_handle(Handle::Thread { exit_code: code })
            }
            "_endthread" | "_endthreadex" => {
                self.thread_exit = Some(if name == "_endthreadex" { a[0] as u32 } else { 0 });
                0
            }
            "strcpy" | "strcat" => {
                let s = self.cstr(a[1]);
                let mut cur = if name == "strcat" { self.cstr(a[0]) } else { String::new() };
                cur.push_str(&s);
                let b: Vec<u8> = cur.bytes().chain(std::iter::once(0)).collect();
                self.mem.write_bytes(a[0], &b);
                a[0]
            }
            "wcscpy" | "wcscat" => {
                let s = self.mem.wstr(a[1]);
                let mut cur = if name == "wcscat" { self.mem.wstr(a[0]) } else { String::new() };
                cur.push_str(&s);
                self.mem.put_wstr(a[0], &cur, cur.encode_utf16().count() + 1);
                a[0]
            }
            "strncpy" => {
                let s = self.cstr(a[1]);
                let n = a[2] as usize;
                let sb = s.as_bytes();
                for i in 0..n {
                    self.mem.w8(a[0] + i as u64, *sb.get(i).unwrap_or(&0));
                }
                a[0]
            }
            "wcsncpy" => {
                let s: Vec<u16> = self.mem.wstr(a[1]).encode_utf16().collect();
                let n = a[2] as usize;
                for i in 0..n {
                    self.mem.w16(a[0] + i as u64 * 2, *s.get(i).unwrap_or(&0));
                }
                a[0]
            }
            "strchr" | "strrchr" => {
                let s = self.mem.bytes(a[0], 4096).to_vec();
                let nul = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                let slice = &s[..nul];
                let ch = a[1] as u8;
                let pos = if name == "strchr" {
                    slice.iter().position(|&b| b == ch)
                } else {
                    slice.iter().rposition(|&b| b == ch)
                };
                if ch == 0 { a[0] + nul as u64 } else { pos.map_or(0, |p| a[0] + p as u64) }
            }
            "wcschr" | "wcsrchr" => {
                let units: Vec<u16> = self.mem.wstr(a[0]).encode_utf16().collect();
                let ch = a[1] as u16;
                if ch == 0 { a[0] + units.len() as u64 * 2 } else {
                    let pos = if name == "wcschr" {
                        units.iter().position(|&u| u == ch)
                    } else {
                        units.iter().rposition(|&u| u == ch)
                    };
                    pos.map_or(0, |p| a[0] + p as u64 * 2)
                }
            }
            "strstr" => {
                let h = self.cstr(a[0]);
                let n = self.cstr(a[1]);
                if n.is_empty() { a[0] } else { h.find(&n).map_or(0, |p| a[0] + p as u64) }
            }
            "wcsstr" => {
                let h = self.mem.wstr(a[0]);
                let n = self.mem.wstr(a[1]);
                if n.is_empty() { a[0] } else {
                    h.find(&n).map_or(0, |bp| a[0] + h[..bp].encode_utf16().count() as u64 * 2)
                }
            }
            "_stricmp" | "stricmp" => self.cstr(a[0]).to_ascii_lowercase().cmp(&self.cstr(a[1]).to_ascii_lowercase()) as i32 as u64,
            "wcsicmp" => self.mem.wstr(a[0]).to_lowercase().cmp(&self.mem.wstr(a[1]).to_lowercase()) as i32 as u64,
            "_strdup" => { let s = self.cstr(a[0]); self.new_cstr(&s) },
            "_wcsdup" => {
                let s = self.mem.wstr(a[0]);
                self.new_wstr(&s)
            }
            "atoi" | "atol" => self.cstr(a[0]).trim().parse::<i64>().unwrap_or(0) as u64,
            "_wtoi" | "_wtol" => self.mem.wstr(a[0]).trim().parse::<i64>().unwrap_or(0) as u64,
            "_errno" => {
                if let Some(&p) = self.static_strings.get("errno") { p }
                else {
                    let p = self.alloc(8);
                    self.static_strings.insert("errno", p);
                    p
                }
            }
            "abort" | "_purecall" => { self.exit = Some(3); 0 }
            "__C_specific_handler" => 1,
            _ => {
                let tag = format!("{dll}!{name}");
                if !self.unknown.iter().any(|u| u == &tag) {
                    self.host.log(&format!("brak funkcji: {name} ({dll})"));
                    self.unknown.push(tag);
                }
                0
            }
        })
    }

    fn bytes_arg(&mut self, p: u64, len: i32) -> Vec<u8> {
        if len >= 0 { return self.mem.bytes(p, len as usize).to_vec(); }
        let mut v = Vec::new();
        while v.len() < 65536 {
            let c = self.mem.read(p + v.len() as u64, 1) as u8;
            v.push(c);
            if c == 0 { break; }
        }
        v
    }

    fn wide_arg(&mut self, p: u64, len: i32) -> Vec<u16> {
        if p == 0 { return Vec::new(); }
        if len >= 0 {
            return (0..(len as u64).min(1 << 20)).map(|i| self.mem.u16(p + 2 * i)).collect();
        }
        let mut v = Vec::new();
        while v.len() < 65536 {
            let c = self.mem.u16(p + 2 * v.len() as u64);
            v.push(c);
            if c == 0 { break; }
        }
        v
    }
}

fn is_known_api(name: &str) -> bool {
    matches!(
        name,
        "ExitProcess" | "TerminateProcess" | "GetCommandLineW" | "GetCommandLineA" | "GetEnvironmentStringsW"
        | "FreeEnvironmentStringsW" | "ExpandEnvironmentStringsW" | "ExpandEnvironmentStringsA" | "SetEnvironmentVariableW" | "GetEnvironmentVariableW"
        | "GetStartupInfoW" | "GetStartupInfoA" | "GetCurrentProcess" | "GetCurrentProcessId" | "GetCurrentThreadId"
        | "OpenProcess" | "SetPriorityClass" | "Sleep" | "EncodePointer" | "DecodePointer"
        | "GetModuleHandleW" | "GetModuleHandleA" | "GetModuleHandleExW" | "GetModuleHandleExA" | "GetModuleFileNameW"
        | "GetModuleFileNameA" | "LoadLibraryW" | "LoadLibraryExW" | "LoadLibraryA" | "LoadLibraryExA"
        | "GetProcAddress" | "FreeLibrary" | "CharNextW" | "CharPrevW" | "MulDiv"
        | "GetLastError" | "SetLastError" | "SetUnhandledExceptionFilter" | "IsProcessorFeaturePresent" | "IsDebuggerPresent"
        | "RtlUnwindEx" | "RtlLookupFunctionEntry" | "RtlPcToFileHeader" | "RaiseException" | "GetVersion"
        | "VerSetConditionMask" | "VerifyVersionInfoW" | "VerifyVersionInfoA" | "GetSystemInfo" | "GlobalMemoryStatusEx"
        | "GetSystemDefaultLangID" | "GetUserDefaultLangID" | "GetLargePageMinimum" | "InitializeSListHead" | "InitializeCriticalSection"
        | "InitializeCriticalSectionAndSpinCount" | "InitializeCriticalSectionEx" | "EnterCriticalSection" | "LeaveCriticalSection" | "DeleteCriticalSection"
        | "CreateEventW" | "SetEvent" | "WaitForSingleObject" | "WaitForMultipleObjects" | "CreateThread"
        | "ResumeThread" | "GetExitCodeThread" | "ExitThread" | "FreeLibraryAndExitThread" | "CreateToolhelp32Snapshot"
        | "Process32FirstW" | "Process32NextW" | "TlsAlloc" | "FlsAlloc" | "TlsGetValue"
        | "FlsGetValue" | "TlsSetValue" | "FlsSetValue" | "TlsFree" | "FlsFree"
        | "GetProcessHeap" | "HeapAlloc" | "HeapReAlloc" | "HeapFree" | "HeapSize"
        | "GlobalAlloc" | "GlobalFree" | "LocalFree" | "GlobalLock" | "GlobalUnlock"
        | "GlobalSize" | "VirtualAlloc" | "VirtualFree" | "VirtualProtect" | "VirtualQuery"
        | "CreateFileMappingW" | "MapViewOfFile" | "UnmapViewOfFile" | "FindResourceW" | "FindResourceExW"
        | "FindResourceA" | "FindResourceExA" | "LoadResource" | "LockResource" | "SizeofResource"
        | "QueryPerformanceCounter" | "GetTickCount" | "GetTickCount64" | "GetSystemTimeAsFileTime" | "FileTimeToLocalFileTime"
        | "FileTimeToSystemTime" | "FileTimeToDosDateTime" | "CompareFileTime" | "lstrlenW" | "lstrlenA"
        | "lstrcpynW" | "lstrcmpiW" | "SetErrorMode" | "GetVersionExW" | "GetVersionExA"
        | "wsprintfW" | "lstrcpyW" | "lstrcatW" | "CharUpperW" | "GetACP"
        | "GetOEMCP" | "GetConsoleOutputCP" | "IsValidCodePage" | "GetCPInfo" | "MultiByteToWideChar"
        | "WideCharToMultiByte" | "LCMapStringW" | "GetStringTypeW" | "FormatMessageW" | "CreateFileW"
        | "ReadFile" | "WriteFile" | "WriteConsoleW" | "SetFilePointer" | "SetFilePointerEx"
        | "GetFileSize" | "GetFileInformationByHandle" | "SetEndOfFile" | "CloseHandle" | "FindClose"
        | "FindCloseChangeNotification" | "FlushFileBuffers" | "SetFileTime" | "SetFileAttributesW" | "GetFileType"
        | "GetStdHandle" | "SetStdHandle" | "GetConsoleMode" | "GetFileAttributesW" | "CreateDirectoryW"
        | "RemoveDirectoryW" | "DeleteFileW" | "MoveFileW" | "MoveFileExW" | "MoveFileWithProgressW"
        | "CopyFileExW" | "CreateHardLinkW" | "FindFirstFileW" | "FindFirstFileA" | "FindFirstFileExW"
        | "FindFirstFileExA" | "FindNextFileW" | "FindNextFileA" | "FindFirstStreamW" | "FindNextStreamW"
        | "FindFirstChangeNotificationW" | "FindNextChangeNotification" | "GetSystemDirectoryW" | "GetWindowsDirectoryW" | "GetTempPathW"
        | "GetTempFileNameW" | "GetCurrentDirectoryW" | "GetLogicalDriveStringsW" | "GetDriveTypeW" | "GetDiskFreeSpaceW"
        | "GetDiskFreeSpaceExW" | "GetVolumeInformationW" | "GetCompressedFileSizeW" | "DeviceIoControl" | "CreateProcessW"
        | "CreateProcessA" | "GetExitCodeProcess" | "SHGetFolderPathW" | "SHGetSpecialFolderPathW" | "SHGetSpecialFolderLocation"
        | "SHGetDesktopFolder" | "SHBrowseForFolderW" | "SHGetPathFromIDListW" | "SHGetPathFromIDListEx" | "SHGetFileInfoW"
        | "SHChangeNotify" | "SHFileOperationW" | "ShellExecuteW" | "ShellExecuteA" | "ShellExecuteExW"
        | "ShellExecuteExA" | "ExtractIconExW" | "CoInitialize" | "OleInitialize" | "CoUninitialize"
        | "OleUninitialize" | "CoTaskMemAlloc" | "CoTaskMemFree" | "ReleaseStgMedium" | "RegisterDragDrop"
        | "RevokeDragDrop" | "DoDragDrop" | "CoCreateInstance" | "RegOpenKeyExW" | "RegOpenKeyW"
        | "RegOpenKeyExA" | "RegOpenKeyA" | "RegCreateKeyExW" | "RegCreateKeyW" | "RegCreateKeyExA"
        | "RegCreateKeyA" | "RegSetValueExW" | "RegSetValueExA" | "RegSetValueW" | "RegSetValueA"
        | "RegQueryValueExW" | "RegQueryValueExA" | "RegQueryValueW" | "RegQueryValueA" | "RegDeleteValueW"
        | "RegDeleteValueA" | "RegDeleteKeyW" | "RegDeleteKeyA" | "RegDeleteKeyExW" | "RegDeleteKeyExA"
        | "RegEnumKeyExW" | "RegEnumKeyExA" | "RegEnumKeyW" | "RegEnumKeyA" | "RegEnumValueW"
        | "RegEnumValueA" | "RegQueryInfoKeyW" | "RegQueryInfoKeyA" | "RegCloseKey" | "GetUserNameW"
        | "OpenProcessToken" | "LookupPrivilegeValueW" | "AdjustTokenPrivileges" | "LookupAccountNameW" | "GetFileSecurityW"
        | "SetFileSecurityW" | "LsaOpenPolicy" | "LsaClose" | "LsaAddAccountRights" | "InitCommonControlsEx"
        | "#17" | "ImageList_Create" | "ImageList_Destroy" | "ImageList_AddMasked" | "ImageList_ReplaceIcon"
        | "ImageList_GetImageCount" | "CreateStatusWindowW" | "CreateToolbarEx" | "PropertySheetW" | "GetOpenFileNameW"
        | "GetSaveFileNameW" | "CommDlgExtendedError" | "RegisterClassW" | "RegisterClassExW" | "RegisterClassA"
        | "RegisterClassExA" | "GetClassInfoW" | "GetClassInfoA" | "GetClassInfoExW" | "GetClassInfoExA"
        | "CreateWindowExW" | "CreateWindowExA" | "DefWindowProcW" | "DefWindowProcA" | "DefDlgProcW"
        | "DefDlgProcA" | "CallWindowProcW" | "CallWindowProcA" | "CreateDialogParamW" | "CreateDialogParamA"
        | "DialogBoxParamW" | "DialogBoxParamA" | "EndDialog" | "DestroyWindow" | "GetDlgItem"
        | "SetDlgItemTextW" | "GetDlgItemTextW" | "CheckDlgButton" | "IsDlgButtonChecked" | "CheckRadioButton"
        | "SendDlgItemMessageW" | "SetWindowTextW" | "GetWindowTextW" | "GetWindowTextLengthW" | "EnableWindow"
        | "IsWindowEnabled" | "ShowWindow" | "IsZoomed" | "UpdateWindow" | "InvalidateRect"
        | "MoveWindow" | "GetWindowRect" | "GetClientRect" | "ClientToScreen" | "ScreenToClient"
        | "GetParent" | "GetWindowLongPtrW" | "GetWindowLongPtrA" | "GetWindowLongW" | "GetWindowLongA"
        | "SetWindowLongPtrW" | "SetWindowLongPtrA" | "SetWindowLongW" | "SetWindowLongA" | "GetWindowPlacement"
        | "SetWindowPlacement" | "GetDialogBaseUnits" | "MapDialogRect" | "SetFocus" | "GetFocus"
        | "SetCapture" | "GetCapture" | "ReleaseCapture" | "GetKeyState" | "MapVirtualKeyW"
        | "GetCursorPos" | "WindowFromPoint" | "ChildWindowFromPointEx" | "MonitorFromWindow" | "GetMonitorInfoA"
        | "GetMonitorInfoW" | "SystemParametersInfoW" | "SendMessageW" | "PostMessageW" | "PostQuitMessage"
        | "GetMessageW" | "PeekMessageW" | "IsDialogMessageW" | "TranslateMessage" | "TranslateAcceleratorW"
        | "DispatchMessageW" | "DispatchMessageA" | "MessageBoxW" | "MessageBoxIndirectW" | "MessageBoxIndirectA"
        | "MessageBoxA" | "LoadStringW" | "LoadStringA" | "LoadMenuW" | "LoadMenuA"
        | "CreateMenu" | "CreatePopupMenu" | "DestroyMenu" | "SetMenu" | "GetMenu"
        | "DrawMenuBar" | "GetSubMenu" | "GetMenuItemCount" | "AppendMenuW" | "InsertMenuItemW"
        | "InsertMenuItemA" | "GetMenuItemInfoW" | "GetMenuItemInfoA" | "SetMenuItemInfoW" | "SetMenuItemInfoA"
        | "RemoveMenu" | "EnableMenuItem" | "CheckMenuItem" | "CheckMenuRadioItem" | "TrackPopupMenuEx"
        | "LoadAcceleratorsW" | "LoadIconW" | "LoadCursorW" | "SetCursor" | "DestroyIcon"
        | "LoadImageW" | "LoadBitmapW" | "SetTimer" | "KillTimer" | "OpenClipboard"
        | "CloseClipboard" | "EmptyClipboard" | "SetClipboardData" | "GetClipboardData" | "RegisterClipboardFormatW"
        | "ExitWindowsEx" | "GetDC" | "ReleaseDC" | "BeginPaint" | "EndPaint"
        | "GetSystemMetrics" | "GetSysColor" | "GetSysColorBrush" | "FillRect" | "FrameRect" | "InvertRect"
        | "DrawEdge" | "DrawTextW" | "GetStockObject" | "CreateSolidBrush" | "CreatePen"
        | "CreateFontW" | "CreateFontIndirectW" | "CreateRectRgn" | "CreateCompatibleDC" | "DeleteDC"
        | "SelectObject" | "DeleteObject" | "SaveDC" | "RestoreDC" | "CreateCompatibleBitmap"
        | "CreateBitmap" | "CreateDIBSection" | "SetDIBits" | "StretchDIBits" | "BitBlt"
        | "StretchBlt" | "PatBlt" | "Rectangle" | "Ellipse" | "MoveToEx"
        | "LineTo" | "SetPixel" | "SetPixelV" | "GetPixel" | "SetTextColor"
        | "GetTextColor" | "SetBkColor" | "GetBkColor" | "SetBkMode" | "GetBkMode"
        | "TextOutW" | "ExtTextOutW" | "GetTextExtentPoint32W" | "GetTextMetricsW" | "GetDeviceCaps"
        | "GetObjectW" | "SetViewportOrgEx" | "SetMapMode" | "#2" | "#4"
        | "#6" | "#7" | "#149" | "#9" | "#10"
        | "__set_app_type" | "__setusermatherr" | "_controlfp" | "_setmbcp" | "_XcptFilter"
        | "__p__fmode" | "__p__commode" | "__p___initenv" | "__p__acmdln" | "__p__wcmdln"
        | "__p___argc" | "__p___argv" | "__p___wargv" | "_adjust_fdiv" | "__getmainargs"
        | "__wgetmainargs" | "_initterm" | "_initterm_e" | "_onexit" | "__dllonexit"
        | "exit" | "_exit" | "_cexit" | "_c_exit" | "malloc"
        | "calloc" | "realloc" | "free" | "memset" | "memcpy"
        | "memmove" | "strlen" | "wcslen" | "_wcsicmp" | "strcmp"
        | "wcscmp" | "memcmp" | "CreateFileA" | "DeleteFileA" | "GetFileAttributesA"
        | "GetFileAttributesExW" | "GetFileAttributesExA" | "SetFileAttributesA" | "CreateDirectoryA" | "RemoveDirectoryA"
        | "MoveFileA" | "MoveFileExA" | "MoveFileWithProgressA" | "CopyFileW" | "CopyFileA"
        | "CopyFileExA" | "GetFileSizeEx" | "GetFullPathNameW" | "GetFullPathNameA" | "GetShortPathNameW"
        | "GetLongPathNameW" | "GetShortPathNameA" | "GetLongPathNameA" | "SearchPathW" | "SearchPathA"
        | "GetTempPathA" | "GetTempFileNameA" | "GetCurrentDirectoryA" | "SetCurrentDirectoryW" | "SetCurrentDirectoryA"
        | "GetSystemDirectoryA" | "GetWindowsDirectoryA" | "GetEnvironmentVariableA" | "SetEnvironmentVariableA" | "GetLogicalDriveStringsA"
        | "GetDriveTypeA" | "GetDiskFreeSpaceA" | "GetDiskFreeSpaceExA" | "GetVolumeInformationA" | "GetPrivateProfileStringW"
        | "GetPrivateProfileStringA" | "WritePrivateProfileStringW" | "WritePrivateProfileStringA" | "GetPrivateProfileIntW" | "GetPrivateProfileIntA"
        | "lstrcpynA" | "lstrcpyA" | "lstrcatA" | "lstrcmpA" | "lstrcmpiA"
        | "lstrcmpW" | "wvsprintfW" | "wsprintfA" | "wvsprintfA" | "CharUpperA"
        | "CharLowerW" | "CharLowerA" | "CharNextA" | "CharPrevA" | "InterlockedIncrement"
        | "InterlockedDecrement" | "InterlockedExchange" | "InterlockedCompareExchange" | "GlobalMemoryStatus" | "QueryPerformanceFrequency"
        | "GetSystemTime" | "GetLocalTime" | "SystemTimeToFileTime" | "IsWow64Process" | "SetDllDirectoryW"
        | "SetDllDirectoryA" | "SetDefaultDllDirectories" | "AddDllDirectory" | "GetNativeSystemInfo" | "RtlGetVersion"
        | "RtlNtStatusToDosError" | "IsUserAnAdmin" | "AllocateAndInitializeSid" | "CheckTokenMembership" | "FreeSid"
        | "GetFileVersionInfoSizeW" | "GetFileVersionInfoSizeA" | "GetFileVersionInfoW" | "GetFileVersionInfoA" | "VerQueryValueW"
        | "VerQueryValueA" | "SHGetFolderPathA" | "SHGetSpecialFolderPathA" | "SHGetKnownFolderPath" | "PathFindFileNameW"
        | "PathFindFileNameA" | "PathRemoveFileSpecW" | "PathRemoveFileSpecA" | "PathFileExistsW" | "PathFileExistsA"
        | "PathAddBackslashW" | "PathAddBackslashA" | "PathAppendW" | "PathAppendA" | "SetPropW"
        | "SetPropA" | "GetPropW" | "GetPropA" | "RemovePropW" | "RemovePropA"
        | "SetWindowPos" | "GetWindow" | "EnumWindows" | "EnumChildWindows" | "FindWindowW"
        | "FindWindowA" | "FindWindowExW" | "FindWindowExA" | "GetClassNameW" | "GetClassNameA"
        | "IsWindow" | "IsWindowVisible" | "IsWindowUnicode" | "IsIconic" | "GetDlgCtrlID"
        | "GetActiveWindow" | "GetForegroundWindow" | "GetDesktopWindow" | "LoadIconA" | "LoadCursorA"
        | "LoadBitmapA" | "LoadImageA" | "LoadAcceleratorsA" | "SendMessageA" | "PostMessageA"
        | "SendDlgItemMessageA" | "SetWindowTextA" | "GetWindowTextA" | "GetWindowTextLengthA" | "SetDlgItemTextA"
        | "GetDlgItemTextA" | "CreateDialogIndirectParamW" | "CreateDialogIndirectParamA" | "DialogBoxIndirectParamW" | "DialogBoxIndirectParamA"
        | "SendMessageTimeoutW" | "SendMessageTimeoutA" | "RegisterWindowMessageW" | "RegisterWindowMessageA" | "DrawTextA"
        | "TextOutA" | "GetTextExtentPoint32A" | "GetTextExtentPointA" | "GetTextExtentPointW" | "GetTextMetricsA"
        | "CreateFontA" | "CreateFontIndirectA" | "GetObjectA" | "Polygon" | "Polyline"
        | "RoundRect" | "DrawFocusRect" | "DrawIcon" | "DrawIconEx" | "InitCommonControls"
        | "_beginthreadex" | "_beginthread" | "_endthread" | "_endthreadex" | "strcpy"
        | "strcat" | "wcscpy" | "wcscat" | "strncpy" | "wcsncpy"
        | "strchr" | "strrchr" | "wcschr" | "wcsrchr" | "strstr"
        | "wcsstr" | "_stricmp" | "stricmp" | "wcsicmp" | "_strdup"
        | "_wcsdup" | "atoi" | "atol" | "_wtoi" | "_wtol"
        | "_errno" | "abort" | "_purecall" | "__C_specific_handler"
    )
}

fn stdcall_argc(name: &str) -> usize {
    match name {
        "wsprintfW" | "wsprintfA" | "_snprintf" | "_snwprintf" | "sprintf"
        | "printf" | "sscanf" | "malloc" | "calloc" | "realloc"
        | "free" | "memset" | "memcpy" | "memmove" | "memcmp"
        | "strlen" | "wcslen" | "_wcsicmp" | "strcmp" | "wcscmp"
        | "strcpy" | "strcat" | "wcscpy" | "wcscat" | "strncpy"
        | "wcsncpy" | "strchr" | "strrchr" | "wcschr" | "wcsrchr"
        | "strstr" | "wcsstr" | "_stricmp" | "stricmp" | "wcsicmp"
        | "_strdup" | "_wcsdup" | "atoi" | "atol" | "_wtoi"
        | "_wtol" | "_errno" | "abort" | "_purecall" | "__set_app_type"
        | "__setusermatherr" | "_controlfp" | "_setmbcp" | "_XcptFilter" | "__p__fmode"
        | "__p__commode" | "__p___initenv" | "__p__acmdln" | "__p__wcmdln" | "__p___argc"
        | "__p___argv" | "__p___wargv" | "_adjust_fdiv" | "__getmainargs" | "__wgetmainargs"
        | "_initterm" | "_initterm_e" | "_onexit" | "__dllonexit" | "exit"
        | "_exit" | "_cexit" | "_c_exit" | "_beginthreadex" | "_beginthread"
        | "_endthread" | "_endthreadex" | "__C_specific_handler" | "GetCommandLineW" | "GetCommandLineA"
        | "GetEnvironmentStringsW" | "GetLastError" | "GetCurrentProcess" | "GetCurrentThread" | "GetCurrentProcessId"
        | "GetCurrentThreadId" | "GetTickCount" | "GetTickCount64" | "GetProcessHeap" | "GetVersion"
        | "InitCommonControls" | "GetActiveWindow" | "GetFocus" | "GetCapture" | "ReleaseCapture"
        | "GetDoubleClickTime" | "GetDesktopWindow" | "GetForegroundWindow" | "CoUninitialize" | "OleUninitialize"
        | "GetACP" | "GetOEMCP" | "GetConsoleCP" | "GetConsoleOutputCP" | "GetMessagePos"
        | "TlsAlloc" | "IsDebuggerPresent" | "CreateMenu" | "CreatePopupMenu" | "GetSystemDefaultLangID"
        | "GetUserDefaultLangID" | "GetLargePageMinimum" | "CommDlgExtendedError" | "GetDialogBaseUnits" | "CloseClipboard"
        | "EmptyClipboard" | "IsUserAnAdmin" => 0,
        "ExitProcess" | "FreeEnvironmentStringsW" | "FreeLibrary" | "LoadLibraryW" | "LoadLibraryA"
        | "GetModuleHandleW" | "GetModuleHandleA" | "SetLastError" | "CloseHandle" | "DeleteFileW"
        | "DeleteFileA" | "GetFileAttributesW" | "GetFileAttributesA" | "RemoveDirectoryW" | "RemoveDirectoryA"
        | "SetCurrentDirectoryW" | "SetCurrentDirectoryA" | "Sleep" | "EncodePointer" | "DecodePointer"
        | "GetSystemInfo" | "GetNativeSystemInfo" | "GlobalMemoryStatusEx" | "GlobalMemoryStatus" | "GlobalSize"
        | "GlobalLock" | "GlobalUnlock" | "GlobalFree" | "LocalFree" | "LocalSize"
        | "LocalLock" | "LocalUnlock" | "GetStdHandle" | "TlsFree" | "TlsGetValue"
        | "FlsAlloc" | "FlsFree" | "FlsGetValue" | "RegisterClassW" | "RegisterClassExW"
        | "RegisterClassA" | "RegisterClassExA" | "DestroyWindow" | "UpdateWindow" | "DestroyMenu"
        | "DrawMenuBar" | "GetMenu" | "GetMenuItemCount" | "GetParent" | "GetWindowTextLengthW"
        | "GetWindowTextLengthA" | "IsWindow" | "IsWindowVisible" | "IsWindowEnabled" | "IsIconic"
        | "IsZoomed" | "IsWindowUnicode" | "SetFocus" | "SetCapture" | "SetForegroundWindow"
        | "PostQuitMessage" | "TranslateMessage" | "DispatchMessageW" | "DispatchMessageA" | "InitCommonControlsEx"
        | "#17" | "CoInitialize" | "OleInitialize" | "DeleteObject" | "DeleteDC"
        | "CreateCompatibleDC" | "GetStockObject" | "CreateSolidBrush" | "CreateFontIndirectW" | "CreateFontIndirectA"
        | "GetSysColor" | "GetSysColorBrush" | "GetSystemMetrics" | "GetVersionExW" | "GetVersionExA"
        | "RtlGetVersion" | "RtlNtStatusToDosError" | "SysFreeString" | "#6" | "SysStringLen"
        | "#7" | "#149" | "VariantClear" | "#9" | "VariantInit"
        | "FindClose" | "FindCloseChangeNotification" | "FindNextChangeNotification" | "SetEndOfFile" | "FlushFileBuffers"
        | "GetStartupInfoW" | "GetStartupInfoA" | "IsProcessorFeaturePresent" | "OutputDebugStringW" | "OutputDebugStringA"
        | "EnterCriticalSection" | "LeaveCriticalSection" | "InitializeCriticalSection" | "DeleteCriticalSection" | "InitializeSListHead"
        | "RegCloseKey" | "GetDC" | "lstrlenW" | "lstrlenA" | "GetFileType"
        | "CharUpperW" | "CharUpperA" | "CharLowerW" | "CharLowerA" | "CharNextW"
        | "CharNextA" | "GetOpenFileNameW" | "GetSaveFileNameW" | "GetOpenFileNameA" | "GetSaveFileNameA"
        | "SHBrowseForFolderW" | "LockResource" | "GetKeyState" | "GetAsyncKeyState" | "GetCursorPos"
        | "GetKeyboardState" | "MessageBoxIndirectW" | "MessageBoxIndirectA" | "ShellExecuteExW" | "ShellExecuteExA"
        | "SetUnhandledExceptionFilter" | "UnhandledExceptionFilter" | "SetErrorMode" | "InterlockedIncrement" | "InterlockedDecrement"
        | "QueryPerformanceCounter" | "QueryPerformanceFrequency" | "GetSystemTimeAsFileTime" | "GetSystemTime" | "GetLocalTime"
        | "SetEvent" | "ResetEvent" | "UnmapViewOfFile" | "IsValidCodePage" | "GetTimeZoneInformation"
        | "RegisterWindowMessageW" | "RegisterWindowMessageA" | "ExitThread" | "ResumeThread" | "SetDllDirectoryW"
        | "SetDllDirectoryA" | "SetDefaultDllDirectories" | "AddDllDirectory" | "CoTaskMemAlloc" | "CoTaskMemFree"
        | "ReleaseStgMedium" | "RevokeDragDrop" | "SHGetDesktopFolder" | "SHFileOperationW" | "OpenClipboard"
        | "GetClipboardData" | "RegisterClipboardFormatW" | "SaveDC" | "GetTextColor" | "GetBkColor"
        | "GetBkMode" | "SetCursor" | "DestroyIcon" | "GetDlgCtrlID" | "CreatePatternBrush"
        | "ImageList_Destroy" | "ImageList_GetImageCount" | "PathFindFileNameW" | "PathFindFileNameA" | "PathRemoveFileSpecW"
        | "PathRemoveFileSpecA" | "PathFileExistsW" | "PathFileExistsA" | "PathAddBackslashW" | "PathAddBackslashA"
        | "FreeSid" | "GetDriveTypeW" | "GetDriveTypeA" | "PropertySheetW" | "SysAllocString"
        | "#2" | "LsaClose" => 1,
        "GetConsoleMode" | "RtlPcToFileHeader" | "TerminateProcess" | "GetProcAddress" | "HeapDestroy"
        | "GlobalAlloc" | "LocalAlloc" | "CreateDirectoryW" | "CreateDirectoryA" | "MoveFileW"
        | "MoveFileA" | "SetFileAttributesW" | "SetFileAttributesA" | "GetCurrentDirectoryW" | "GetCurrentDirectoryA"
        | "GetTempPathW" | "GetTempPathA" | "FindFirstFileW" | "FindFirstFileA" | "FindNextFileW"
        | "FindNextFileA" | "GetFileSize" | "GetFileSizeEx" | "GetFileInformationByHandle" | "GetCompressedFileSizeW"
        | "GetWindowsDirectoryW" | "GetWindowsDirectoryA" | "GetSystemDirectoryW" | "GetSystemDirectoryA" | "SetPriorityClass"
        | "ShowWindow" | "EnableWindow" | "SetWindowTextW" | "SetWindowTextA" | "SetMenu"
        | "CharPrevW" | "CharPrevA" | "GetSubMenu" | "GetDlgItem" | "EndDialog"
        | "IsDlgButtonChecked" | "LoadCursorW" | "LoadCursorA" | "LoadIconW" | "LoadIconA"
        | "LoadMenuW" | "LoadMenuA" | "LoadBitmapW" | "LoadBitmapA" | "LoadAcceleratorsW"
        | "LoadAcceleratorsA" | "GetWindowLongW" | "GetWindowLongA" | "GetWindowLongPtrW" | "GetWindowLongPtrA"
        | "ReleaseDC" | "BeginPaint" | "EndPaint" | "SelectObject" | "SetTextColor"
        | "SetBkColor" | "SetBkMode" | "SetMapMode" | "RestoreDC" | "GetDeviceCaps"
        | "DrawFocusRect" | "DrawIcon" | "KillTimer" | "CoInitializeEx" | "VariantCopy"
        | "#10" | "SetEnvironmentVariableW" | "SetEnvironmentVariableA" | "TlsSetValue" | "FlsSetValue"
        | "lstrcpyW" | "lstrcatW" | "lstrcmpW" | "lstrcmpiW" | "lstrcpyA"
        | "lstrcatA" | "lstrcmpA" | "lstrcmpiA" | "GetMenuItemID" | "GetTextMetricsW"
        | "GetTextMetricsA" | "SHGetPathFromIDListW" | "GetClientRect" | "GetWindowRect" | "ScreenToClient"
        | "ClientToScreen" | "GetWindowPlacement" | "SetWindowPlacement" | "MapDialogRect" | "GetWindow"
        | "EnumWindows" | "WindowFromPoint" | "MonitorFromWindow" | "GetMonitorInfoW" | "GetMonitorInfoA"
        | "MapVirtualKeyW" | "SysAllocStringLen" | "#4" | "GetUserNameW" | "GetComputerNameW"
        | "LoadResource" | "SizeofResource" | "WaitForSingleObject" | "GetExitCodeProcess" | "GetExitCodeThread"
        | "InitializeCriticalSectionAndSpinCount" | "FreeLibraryAndExitThread" | "RegDeleteKeyW" | "RegDeleteKeyA" | "RegDeleteValueW"
        | "RegDeleteValueA" | "UnregisterClassW" | "UnregisterClassA" | "SetStdHandle" | "GetCPInfo"
        | "InterlockedExchange" | "FileTimeToLocalFileTime" | "FileTimeToSystemTime" | "SystemTimeToFileTime" | "CompareFileTime"
        | "IsValidLocale" | "IsDialogMessageW" | "ExitWindowsEx" | "IsWow64Process" | "GetLogicalDriveStringsW"
        | "GetLogicalDriveStringsA" | "FindFirstStreamW" | "FindNextStreamW" | "GetFileVersionInfoSizeW" | "GetFileVersionInfoSizeA"
        | "PathAppendW" | "PathAppendA" | "GetPropW" | "GetPropA" | "RemovePropW"
        | "RemovePropA" | "SetClipboardData" | "InvertRect" | "CreateToolhelp32Snapshot" | "Process32FirstW"
        | "Process32NextW" | "RegisterDragDrop" | "ImageList_AddMasked" | "FindWindowW" | "FindWindowA" => 2,
        "RtlLookupFunctionEntry" | "MulDiv" | "OpenProcess" | "GetModuleHandleExW" | "GetModuleHandleExA"
        | "GetModuleFileNameW" | "GetModuleFileNameA" | "LoadLibraryExW" | "LoadLibraryExA" | "HeapCreate"
        | "HeapAlloc" | "HeapFree" | "HeapSize" | "GlobalReAlloc" | "LocalReAlloc"
        | "VirtualFree" | "VirtualQuery" | "CopyFileW" | "CopyFileA" | "GetFileAttributesExW"
        | "GetFileAttributesExA" | "GetEnvironmentVariableW" | "GetEnvironmentVariableA" | "ExpandEnvironmentStringsW" | "ExpandEnvironmentStringsA"
        | "GetWindowTextW" | "GetWindowTextA" | "SetWindowLongW" | "SetWindowLongA" | "SetWindowLongPtrW"
        | "SetWindowLongPtrA" | "SetDlgItemTextW" | "SetDlgItemTextA" | "CheckDlgButton" | "CheckMenuItem"
        | "EnableMenuItem" | "RemoveMenu" | "DeleteMenu" | "GetMenuState" | "GetUpdateRect"
        | "InvalidateRect" | "FillRect" | "FrameRect" | "CreatePen" | "GetObjectW"
        | "GetObjectA" | "GetPixel" | "Polygon" | "Polyline" | "GetClassInfoW"
        | "GetClassInfoA" | "GetClassInfoExW" | "GetClassInfoExA" | "GetClassNameW" | "GetClassNameA"
        | "GetClassLongW" | "SetClassLongW" | "OpenEventW" | "CreateMutexW" | "RegOpenKeyW"
        | "RegOpenKeyA" | "RegCreateKeyW" | "RegCreateKeyA" | "FindResourceW" | "FindResourceA"
        | "GetScrollInfo" | "GetScrollPos" | "GetScrollRange" | "InitializeCriticalSectionEx" | "InterlockedCompareExchange"
        | "FlushInstructionCache" | "lstrcpynW" | "lstrcpynA" | "ImageList_Add" | "ImageList_ReplaceIcon"
        | "SetTextAlign" | "LineTo" | "OpenProcessToken" | "LookupPrivilegeValueW" | "MoveFileExW"
        | "MoveFileExA" | "CreateHardLinkW" | "EnumChildWindows" | "SetPropW" | "SetPropA"
        | "FileTimeToDosDateTime" | "SHGetSpecialFolderLocation" | "wvsprintfW" | "wvsprintfA" | "CheckTokenMembership"
        | "CreateCompatibleBitmap" | "TranslateAcceleratorW" | "GetShortPathNameW" | "GetShortPathNameA" | "GetLongPathNameW"
        | "GetLongPathNameA" | "SetFileTime" | "ChildWindowFromPointEx" | "FindFirstChangeNotificationW" => 3,
        "RaiseException" | "VerifyVersionInfoW" | "VerifyVersionInfoA" | "FindWindowExW" | "FindWindowExA"
        | "DoDragDrop" | "RegQueryValueW" | "RegQueryValueA" | "RegSetValueW" | "RegSetValueA"
        | "RegEnumKeyW" | "RegEnumKeyA" | "VirtualAlloc" | "VirtualProtect" | "HeapReAlloc"
        | "MessageBoxW" | "MessageBoxA" | "DefWindowProcW" | "DefWindowProcA" | "DefDlgProcW"
        | "DefDlgProcA" | "SendMessageW" | "PostMessageW" | "SendMessageA" | "PostMessageA"
        | "PostThreadMessageW" | "GetMessageW" | "GetMessageA" | "GetDlgItemTextW" | "GetDlgItemTextA"
        | "CheckRadioButton" | "AppendMenuW" | "GetMenuItemInfoW" | "GetMenuItemInfoA" | "SetMenuItemInfoW"
        | "SetMenuItemInfoA" | "InsertMenuItemW" | "InsertMenuItemA" | "DrawEdge" | "DrawFrameControl"
        | "MoveToEx" | "SetPixel" | "SetPixelV" | "GetTextExtentPoint32W" | "GetTextExtentPoint32A"
        | "GetTextExtentPointW" | "GetTextExtentPointA" | "RedrawWindow" | "SetScrollInfo" | "SetScrollPos"
        | "SetScrollRange" | "SetTimer" | "LoadStringW" | "LoadStringA" | "DragQueryFileW"
        | "SHGetSpecialFolderPathW" | "SHGetSpecialFolderPathA" | "SHGetKnownFolderPath" | "GetFullPathNameW" | "GetFullPathNameA"
        | "GetTempFileNameW" | "GetTempFileNameA" | "WritePrivateProfileStringW" | "WritePrivateProfileStringA" | "GetPrivateProfileIntW"
        | "GetPrivateProfileIntA" | "SetFilePointer" | "GetFileTime" | "CreateEventW" | "CreateSemaphoreW"
        | "WaitForMultipleObjects" | "GetDiskFreeSpaceExW" | "GetDiskFreeSpaceExA" | "GetLocaleInfoW" | "FindResourceExW"
        | "FindResourceExA" | "AdjustWindowRectEx" | "RegDeleteKeyExW" | "RegDeleteKeyExA" | "GetStringTypeW"
        | "VerSetConditionMask" | "InitOnceExecuteOnce" | "SystemParametersInfoW" | "SHChangeNotify" | "CreateRectRgn"
        | "SetViewportOrgEx" | "CreateStatusWindowW" | "GetFileVersionInfoW" | "GetFileVersionInfoA" | "VerQueryValueW"
        | "VerQueryValueA" | "LsaOpenPolicy" | "LsaAddAccountRights" => 4,
        "SHGetPathFromIDListEx" | "MoveFileWithProgressW" | "MoveFileWithProgressA" | "CreateBitmap" | "SetFilePointerEx"
        | "ReadFile" | "WriteFile" | "WriteConsoleW" | "WriteConsoleA" | "PeekMessageW"
        | "PeekMessageA" | "CallWindowProcW" | "CallWindowProcA" | "CreateDialogParamW" | "CreateDialogParamA"
        | "DialogBoxParamW" | "DialogBoxParamA" | "DialogBoxIndirectParamW" | "DialogBoxIndirectParamA" | "CreateDialogIndirectParamW"
        | "CreateDialogIndirectParamA" | "SendDlgItemMessageW" | "SendDlgItemMessageA" | "CheckMenuRadioItem" | "InsertMenuW"
        | "ModifyMenuW" | "GetMenuStringW" | "DrawTextW" | "DrawTextA" | "TextOutW"
        | "TextOutA" | "Rectangle" | "Ellipse" | "ScrollWindow" | "SHGetFolderPathW"
        | "SHGetFolderPathA" | "SHGetFileInfoW" | "RegOpenKeyExW" | "RegOpenKeyExA" | "MapViewOfFile"
        | "CoCreateInstance" | "GetDiskFreeSpaceW" | "GetDiskFreeSpaceA" | "ImageList_Create" | "ExtractIconExW"
        | "GetFileSecurityW" | "SetFileSecurityW" | "LookupAccountNameW" => 5,
        "RtlUnwindEx" | "ShellExecuteW" | "ShellExecuteA" | "MoveWindow" | "LoadImageW"
        | "LoadImageA" | "RegQueryValueExW" | "RegQueryValueExA" | "RegSetValueExW" | "RegSetValueExA"
        | "CreateFileMappingW" | "CreateFileMappingA" | "CreateThread" | "CreateDIBSection" | "PatBlt"
        | "MultiByteToWideChar" | "CompareStringW" | "LCMapStringW" | "SearchPathW" | "SearchPathA"
        | "TrackPopupMenuEx" | "ImageList_Draw" | "CopyFileExW" | "CopyFileExA" | "AdjustTokenPrivileges"
        | "FindFirstFileExW" | "FindFirstFileExA" | "GetPrivateProfileStringW" | "GetPrivateProfileStringA" => 6,
        "CreateFileW" | "CreateFileA" | "SetWindowPos" | "FormatMessageW" | "TrackPopupMenu"
        | "RoundRect" | "GetDIBits" | "SetDIBits" | "DuplicateHandle" | "SendMessageTimeoutW"
        | "SendMessageTimeoutA" => 7,
        "WideCharToMultiByte" | "ExtTextOutW" | "DeviceIoControl" | "GetVolumeInformationW" | "GetVolumeInformationA"
        | "RegEnumKeyExW" | "RegEnumKeyExA" | "RegEnumValueW" | "RegEnumValueA" | "ScrollWindowEx" => 8,
        "BitBlt" | "RegCreateKeyExW" | "RegCreateKeyExA" | "DrawIconEx" => 9,
        "CreateProcessW" | "CreateProcessA" => 10,
        "AllocateAndInitializeSid" | "StretchBlt" => 11,
        "CreateWindowExW" | "CreateWindowExA" | "RegQueryInfoKeyW" | "RegQueryInfoKeyA" => 12,
        "StretchDIBits" | "CreateToolbarEx" => 13,
        "CreateFontW" | "CreateFontA" => 14,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wildcard_match() {
        assert!(Machine::wildcard_match("*.exe", "setup.exe"));
        assert!(Machine::wildcard_match("foo.???", "foo.txt"));
        assert!(!Machine::wildcard_match("foo.??", "foo.txt"));
        assert!(Machine::wildcard_match("*", "anything"));
    }

    #[test]
    fn test_split_cmd_line() {
        let (exe, args) = Machine::split_cmd_line("\"C:\\Program Files\\app.exe\" /S /D=C:\\Out");
        assert_eq!(exe, "C:\\Program Files\\app.exe");
        assert_eq!(args, "/S /D=C:\\Out");
        let (exe2, args2) = Machine::split_cmd_line("installer.exe --auto");
        assert_eq!(exe2, "installer.exe");
        assert_eq!(args2, "--auto");
    }

    #[test]
    fn test_known_api_and_stdcall_argc() {
        assert!(is_known_api("CreateProcessW"));
        assert!(is_known_api("RegQueryValueExA"));
        assert!(is_known_api("SetPropW"));
        assert_eq!(stdcall_argc("CreateWindowExW"), 12);
        assert_eq!(stdcall_argc("SetFilePointerEx"), 5);
        assert_eq!(stdcall_argc("GetWindowsDirectoryW"), 2);
        assert_eq!(stdcall_argc("SHGetSpecialFolderLocation"), 3);
        assert_eq!(stdcall_argc("wsprintfA"), 0);
        assert_eq!(stdcall_argc("malloc"), 0);
    }
}
