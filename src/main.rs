use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufRead, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, SystemTime};

const SYNC_THREADS: usize = 4;
const COPY_RETRIES: usize = 2;
const RETRY_DELAY: Duration = Duration::from_secs(1);
// SMB 1.0 timestamp granularity tolerance; avoids hashing ~2.85 GB on every launch (assumes updates change size or mtime > 2s).
const MTIME_TOLERANCE: Duration = Duration::from_secs(2);
const CRED_TYPE_GENERIC: u32 = 1;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            show_console(false);
            show_error_box(&err);
            ExitCode::FAILURE
        }
    }
}

fn show_error_box(msg: &str) {
    const MB_ICONERROR: u32 = 0x0000_0010;
    let title = to_wide("Галактика ERP");
    let text = to_wide(msg);
    unsafe {
        MessageBoxW(ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_ICONERROR);
    }
}

fn run() -> Result<(), String> {
    // Keep console hidden until the styled white progress splash is ready (or login prompt is needed).
    show_console(false);
    let reset_login = env::args().any(|a| a == "--reset-login");
    let userprofile = env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .ok_or("USERPROFILE is not set")?;

    let exe_dir = env::current_exe()
        .map_err(|e| format!("Failed to locate executable: {e}"))?
        .parent()
        .ok_or("Executable has no parent directory")?
        .to_path_buf();
    let cfg_path = exe_dir.join("galnet.cfg");
    let cfg_text = fs::read_to_string(&cfg_path)
        .map_err(|e| format!("Failed to read {}: {e}", cfg_path.display()))?;
    let (srv, instance, officen, base) = parse_launcher_vars(&cfg_text)?;
    // Local\ scopes the mutex to the current user session on single-user office PCs without cross-session ACL setup.
    // One mutex across all configs protects shared C:\Gal9_<officen> and ODBC DSN <base> during launch.
    let Some(_lock) = acquire_single_instance(r"Local\wingal") else {
        return Ok(());
    };
    let cred_target = format!("wingal:{base}");
    if reset_login {
        cred_delete(&cred_target)?;
    }

    let share = PathBuf::from(format!(r"\\{srv}\Gal{officen}"));
    let local = PathBuf::from(format!(r"C:\Gal9_{officen}"));
    let local_base = local.join(&base);
    let docs = userprofile
        .join("Documents")
        .join("Galaktika")
        .join(format!("Gal9_{officen}"))
        .join(&base);

    let odbc_server = match &instance {
        Some(inst) => format!(r"{srv}\{inst}"),
        None => srv.clone(),
    };
    let dsn = format!(r"DSN={base}|server={odbc_server}|database={base}");
    let odbcconf = system32_dir()?.join("odbcconf.exe");
    // Use GetSystemDirectoryW so neither cwd/exe_dir nor an overridden SystemRoot env var can hijack odbcconf.exe.
    // odbcconf uses a custom parser and rejects \" escaping emitted by Command::args.
    let odbc_status = Command::new(&odbcconf)
        .raw_arg(format!(r#"/a {{configdsn "SQL Server" "{dsn}"}}"#))
        .status()
        .map_err(|e| format!("Failed to run {}: {e}", odbcconf.display()))?;
    if !odbc_status.success() {
        return Err(format!(r#"Failed to configure ODBC DSN "{base}"."#));
    }

    fs::create_dir_all(&local_base)
        .map_err(|e| format!("Failed to create {}: {e}", local_base.display()))?;
    clean_tmp(&local_base);

    let _ = sync_dir(&share.join("SyncData"), &local, SYNC_THREADS, owns_console())?;

    fs::create_dir_all(&docs).map_err(|e| format!("Failed to create {}: {e}", docs.display()))?;
    clean_tmp(&docs);

    let uni_src = local.join("exe").join("uni_conf.crf");
    let uni_dst = docs.join("uni_conf.crf");
    copy_if_newer(&uni_src, &uni_dst)
        .map_err(|e| format!("Failed to update uni_conf.crf. Close Galaktika and retry. ({e})"))?;

    let (login, password) = load_or_prompt_creds(&cred_target)?;

    let atlexec = local.join("exe").join("atlexec.exe");
    let mut cmd = Command::new(&atlexec);
    cmd.arg(format!("/c:{}", cfg_path.display()))
        .current_dir(&local_base)
        // Detach stdio so GUI child does not hold caller pipes open after launcher exits.
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // galnet.cfg expands %officen%, %base%, and %srv% inside atlexec.
        .env("officen", &officen)
        .env("base", &base)
        .env("srv", &srv);
    if !login.is_empty() {
        // shortcut: /p: is visible in process command line while atlexec runs; switch to Windows Auth if server supports it.
        cmd.arg(format!("/u:{login}")).arg(format!("/p:{password}"));
    }
    cmd.spawn()
        .map_err(|e| format!("Failed to launch {}: {e}", atlexec.display()))?;

    Ok(())
}

fn load_or_prompt_creds(target: &str) -> Result<(String, String), String> {
    if let Some(pair) = cred_read(target) {
        return Ok(pair);
    }

    restore_console_for_prompt();
    let mut login = String::new();
    print!("Galaktika login (empty = ask in app): ");
    io::stdout().flush().map_err(|e| format!("stdout error: {e}"))?;
    io::stdin()
        .lock()
        .read_line(&mut login)
        .map_err(|e| format!("Failed to read login: {e}"))?;
    let login = login.trim().to_string();
    if login.is_empty() {
        return Ok((String::new(), String::new()));
    }

    let password = read_password("Galaktika password: ")?;
    print!("Save credentials in Windows Credential Manager? [Y/n]: ");
    io::stdout().flush().map_err(|e| format!("stdout error: {e}"))?;
    let mut answer = String::new();
    let _ = io::stdin().lock().read_line(&mut answer);
    let ans = answer.trim().to_ascii_lowercase();
    if ans.is_empty() || ans == "y" || ans == "yes" {
        cred_write(target, &login, &password)?;
    }
    Ok((login, password))
}

fn read_password(prompt: &str) -> Result<String, String> {
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    print!("{prompt}");
    io::stdout().flush().map_err(|e| format!("stdout error: {e}"))?;

    let mut pwd = String::new();
    unsafe {
        let handle = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode: u32 = 0;
        // GetConsoleMode returns 0 for redirected/piped stdin, so only toggle echo on a real console handle.
        let console_ok = !handle.is_null() && GetConsoleMode(handle, &mut mode) != 0;
        if console_ok && SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) == 0 {
            return Err("Failed to disable password echo in console".to_string());
        }
        let read_res = io::stdin().lock().read_line(&mut pwd);
        if console_ok {
            let _ = SetConsoleMode(handle, mode);
            println!();
        }
        read_res.map_err(|e| format!("Failed to read password: {e}"))?;
    }
    Ok(pwd.trim_end_matches(['\r', '\n']).to_string())
}

fn system32_dir() -> Result<PathBuf, String> {
    // System32 path is always well under MAX_PATH (260) on supported Windows installations.
    let mut buf = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || (len as usize) >= buf.len() {
        return Err(format!(
            "Failed to locate System32 directory ({})",
            io::Error::last_os_error()
        ));
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..len as usize])))
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn cred_read(target: &str) -> Option<(String, String)> {
    let target_w = to_wide(target);
    let mut cred_ptr: *mut CredentialW = ptr::null_mut();
    unsafe {
        // Any CredReadW failure intentionally falls back to prompting login so user is never locked out.
        if CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) == 0 || cred_ptr.is_null() {
            return None;
        }
        let cred = &*cred_ptr;
        let user = if cred.user_name.is_null() {
            String::new()
        } else {
            let mut len = 0;
            while *cred.user_name.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(cred.user_name, len))
        };
        let pass = if cred.credential_blob.is_null() || cred.credential_blob_size == 0 {
            String::new()
        } else {
            let bytes = std::slice::from_raw_parts(cred.credential_blob, cred.credential_blob_size as usize);
            String::from_utf8_lossy(bytes).into_owned()
        };
        CredFree(cred_ptr.cast());
        Some((user, pass))
    }
}

fn cred_write(target: &str, user: &str, pass: &str) -> Result<(), String> {
    const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;

    let mut target_w = to_wide(target);
    let mut user_w = to_wide(user);
    let mut pass_b = pass.as_bytes().to_vec();
    let cred = CredentialW {
        flags: 0,
        cred_type: CRED_TYPE_GENERIC,
        target_name: target_w.as_mut_ptr(),
        comment: ptr::null_mut(),
        last_written: 0,
        credential_blob_size: pass_b.len() as u32,
        credential_blob: pass_b.as_mut_ptr(),
        persist: CRED_PERSIST_LOCAL_MACHINE,
        attribute_count: 0,
        attributes: ptr::null_mut(),
        target_alias: ptr::null_mut(),
        user_name: user_w.as_mut_ptr(),
    };
    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        return Err(format!(
            "Failed to save credentials in Windows Credential Manager ({})",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn cred_delete(target: &str) -> Result<(), String> {
    const ERROR_NOT_FOUND: u32 = 1168;
    let target_w = to_wide(target);
    let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_NOT_FOUND as i32) {
            return Err(format!("Failed to delete saved credentials ({err})"));
        }
    }
    Ok(())
}

#[repr(C)]
struct CredentialW {
    flags: u32,
    cred_type: u32,
    target_name: *mut u16,
    comment: *mut u16,
    last_written: u64,
    credential_blob_size: u32,
    credential_blob: *mut u8,
    persist: u32,
    attribute_count: u32,
    attributes: *mut core::ffi::c_void,
    target_alias: *mut u16,
    user_name: *mut u16,
}

#[link(name = "advapi32")]
extern "system" {
    fn CredReadW(target: *const u16, cred_type: u32, flags: u32, credential: *mut *mut CredentialW) -> i32;
    fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
    fn CredDeleteW(target: *const u16, cred_type: u32, flags: u32) -> i32;
    fn CredFree(buffer: *mut core::ffi::c_void);
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Coord {
    x: i16,
    y: i16,
}

#[repr(C)]
#[derive(Default)]
struct SmallRect {
    left: i16,
    top: i16,
    right: i16,
    bottom: i16,
}

#[repr(C)]
#[derive(Default)]
struct ConsoleScreenBufferInfo {
    size: Coord,
    cursor_pos: Coord,
    attributes: u16,
    window: SmallRect,
    max_window_size: Coord,
}

#[repr(C)]
struct ConsoleCursorInfo {
    size: u32,
    visible: i32,
}

#[repr(C)]
#[derive(Default)]
struct ConsoleFontInfo {
    font_index: u32,
    font_size: Coord,
}

#[repr(C)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetStdHandle(n_std_handle: u32) -> *mut core::ffi::c_void;
    fn GetConsoleMode(handle: *mut core::ffi::c_void, mode: *mut u32) -> i32;
    fn SetConsoleMode(handle: *mut core::ffi::c_void, mode: u32) -> i32;
    fn SetConsoleOutputCP(code_page_id: u32) -> i32;
    fn SetConsoleTitleW(title: *const u16) -> i32;
    fn SetConsoleTextAttribute(handle: *mut core::ffi::c_void, attrs: u16) -> i32;
    fn SetConsoleCursorInfo(handle: *mut core::ffi::c_void, info: *const ConsoleCursorInfo) -> i32;
    fn SetConsoleCursorPosition(handle: *mut core::ffi::c_void, pos: Coord) -> i32;
    fn SetConsoleScreenBufferSize(handle: *mut core::ffi::c_void, size: Coord) -> i32;
    fn SetConsoleWindowInfo(handle: *mut core::ffi::c_void, absolute: i32, rect: *const SmallRect) -> i32;
    fn GetConsoleScreenBufferInfo(handle: *mut core::ffi::c_void, info: *mut ConsoleScreenBufferInfo) -> i32;
    fn GetCurrentConsoleFont(handle: *mut core::ffi::c_void, max_window: i32, info: *mut ConsoleFontInfo) -> i32;
    fn FillConsoleOutputCharacterW(handle: *mut core::ffi::c_void, ch: u16, length: u32, write_coord: Coord, written: *mut u32) -> i32;
    fn FillConsoleOutputAttribute(handle: *mut core::ffi::c_void, attr: u16, length: u32, write_coord: Coord, written: *mut u32) -> i32;
    fn GetConsoleWindow() -> *mut core::ffi::c_void;
    fn GetConsoleProcessList(process_list: *mut u32, process_count: u32) -> u32;
    fn CreateMutexW(attrs: *mut core::ffi::c_void, initial_owner: i32, name: *const u16) -> *mut core::ffi::c_void;
    fn GetLastError() -> u32;
    fn SetLastError(err: u32);
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn GetWindowLongW(hwnd: *mut core::ffi::c_void, index: i32) -> i32;
    fn SetWindowLongW(hwnd: *mut core::ffi::c_void, index: i32, new_long: i32) -> i32;
    fn GetWindowRect(hwnd: *mut core::ffi::c_void, rect: *mut Rect) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn SetWindowPos(hwnd: *mut core::ffi::c_void, insert_after: *mut core::ffi::c_void, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
    fn EnableWindow(hwnd: *mut core::ffi::c_void, enable: i32) -> i32;
    fn ShowScrollBar(hwnd: *mut core::ffi::c_void, bar: i32, show: i32) -> i32;
    fn ShowWindow(hwnd: *mut core::ffi::c_void, cmd_show: i32) -> i32;
    fn MessageBoxW(hwnd: *mut core::ffi::c_void, text: *const u16, caption: *const u16, utype: u32) -> i32;
}

const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
const GWL_STYLE: i32 = -16;
const WS_OVERLAPPEDWINDOW: i32 = 0x00CF_0000;
const WS_CHROME: i32 = 0x00FF_0000; // WS_OVERLAPPEDWINDOW | WS_VSCROLL | WS_HSCROLL
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_FRAMECHANGED: u32 = 0x0020;
const SWP_SHOWWINDOW: u32 = 0x0040;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const SB_BOTH: i32 = 3;
const ATTR_DEFAULT: u16 = 0x0007;

fn parse_launcher_vars(cfg: &str) -> Result<(String, Option<String>, String, String), String> {
    let (mut srv, mut instance, mut officen, mut base) = (None, None, None, None);
    for raw in cfg.trim_start_matches('\u{feff}').lines() {
        // Leading '!' keeps launcher variables ignored by atlexec's config parser.
        let Some(rest) = raw.trim().strip_prefix('!') else {
            continue;
        };
        let Some((k, v)) = rest.split_once('=') else {
            continue;
        };
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        let key = k.trim().to_ascii_lowercase();
        let slot = match key.as_str() {
            "srv" => &mut srv,
            "instance" => &mut instance,
            "officen" => &mut officen,
            "base" => &mut base,
            _ => continue,
        };
        // ends_with('.') catches ".", "..", "...", and Windows trailing-dot normalization (e.g. "mirs." -> "mirs").
        if (matches!(key.as_str(), "officen" | "base")
            && (val.ends_with('.') || val.contains(['/', ':'])))
            || val
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '"' | '{' | '}' | '|' | '\\'))
        {
            return Err(format!("Invalid character in !{key} in galnet.cfg"));
        }
        *slot = Some(val.to_string());
    }
    Ok((
        srv.ok_or("Missing !srv=... in galnet.cfg")?,
        instance,
        officen.ok_or("Missing !officen=... in galnet.cfg")?,
        base.ok_or("Missing !base=... in galnet.cfg")?,
    ))
}

fn clean_tmp(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            clean_tmp(&path);
        // Locked *.tmp files owned by a running ERP instance are silently skipped (matches original wingal.bat).
        } else if ft.is_file()
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
        {
            let _ = fs::remove_file(&path);
        }
    }
}

fn sync_dir(src_root: &Path, dst_root: &Path, threads: usize, show_ui: bool) -> Result<usize, String> {
    if !src_root.is_dir() {
        return Err(format!("Source directory not found: {}", src_root.display()));
    }
    fs::create_dir_all(dst_root)
        .map_err(|e| format!("Failed to create {}: {e}", dst_root.display()))?;

    let mut files = Vec::new();
    if show_ui {
        setup_progress_console();
        draw_progress(0, 0);
    }
    collect_files(src_root, dst_root, &mut files)?;

    let total = files.len();
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let copied = AtomicUsize::new(0);
    let errors: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let workers = threads.max(1).min(total.max(1));

    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let idx = next.fetch_add(1, Ordering::Relaxed);
                let Some((src, dst, src_len, src_mtime)) = files.get(idx) else {
                    break;
                };
                match copy_if_diff(src, dst, *src_len, *src_mtime) {
                    Ok(true) => {
                        copied.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(false) => {}
                    Err(e) => {
                        errors
                            .lock()
                            .unwrap()
                            .push(format!("{} -> {}: {e}", src.display(), dst.display()));
                    }
                }
                if show_ui {
                    let cur = done.fetch_add(1, Ordering::Relaxed) + 1;
                    draw_progress(cur, total);
                }
            });
        }
    });
    if show_ui {
        draw_progress(total, total);
    }

    let errs = errors.into_inner().unwrap();
    if !errs.is_empty() {
        return Err(format!(
            "Sync failed ({} error(s)), first: {}",
            errs.len(),
            errs[0]
        ));
    }
    Ok(copied.load(Ordering::Relaxed))
}

const CONSOLE_W: usize = 32;
const CONSOLE_H: usize = 6;
const BG_WHITE: u16 = 0x00F0;
const ATTR_TEXT: u16 = BG_WHITE; // black on white
const ATTR_MUTED: u16 = BG_WHITE | 0x0008; // gray on white
const ATTR_BLUE: u16 = BG_WHITE | 0x0009; // bright blue on white

fn progress_parts(done: usize, total: usize) -> (usize, usize) {
    let pct = (done * 100).checked_div(total).unwrap_or(0).min(100);
    let filled = pct / 5;
    (filled, 20 - filled)
}

fn center_line(text: &str, width: usize) -> String {
    let pad = width.saturating_sub(text.chars().count()) / 2;
    format!("{}{text}", " ".repeat(pad))
}

fn setup_progress_console() {
    const ENABLE_MOUSE_INPUT: u32 = 0x0010;
    const ENABLE_QUICK_EDIT_MODE: u32 = 0x0040;
    const ENABLE_EXTENDED_FLAGS: u32 = 0x0080;
    let title = to_wide("Галактика ERP");
    unsafe {
        // Disable QuickEdit & mouse input so clicking the window cannot pause syncing or draw a selection block.
        let hin = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode: u32 = 0;
        if !hin.is_null() && GetConsoleMode(hin, &mut mode) != 0 {
            let new_mode = (mode & !(ENABLE_QUICK_EDIT_MODE | ENABLE_MOUSE_INPUT)) | ENABLE_EXTENDED_FLAGS;
            let _ = SetConsoleMode(hin, new_mode);
        }
        SetConsoleOutputCP(65001);
        SetConsoleTitleW(title.as_ptr());
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h.is_null() {
            return;
        }
        let cursor = ConsoleCursorInfo { size: 1, visible: 0 };
        SetConsoleCursorInfo(h, &cursor);
        // Strip chrome and scrollbars BEFORE resizing the console buffer so conhost leaves no black margins.
        strip_console_chrome();
        // Retry briefly: conhost may ignore buffer resize if called before its window finishes initializing.
        let small = SmallRect { left: 0, top: 0, right: 1, bottom: 1 };
        let buf = Coord { x: CONSOLE_W as i16, y: CONSOLE_H as i16 };
        let win = SmallRect {
            left: 0,
            top: 0,
            right: (CONSOLE_W - 1) as i16,
            bottom: (CONSOLE_H - 1) as i16,
        };
        let mut csbi = ConsoleScreenBufferInfo::default();
        for _ in 0..5 {
            SetConsoleWindowInfo(h, 1, &small);
            SetConsoleScreenBufferSize(h, buf);
            SetConsoleWindowInfo(h, 1, &win);
            if GetConsoleScreenBufferInfo(h, &mut csbi) != 0
                && csbi.size.x == buf.x
                && csbi.size.y == buf.y
            {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        if GetConsoleScreenBufferInfo(h, &mut csbi) != 0 {
            fill_console(h, csbi.size.x, csbi.size.y, ATTR_TEXT);
        }
        center_and_disable_console(h);
    }
}

unsafe fn fill_console(h: *mut core::ffi::c_void, cols: i16, rows: i16, attr: u16) {
    SetConsoleTextAttribute(h, attr);
    let cells = (cols as u32) * (rows as u32);
    let origin = Coord { x: 0, y: 0 };
    let mut written: u32 = 0;
    FillConsoleOutputCharacterW(h, b' ' as u16, cells, origin, &mut written);
    FillConsoleOutputAttribute(h, attr, cells, origin, &mut written);
    SetConsoleCursorPosition(h, origin);
}

fn restore_console_for_prompt() {
    const PROMPT_W: i16 = 64;
    const PROMPT_H: i16 = 12;
    if !owns_console() {
        return;
    }

    unsafe {
        let hwnd = GetConsoleWindow();
        if !hwnd.is_null() {
            // Restore window frame BEFORE resizing so GetWindowRect reflects the framed 64x12 size.
            let style = GetWindowLongW(hwnd, GWL_STYLE);
            SetWindowLongW(hwnd, GWL_STYLE, style | WS_OVERLAPPEDWINDOW);
            SetWindowPos(hwnd, ptr::null_mut(), 0, 0, 0, 0, SWP_FRAMECHANGED | SWP_NOZORDER | SWP_NOSIZE | SWP_NOMOVE);
            let _ = EnableWindow(hwnd, 1);
        }
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if !h.is_null() {
            let cursor = ConsoleCursorInfo { size: 25, visible: 1 };
            SetConsoleCursorInfo(h, &cursor);
            let buf = Coord { x: PROMPT_W, y: PROMPT_H };
            let win = SmallRect { left: 0, top: 0, right: PROMPT_W - 1, bottom: PROMPT_H - 1 };
            SetConsoleScreenBufferSize(h, buf);
            SetConsoleWindowInfo(h, 1, &win);
            fill_console(h, PROMPT_W, PROMPT_H, ATTR_DEFAULT);
        }
        if !hwnd.is_null() {
            let mut rect = Rect { left: 0, top: 0, right: 0, bottom: 0 };
            if GetWindowRect(hwnd, &mut rect) != 0 {
                center_window(hwnd, rect.right - rect.left, rect.bottom - rect.top);
            } else {
                show_console(true);
            }
        }
    }
}

unsafe fn center_window(hwnd: *mut core::ffi::c_void, w: i32, h: i32) {
    let x = (GetSystemMetrics(SM_CXSCREEN) - w) / 2;
    let y = (GetSystemMetrics(SM_CYSCREEN) - h) / 2;
    SetWindowPos(hwnd, ptr::null_mut(), x, y, w, h, SWP_NOZORDER | SWP_FRAMECHANGED | SWP_SHOWWINDOW);
}

fn strip_console_chrome() {
    unsafe {
        let hwnd = GetConsoleWindow();
        if hwnd.is_null() {
            return;
        }
        let style = GetWindowLongW(hwnd, GWL_STYLE);
        SetWindowLongW(hwnd, GWL_STYLE, style & !WS_CHROME);
        ShowScrollBar(hwnd, SB_BOTH, 0);
        SetWindowPos(hwnd, ptr::null_mut(), 0, 0, 0, 0, SWP_FRAMECHANGED | SWP_NOZORDER | SWP_NOSIZE | SWP_NOMOVE);
    }
}

fn center_and_disable_console(h_out: *mut core::ffi::c_void) {
    unsafe {
        let hwnd = GetConsoleWindow();
        if hwnd.is_null() {
            return;
        }
        ShowScrollBar(hwnd, SB_BOTH, 0);
        // Compute exact pixel size from the active console font so HWND cannot stay at 120x30 after chrome removal.
        let mut fi = ConsoleFontInfo::default();
        let (w, h) = if GetCurrentConsoleFont(h_out, 0, &mut fi) != 0
            && fi.font_size.x > 0
            && fi.font_size.y > 0
        {
            (
                (CONSOLE_W as i32) * (fi.font_size.x as i32),
                (CONSOLE_H as i32) * (fi.font_size.y as i32),
            )
        } else {
            let mut rect = Rect { left: 0, top: 0, right: 0, bottom: 0 };
            if GetWindowRect(hwnd, &mut rect) == 0 {
                return;
            }
            (rect.right - rect.left, rect.bottom - rect.top)
        };
        center_window(hwnd, w, h);
        // Disable window input so neither left-click nor right-click context menu can pause syncing.
        let _ = EnableWindow(hwnd, 0);
    }
}

fn owns_console() -> bool {
    let mut pids = [0u32; 2];
    unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) == 1 }
}

struct SingleInstance(*mut core::ffi::c_void);

impl Drop for SingleInstance {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn acquire_single_instance(name: &str) -> Option<SingleInstance> {
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_ALREADY_EXISTS: u32 = 183;
    let name_w = to_wide(name);
    unsafe {
        SetLastError(0);
        let h = CreateMutexW(ptr::null_mut(), 0, name_w.as_ptr());
        let err = GetLastError();
        if !h.is_null() && err == ERROR_ALREADY_EXISTS {
            CloseHandle(h);
            return None;
        }
        // Elevated existing instance returns null + ERROR_ACCESS_DENIED; fail open on other null errors so launch never dies silently.
        if h.is_null() && err == ERROR_ACCESS_DENIED {
            return None;
        }
        Some(SingleInstance(h))
    }
}

fn show_console(visible: bool) {
    const SW_HIDE: i32 = 0;
    const SW_SHOW: i32 = 5;
    if !owns_console() {
        return;
    }
    unsafe {
        let hwnd = GetConsoleWindow();
        if !hwnd.is_null() {
            ShowWindow(hwnd, if visible { SW_SHOW } else { SW_HIDE });
        }
    }
}

static DRAW_STEP: Mutex<usize> = Mutex::new(0);

fn draw_progress(done: usize, total: usize) {
    let (filled, empty) = progress_parts(done, total);
    let step = filled;
    let mut max_step = DRAW_STEP.lock().unwrap();
    if done > 0 && step <= *max_step {
        return;
    }
    *max_step = step;
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h.is_null() {
            return;
        }
        // Read actual window size because conhost enforces a minimum width regardless of requested size.
        let mut csbi = ConsoleScreenBufferInfo::default();
        let (win_w, win_h) = if GetConsoleScreenBufferInfo(h, &mut csbi) != 0 {
            (
                (csbi.window.right - csbi.window.left + 1) as usize,
                (csbi.window.bottom - csbi.window.top + 1) as usize,
            )
        } else {
            (CONSOLE_W, CONSOLE_H)
        };
        let top_row = win_h.saturating_sub(2) / 2;
        let title = center_line("ПРОГРЕСС", win_w);
        let bar_pad = " ".repeat(win_w.saturating_sub(22) / 2);

        SetConsoleTextAttribute(h, ATTR_TEXT);
        SetConsoleCursorPosition(h, Coord { x: 0, y: top_row as i16 });
        print!("{title}");
        let _ = io::stdout().flush();

        SetConsoleCursorPosition(h, Coord { x: 0, y: (top_row + 1) as i16 });
        print!("{bar_pad}[");
        let _ = io::stdout().flush();
        SetConsoleTextAttribute(h, ATTR_BLUE);
        print!("{}", "#".repeat(filled));
        let _ = io::stdout().flush();
        SetConsoleTextAttribute(h, ATTR_MUTED);
        print!("{}", ".".repeat(empty));
        let _ = io::stdout().flush();
        SetConsoleTextAttribute(h, ATTR_TEXT);
        print!("]");
        let _ = io::stdout().flush();
    }
}

fn collect_files(
    src_dir: &Path,
    dst_dir: &Path,
    out: &mut Vec<(PathBuf, PathBuf, u64, SystemTime)>,
) -> Result<(), String> {
    let entries = fs::read_dir(src_dir)
        .map_err(|e| format!("Failed to read {}: {e}", src_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("Failed to read entry in {}: {e}", src_dir.display()))?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        let meta = entry
            .metadata()
            .map_err(|e| format!("Failed to stat {}: {e}", src_path.display()))?;
        if meta.is_dir() {
            fs::create_dir_all(&dst_path)
                .map_err(|e| format!("Failed to create {}: {e}", dst_path.display()))?;
            collect_files(&src_path, &dst_path, out)?;
        } else if meta.is_file() {
            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            out.push((src_path, dst_path, meta.len(), mtime));
        }
    }
    Ok(())
}

fn copy_if_diff(src: &Path, dst: &Path, src_len: u64, src_mtime: SystemTime) -> io::Result<bool> {
    if let Ok(dst_meta) = fs::metadata(dst) {
        let same_size = dst_meta.len() == src_len;
        let same_time = dst_meta
            .modified()
            .ok()
            .is_some_and(|dst_mtime| time_diff(src_mtime, dst_mtime) <= MTIME_TOLERANCE);
        if same_size && same_time {
            return Ok(false);
        }
    }
    copy_with_retry(src, dst, src_mtime)?;
    Ok(true)
}

fn copy_if_newer(src: &Path, dst: &Path) -> io::Result<bool> {
    let src_meta = fs::metadata(src)?;
    let src_mtime = src_meta.modified()?;
    if let Ok(dst_meta) = fs::metadata(dst) {
        if let Ok(dst_mtime) = dst_meta.modified() {
            if src_mtime <= dst_mtime {
                return Ok(false);
            }
        }
    }
    copy_with_retry(src, dst, src_mtime)?;
    Ok(true)
}

// Windows-only binary: set_readonly(false) clears FILE_ATTRIBUTE_READONLY, not Unix mode bits.
#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly(path: &Path) -> bool {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            return fs::set_permissions(path, perms).is_ok();
        }
    }
    false
}

fn copy_with_retry(src: &Path, dst: &Path, src_mtime: SystemTime) -> io::Result<()> {
    let mut last_err = None;
    for attempt in 0..=COPY_RETRIES {
        let copied = fs::copy(src, dst).or_else(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied && clear_readonly(dst) {
                fs::copy(src, dst)
            } else {
                Err(e)
            }
        });
        match copied {
            Ok(_) => {
                // fs::copy preserves source read-only bit; clear it lazily only if open(write) is denied.
                let opened = File::options().write(true).open(dst).or_else(|e| {
                    if e.kind() == io::ErrorKind::PermissionDenied && clear_readonly(dst) {
                        File::options().write(true).open(dst)
                    } else {
                        Err(e)
                    }
                });
                if let Ok(f) = opened {
                    let _ = f.set_modified(src_mtime);
                }
                return Ok(());
            }
            Err(e) => {
                last_err = Some(e);
                if attempt < COPY_RETRIES {
                    thread::sleep(RETRY_DELAY);
                }
            }
        }
    }
    Err(last_err.unwrap())
}

fn time_diff(a: SystemTime, b: SystemTime) -> Duration {
    a.duration_since(b).unwrap_or_else(|e| e.duration())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("wingal_test_{name}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn clean_tmp_removes_only_tmp_recursively() {
        let dir = temp_dir("clean_tmp");
        let sub = dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(dir.join("a.tmp"), b"x").unwrap();
        fs::write(sub.join("b.TMP"), b"x").unwrap();
        fs::write(sub.join("keep.cfg"), b"x").unwrap();

        clean_tmp(&dir);

        assert!(!dir.join("a.tmp").exists());
        assert!(!sub.join("b.TMP").exists());
        assert!(sub.join("keep.cfg").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_dir_copies_keeps_extras_and_skips_unchanged() {
        let root = temp_dir("sync");
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(src.join("exe")).unwrap();
        fs::create_dir_all(src.join("empty")).unwrap();
        fs::create_dir_all(dst.join("mirs")).unwrap();
        fs::write(src.join("exe/app.dll"), b"v1").unwrap();
        fs::write(dst.join("user.inc"), b"local").unwrap();

        assert_eq!(sync_dir(&src, &dst, 4, false).unwrap(), 1);
        assert!(dst.join("empty").is_dir());
        assert!(dst.join("mirs").is_dir());
        assert_eq!(fs::read(dst.join("user.inc")).unwrap(), b"local");

        // Second pass skips unchanged file.
        assert_eq!(sync_dir(&src, &dst, 4, false).unwrap(), 0);

        // Size change triggers update.
        fs::write(src.join("exe/app.dll"), b"v2_bigger").unwrap();
        assert_eq!(sync_dir(&src, &dst, 4, false).unwrap(), 1);
        assert_eq!(fs::read(dst.join("exe/app.dll")).unwrap(), b"v2_bigger");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn edge_cases_sync_copy_and_clean() {
        let root = temp_dir("edges_Тест пробел");
        let src = root.join("источник dir");
        let dst = root.join("приемник dir");

        // Missing source directory returns Err.
        assert!(sync_dir(&src, &dst, 4, false).is_err());

        // Only empty subdirectory, 0 files.
        fs::create_dir_all(src.join("only_empty")).unwrap();
        assert_eq!(sync_dir(&src, &dst, 4, false).unwrap(), 0);
        assert!(dst.join("only_empty").is_dir());

        // mtime tolerance: 1s skipped, 5s copied (including rollback to older mtime).
        let base_t = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let sf = src.join("a.bin");
        let df = dst.join("a.bin");
        fs::write(&sf, b"1234").unwrap();
        fs::write(&df, b"1234").unwrap();
        File::options().write(true).open(&sf).unwrap().set_modified(base_t + Duration::from_secs(1)).unwrap();
        File::options().write(true).open(&df).unwrap().set_modified(base_t).unwrap();
        assert_eq!(sync_dir(&src, &dst, 4, false).unwrap(), 0);
        File::options().write(true).open(&sf).unwrap().set_modified(base_t - Duration::from_secs(5)).unwrap();
        assert_eq!(sync_dir(&src, &dst, 4, false).unwrap(), 1);

        // clean_tmp ignores missing dir, dir named *.tmp, and non-tmp suffix.
        clean_tmp(&root.join("no_such_dir"));
        fs::create_dir_all(dst.join("folder.tmp")).unwrap();
        fs::write(dst.join("keep.tmp.bak"), b"x").unwrap();
        clean_tmp(&dst);
        assert!(dst.join("folder.tmp").is_dir());
        assert!(dst.join("keep.tmp.bak").exists());

        // copy_if_newer: copy, skip same, error when locked and newer.
        let ns = root.join("uni_src.crf");
        let nd = root.join("uni_dst.crf");
        fs::write(&ns, b"v1").unwrap();
        File::options().write(true).open(&ns).unwrap().set_modified(base_t).unwrap();
        assert!(copy_if_newer(&ns, &nd).unwrap());
        assert!(!copy_if_newer(&ns, &nd).unwrap());
        File::options().write(true).open(&ns).unwrap().set_modified(base_t + Duration::from_secs(10)).unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let _lock = File::options().read(true).write(true).share_mode(0).open(&nd).unwrap();
            assert!(copy_if_newer(&ns, &nd).is_err());
        }

        // Read-only source file copies, syncs mtime, skips next pass, and overwrites when updated.
        let ro_src = src.join("ro.dat");
        let ro_dst = dst.join("ro.dat");
        fs::write(&ro_src, b"ro1").unwrap();
        File::options().write(true).open(&ro_src).unwrap().set_modified(base_t).unwrap();
        let mut perms = fs::metadata(&ro_src).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_src, perms).unwrap();
        assert_eq!(sync_dir(&src, &dst, 4, false).unwrap(), 1);
        assert_eq!(sync_dir(&src, &dst, 4, false).unwrap(), 0);
        clear_readonly(&ro_src);
        fs::write(&ro_src, b"ro2_updated").unwrap();
        let mut perms = fs::metadata(&ro_src).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_src, perms).unwrap();
        assert_eq!(sync_dir(&src, &dst, 4, false).unwrap(), 1);
        assert_eq!(fs::read(&ro_dst).unwrap(), b"ro2_updated");
        clear_readonly(&ro_src);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_launcher_vars_reads_comment_header_and_requires_keys() {
        let ok = "\u{feff}!  srv = 10.0.0.1 \r\n!instance=gal8\r\n!officen=234\r\n!base=mirs\r\n!note: a = b c\r\n[System]\nsrv=wrong\n";
        assert_eq!(
            parse_launcher_vars(ok).unwrap(),
            ("10.0.0.1".into(), Some("gal8".into()), "234".into(), "mirs".into())
        );
        let no_inst = "!srv=10.0.0.1\n!instance=\n!officen=234\n!base=mirs\n";
        assert_eq!(
            parse_launcher_vars(no_inst).unwrap(),
            ("10.0.0.1".into(), None, "234".into(), "mirs".into())
        );
        assert!(parse_launcher_vars("!srv=10.0.0.1\n").is_err());
        assert!(parse_launcher_vars("!srv=10.0.0.1\n!officen=234\n!base=mirs\"bad\n").is_err());
        assert!(parse_launcher_vars("!srv=10.0.0.1\n!officen=234\n!base=mirs|x\n").is_err());
        assert!(parse_launcher_vars("!srv=10.0.0.1\n!officen=234\n!base=..\n").is_err());
        assert!(parse_launcher_vars("!srv=10.0.0.1\n!officen=234\n!base=mirs.\n").is_err());
        assert!(parse_launcher_vars("!srv=10.0.0.1\n!officen=a/b\n!base=mirs\n").is_err());
        assert!(parse_launcher_vars("!srv=10.0.0.1\n!officen=234\n!base=C:mirs\n").is_err());
    }

    #[test]
    fn single_instance_mutex_blocks_second_acquire_until_dropped() {
        let name = r"Local\wingal_unit_test_mutex";
        let first = acquire_single_instance(name);
        assert!(first.is_some());
        assert!(acquire_single_instance(name).is_none());
        drop(first);
        assert!(acquire_single_instance(name).is_some());
    }

    #[test]
    fn progress_parts_use_20_sections_of_5_percent() {
        assert_eq!(progress_parts(0, 0), (0, 20));
        assert_eq!(progress_parts(50, 100), (10, 10));
        assert_eq!(progress_parts(6430, 6430), (20, 0));
        assert_eq!(center_line("ПРОГРЕСС", 32), format!("{}ПРОГРЕСС", " ".repeat(12)));
    }

    #[test]
    fn credential_manager_round_trip() {
        let target = "wingal:__unit_test__";
        cred_delete(target).unwrap();
        assert!(cred_read(target).is_none());
        cred_write(target, "test_user", "s3cr3t!тест").unwrap();
        assert_eq!(
            cred_read(target),
            Some(("test_user".to_string(), "s3cr3t!тест".to_string()))
        );
        cred_delete(target).unwrap();
        assert!(cred_read(target).is_none());
    }
}
