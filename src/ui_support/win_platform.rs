#[cfg(windows)]
pub(crate) mod win_clipboard {
    use core::ffi::c_void;
    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;

    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hWndNewOwner: *mut c_void) -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(uFormat: u32, hMem: *mut c_void) -> *mut c_void;
        fn CloseClipboard() -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(uFlags: u32, dwBytes: usize) -> *mut c_void;
        fn GlobalLock(hMem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(hMem: *mut c_void) -> i32;
        fn GlobalFree(hMem: *mut c_void) -> *mut c_void;
    }

    pub fn copy_text(text: &str) -> Result<(), String> {
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        wide.push(0);
        let byte_len = wide.len().saturating_mul(2);
        unsafe {
            let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
            if hmem.is_null() {
                return Err("GlobalAlloc 分配剪贴板内存失败".to_string());
            }
            let ptr = GlobalLock(hmem) as *mut u16;
            if ptr.is_null() {
                GlobalFree(hmem);
                return Err("GlobalLock 锁定剪贴板内存失败".to_string());
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            GlobalUnlock(hmem);

            if OpenClipboard(std::ptr::null_mut()) == 0 {
                GlobalFree(hmem);
                return Err("OpenClipboard 打开剪贴板失败".to_string());
            }
            EmptyClipboard();
            let handle = SetClipboardData(CF_UNICODETEXT, hmem);
            CloseClipboard();
            if handle.is_null() {
                GlobalFree(hmem);
                return Err("SetClipboardData 写入剪贴板失败".to_string());
            }
            // OS owns hmem once SetClipboardData returns non-null.
            Ok(())
        }
    }
}

#[cfg(not(windows))]
pub(crate) mod win_clipboard {
    pub fn copy_text(_text: &str) -> Result<(), String> {
        Err("当前平台暂不支持自动剪贴板写入".to_string())
    }
}

#[cfg(windows)]
pub(crate) mod win_shell_open {
    use core::ffi::c_void;
    use std::path::Path;
    use std::process::{Command, Stdio};

    const SW_SHOWNORMAL: i32 = 1;

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            lpOperation: *const u16,
            lpFile: *const u16,
            lpParameters: *const u16,
            lpDirectory: *const u16,
            nShowCmd: i32,
        ) -> isize;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn clean_win_path(path: &Path) -> String {
        let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let raw = abs.to_string_lossy();
        raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
    }

    pub fn open_path_with_default_app(path: &Path) -> Result<(), String> {
        let cleaned = clean_win_path(path);
        let op_w = to_wide("open");
        let file_w = to_wide(&cleaned);
        let hinst = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op_w.as_ptr(),
                file_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if hinst <= 32 {
            Err(format!(
                "系统默认程序打开失败 (ShellExecuteW={hinst})，只读副本位于: {cleaned}"
            ))
        } else {
            Ok(())
        }
    }

    /// Reveal a file inside Explorer (`/select`) or open its parent/target folder.
    pub fn open_folder_or_select_file(path: &Path) -> Result<(), String> {
        if path.is_file() {
            let cleaned = clean_win_path(path);
            let res = Command::new("explorer.exe")
                .arg(format!("/select,{cleaned}"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            if res.is_ok() {
                return Ok(());
            }
            if let Some(parent) = path.parent() {
                return open_path_with_default_app(parent);
            }
        }
        if path.exists() {
            open_path_with_default_app(path)
        } else if let Some(parent) = path.parent().filter(|p| p.exists()) {
            open_path_with_default_app(parent)
        } else {
            Err(format!("目标路径不存在: {}", path.display()))
        }
    }
}

#[cfg(not(windows))]
pub(crate) mod win_shell_open {
    use std::path::Path;
    use std::process::{Command, Stdio};

    pub fn open_path_with_default_app(path: &Path) -> Result<(), String> {
        let cmd = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        Command::new(cmd)
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("调用 {cmd} 打开只读副本失败: {e}"))
    }

    pub fn open_folder_or_select_file(path: &Path) -> Result<(), String> {
        if path.is_file() {
            if let Some(parent) = path.parent() {
                return open_path_with_default_app(parent);
            }
        }
        open_path_with_default_app(path)
    }
}
