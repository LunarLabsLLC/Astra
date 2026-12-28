#![cfg(windows)]

use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG, PBT_APMSUSPEND,
    RegisterClassW, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_CONSOLE_DISCONNECT,
    WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF,
};

pub const WINDOW_CLASS: &str = "gg.scala.astra.session-lock";

type OnLock = Box<dyn Fn() + Send + Sync>;

static ON_LOCK: OnceLock<OnLock> = OnceLock::new();
static WATCHING: AtomicBool = AtomicBool::new(false);

pub fn available() -> bool {
    WATCHING.load(Ordering::Relaxed)
}

pub fn watch(on_lock: impl Fn() + Send + Sync + 'static) {
    if ON_LOCK.set(Box::new(on_lock)).is_ok() {
        std::thread::spawn(|| {
            if let Err(error) = listen() {
                eprintln!("astra: the Windows lock signal is not watched ({error})");
            }
        });
    }
}

fn locks(message: u32, reason: WPARAM) -> bool {
    let Ok(reason) = u32::try_from(reason) else {
        return false;
    };
    match message {
        WM_WTSSESSION_CHANGE => matches!(
            reason,
            WTS_SESSION_LOCK | WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT | WTS_SESSION_LOGOFF
        ),
        WM_POWERBROADCAST => reason == PBT_APMSUSPEND,
        _ => false,
    }
}

unsafe extern "system" fn receive(
    window: HWND,
    message: u32,
    reason: WPARAM,
    detail: LPARAM,
) -> LRESULT {
    if locks(message, reason)
        && let Some(on_lock) = ON_LOCK.get()
    {
        on_lock();
    }
    unsafe { DefWindowProcW(window, message, reason, detail) }
}

fn listen() -> std::io::Result<()> {
    let class: Vec<u16> = WINDOW_CLASS.encode_utf16().chain([0]).collect();
    unsafe {
        let instance = GetModuleHandleW(null());
        let definition = WNDCLASSW {
            lpfnWndProc: Some(receive),
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            ..Default::default()
        };
        if RegisterClassW(&definition) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let window = CreateWindowExW(
            0,
            class.as_ptr(),
            null(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if window.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        if WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        WATCHING.store(true, Ordering::Relaxed);
        let mut message = MSG::default();
        while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
            DispatchMessageW(&message);
        }
        WATCHING.store(false, Ordering::Relaxed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SendMessageW, WTS_SESSION_UNLOCK,
    };

    #[test]
    fn locking_disconnecting_and_sleeping_lock_but_unlocking_does_not() {
        let (sent, received) = mpsc::channel();
        watch(move || {
            let _ = sent.send(());
        });
        let class: Vec<u16> = WINDOW_CLASS.encode_utf16().chain([0]).collect();
        let window = (0..50)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(100));
                let window = unsafe { FindWindowW(class.as_ptr(), null()) };
                (!window.is_null()).then_some(window)
            })
            .expect("the hidden window exists");
        let send = |message, reason: u32| unsafe {
            SendMessageW(window, message, reason as WPARAM, 0);
        };
        for (message, reason) in [
            (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK),
            (WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT),
            (WM_WTSSESSION_CHANGE, WTS_REMOTE_DISCONNECT),
            (WM_POWERBROADCAST, PBT_APMSUSPEND),
        ] {
            send(message, reason);
            received
                .recv_timeout(Duration::from_secs(5))
                .expect("a lock signal");
        }
        send(WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK);
        assert!(available());
        assert!(received.recv_timeout(Duration::from_millis(300)).is_err());
    }
}
