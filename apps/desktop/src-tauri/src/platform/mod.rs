#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub use linux::{
    browser, clipboard::GtkClipboard as SystemClipboard, host,
    keyring::SecretService as SystemKeystore, screen_lock,
};
#[cfg(windows)]
pub use windows::{
    browser, clipboard::WindowsClipboard as SystemClipboard,
    credentials::CredentialManager as SystemKeystore, host, screen_lock,
};
