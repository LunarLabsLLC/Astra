pub const PLATFORM: &str = "Linux";

pub fn name() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname").ok()
}
