pub const PLATFORM: &str = "Windows";

pub fn name() -> Option<String> {
    std::env::var("COMPUTERNAME").ok()
}
