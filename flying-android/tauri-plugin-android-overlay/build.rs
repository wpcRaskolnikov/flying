const COMMANDS: &[&str] = &["check_permissions", "request_permissions", "confirm"];

fn main() {
    tauri_plugin::Builder::new(COMMANDS)
        .android_path("android")
        .build();
}
