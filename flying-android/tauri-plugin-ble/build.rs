const COMMANDS: &[&str] = &[
    "check_permissions",
    "request_permissions",
    "start",
    "stop",
    "get_discovered_peers",
    "send_signal",
    "disconnect_peer",
    "reply_signal",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS)
        .android_path("android")
        .build();
}
