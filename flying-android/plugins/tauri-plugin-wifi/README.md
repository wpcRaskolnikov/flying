# tauri-plugin-wifi

## macOS setup

1. Set `bundle.macOS.minimumSystemVersion` to `"11.0"` or later in `src-tauri/tauri.conf.json`.
2. Add a location usage description to the root `<dict>` in `src-tauri/Info.plist`:

   ```xml
   <key>NSLocationUsageDescription</key>
   <string>We need Wi-Fi network information to join the other device’s hotspot.</string>
   ```

3. Call `app.wifi().request_permissions().await` and proceed with `connect()` only if it returns `PermissionState::Granted`.
