#[cfg(not(target_os = "android"))]
use std::path::PathBuf;
use tauri::AppHandle;
#[cfg(target_os = "android")]
use tauri_plugin_android_fs::{AndroidFsExt, FsUri};

#[cfg(target_os = "android")]
pub(crate) async fn inspect_outbound_item(
    app: &AppHandle,
    file_uri: &str,
) -> Result<(String, u64, bool), String> {
    let uri =
        FsUri::from_json_str(file_uri).map_err(|e| format!("Invalid Android file URI: {e}"))?;
    let api = app.android_fs_async();
    let meta = api
        .get_metadata(&uri)
        .await
        .map_err(|e| format!("Failed to read file metadata: {e}"))?;
    let name = api
        .get_name(&uri)
        .await
        .map_err(|e| format!("Failed to read file name: {e}"))?;
    let is_folder = meta.is_dir();
    let size = meta.file_len().unwrap_or(0);
    Ok((name, size, is_folder))
}

#[cfg(not(target_os = "android"))]
pub(crate) async fn inspect_outbound_item(
    _app: &AppHandle,
    file_uri: &str,
) -> Result<(String, u64, bool), String> {
    let path = PathBuf::from(file_uri);
    let meta = tokio::fs::metadata(&path)
        .await
        .map_err(|e| format!("Failed to access path: {e}"))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "Invalid file or folder name".to_string())?
        .to_string();
    let is_folder = meta.is_dir();
    let size = if is_folder {
        tokio::task::spawn_blocking(move || estimate_folder_size(&path, 5_000))
            .await
            .unwrap_or(0)
    } else {
        meta.len()
    };
    Ok((name, size, is_folder))
}

#[cfg(not(target_os = "android"))]
fn estimate_folder_size(root: &std::path::Path, max_entries: usize) -> u64 {
    let mut total: u64 = 0;
    let mut visited: usize = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > max_entries {
                return total;
            }
            if let Ok(meta) = entry.metadata() {
                if meta.is_dir() {
                    stack.push(entry.path());
                } else {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    total
}
