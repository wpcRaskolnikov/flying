import {
  checkPermissions as checkPluginPermissions,
  invoke,
  requestPermissions as requestPluginPermissions,
  type PermissionState,
} from "@tauri-apps/api/core";

const PLUGIN = "android-overlay";

export interface ConfirmOptions {
  title?: string;
  okLabel?: string;
  cancelLabel?: string;
}

export function checkPermissions(): Promise<PermissionState> {
  return checkPluginPermissions<PermissionState>(PLUGIN);
}

/** Opens system settings if necessary and returns the permission state on return. */
export function requestPermissions(): Promise<PermissionState> {
  return requestPluginPermissions<PermissionState>(PLUGIN);
}

/** Requires overlay permission, even in the foreground. Dismissal resolves to false. */
export function confirm(message: string, options: ConfirmOptions = {}): Promise<boolean> {
  return invoke<boolean>(`plugin:${PLUGIN}|confirm`, {
    options: { ...options, message },
  });
}
