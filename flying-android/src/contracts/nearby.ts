export type NearbyDeviceKind = "mobile" | "unknown";

export interface NearbyPeerDto {
  deviceId: string;
  name: string;
  nickname?: string;
  kind: NearbyDeviceKind;
  bleAddress: string;
  rssi: number;
}

interface NearbyBackgroundStatus {
  manufacturer: string;
  ignoringBatteryOptimizations: boolean | null;
  backgroundRestricted: boolean | null;
}

export interface NearbyServiceState {
  enabled: boolean;
  running: boolean;
  deviceId: string;
  deviceName: string;
  bluetoothEnabled: boolean;
  permissionsGranted: boolean;
  overlayGranted: boolean;
  backgroundStatus?: NearbyBackgroundStatus | null;
  peers: NearbyPeerDto[];
  error: string | null;
}
