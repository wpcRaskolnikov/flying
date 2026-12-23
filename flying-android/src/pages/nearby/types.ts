export interface NearbyPeer {
  deviceId: string;
  name: string;
  nickname?: string;
  kind: "mobile" | "unknown";
  bleAddress: string;
  rssi: number;
}

export interface ServiceStatus {
  enabled: boolean;
  running: boolean;
  deviceName: string;
  bluetoothEnabled: boolean;
  permissionsGranted: boolean;
  overlayGranted: boolean;
  backgroundStatus?: {
    manufacturer: string;
    ignoringBatteryOptimizations: boolean | null;
    backgroundRestricted: boolean | null;
  } | null;

}

export interface NearbyServiceState extends ServiceStatus {
  peers: NearbyPeer[];
}

export interface NearbyTransfer {
  status: "waiting" | "connecting" | "transferring" | "completed" | "rejected" | "error";
  progress: number | null;
  message: string | null;
}
