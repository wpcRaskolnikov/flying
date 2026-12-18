export type PickedEntity = {
  pathOrUri: string;
  name: string;
};

export type TransferStatus =
  | { status: "ready"; data: string }
  | { status: "processing"; data: number }
  | { status: "completed"; data: null }
  | { status: "error"; data: string };

type ConnectConfig = {
  mode: "connect";
  connectIp: string;
};

type ListenConfig = {
  mode: "listen";
};

type RelayListenConfig = {
  mode: "relay_listen";
  relayAddr: string;
  peerId: string;
};

type RelayDialConfig = {
  mode: "relay_dial";
  relayAddr: string;
  remotePeerId: string;
};

export type ConnectionConfig =
  | ConnectConfig
  | ListenConfig
  | RelayListenConfig
  | RelayDialConfig;

export type NearbyDeviceKind = "desktop" | "mobile" | "unknown";

export interface NearbyPeerDto {
  deviceId: string;
  name: string;
  manuName?: string;
  kind: NearbyDeviceKind;
  bleAddress: string;
  rssi: number;
}

export interface NearbyBackgroundStatus {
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

export interface IncomingTransferRequest {
  requestId: string;
  senderDeviceId: string;
  senderName: string;
  senderOs: string;
  fileName: string;
  totalSize: number;
  isFolder: boolean;
}

export interface NearbySendStatusEvent {
  deviceId: string;
  requestId: string;
  status: "waiting" | "connecting" | "transferring" | "completed" | "rejected" | "error";
  progress: number | null;
  channel: string | null;
  message: string | null;
}

export interface NearbyReceiveStatusEvent {
  requestId: string;
  senderName: string;
  fileName: string;
  status: "connecting" | "transferring" | "completed" | "rejected" | "error";
  progress: number | null;
  channel: string | null;
  message: string | null;
}
