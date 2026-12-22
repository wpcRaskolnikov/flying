import { invoke } from "@tauri-apps/api/core";
import { atom } from "jotai";

export interface NearbyPeerDto {
  deviceId: string;
  name: string;
  nickname?: string;
  kind: "mobile" | "unknown";
  bleAddress: string;
  rssi: number;
}

export interface NearbyServiceState {
  enabled: boolean;
  running: boolean;
  deviceId: string;
  deviceName: string;
  bluetoothEnabled: boolean;
  permissionsGranted: boolean;
  overlayGranted: boolean;
  backgroundStatus?: {
    manufacturer: string;
    ignoringBatteryOptimizations: boolean | null;
    backgroundRestricted: boolean | null;
  } | null;
  peers: NearbyPeerDto[];
  error: string | null;
}

const nearbyStatusAtom = atom<Omit<NearbyServiceState, "peers"> | null>(null);
const revisionAtom = atom(0);
export const nearbyPeersAtom = atom<NearbyPeerDto[]>([]);

export const nearbyStateAtom = atom(
  (get) => get(nearbyStatusAtom),
  (_get, set, { peers, ...status }: NearbyServiceState) => {
    set(revisionAtom, (revision) => revision + 1);
    set(nearbyStatusAtom, status);
    set(nearbyPeersAtom, peers);
  },
);

export const refreshNearbyStateAtom = atom(null, async (get, set) => {
  const revision = get(revisionAtom) + 1;
  set(revisionAtom, revision);
  try {
    const state = await invoke<NearbyServiceState>("nearby_get_state");
    // An older query must not overwrite a newer query or command result.
    if (get(revisionAtom) === revision) set(nearbyStateAtom, state);
  } catch (error) {
    console.error("Failed to fetch nearby state:", error);
  }
});
