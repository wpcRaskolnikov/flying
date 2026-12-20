import { invoke } from "@tauri-apps/api/core";
import { atom } from "jotai";
import type { NearbyPeerDto, NearbyServiceState } from "../contracts/nearby";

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
