import { atom } from "jotai";

import { invoke } from "@tauri-apps/api/core";
import { load } from "@tauri-apps/plugin-store";
import type { NearbyServiceState } from "../contracts/nearby";
import { nearbyStateAtom } from "./nearbyAtom";

export const settingsStore = load("settings.json");
export const DEFAULT_PORT = 3290;

export function isValidPort(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 65535;
}

function atomWithSettings<T>(
  key: string,
  defaultValue: T,
  isValid: (value: unknown) => value is T,
) {
  const base = atom<T | null>(null);
  base.onMount = (setValue) => {
    settingsStore
      .then((store) => store.get<unknown>(key))
      .then((value) => {
        if (isValid(value)) setValue((current: T | null) => current ?? value);
      })
      .catch((error) => console.error(`Failed to load ${key}:`, error));
  };

  return atom(
    (get) => get(base) ?? defaultValue,
    async (_get, set, value: T) => {
      if (!isValid(value)) throw new Error(`Invalid value for ${key}.`);
      const store = await settingsStore;
      await store.set(key, value);
      await store.save();
      set(base, value);
    },
  );
}

export const portAtom = atomWithSettings("port", DEFAULT_PORT, isValidPort);

type NearbySettings = Pick<NearbyServiceState, "enabled" | "deviceName">;

const updateNearbySettingsAtom = atom(null, async (_get, set, patch: Partial<NearbySettings>) => {
  const updated = await invoke<NearbyServiceState>("update_nearby_config", patch);
  set(nearbyStateAtom, updated);
  return updated;
});

export const nearbyEnabledAtom = atom(
  (get) => get(nearbyStateAtom)?.enabled ?? true,
  async (_get, set, enabled: boolean) =>
    (await set(updateNearbySettingsAtom, { enabled })).enabled,
);

export const deviceNicknameAtom = atom(
  (get) => get(nearbyStateAtom)?.deviceName ?? null,
  async (_get, set, deviceName: string) =>
    (await set(updateNearbySettingsAtom, { deviceName })).deviceName,
);
