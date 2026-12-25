import { atom, getDefaultStore } from "jotai/vanilla";
import { RESET } from "jotai/vanilla/utils";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { load } from "@tauri-apps/plugin-store";
import { pickDeviceNickname } from "../services/nickname";

const settingsStore = await load("settings.json");

function atomWithSettings<T>(key: string, initialValue: T) {
  const base = atom(initialValue);

  (async () => {
    const stored = await settingsStore.get<T>(key);
    if (stored !== null && stored !== undefined) {
      getDefaultStore().set(base, stored);
    }
  })();

  return atom(
    (get) => get(base),
    (get, set, update: T | ((prev: T) => T) | typeof RESET) => {
      set(base, update === RESET ? initialValue : update);
      return settingsStore.set(key, get(base));
    },
  );
}

function nearbyEnabledSetting() {
  const base = atomWithSettings("nearby_enabled", true);

  // Android can stop discovery from the notification without a frontend command.
  base.onMount = (setEnabled) => {
    let revision = 0;
    const unlisten = listen("nearby-state-changed", async () => {
      const request = ++revision;
      try {
        const { enabled } = await invoke<{ enabled: boolean }>("nearby_get_state");
        if (request === revision && getDefaultStore().get(base) !== enabled) {
          await setEnabled(enabled);
        }
      } catch (error) {
        console.error("Failed to sync Nearby setting:", error);
      }
    });
    return () => {
      revision++;
      unlisten.then((stop) => stop());
    };
  };

  return atom(
    (get) => get(base),
    async (get, set, enabled: boolean) => {
      const state = await invoke<{ running: boolean }>(enabled ? "nearby_start" : "nearby_stop");
      if (get(base) !== enabled) await set(base, enabled);
      return state.running;
    },
  );
}

function deviceNicknameSetting() {
  const key = "nearby_device_name";
  const initialName = pickDeviceNickname();
  const base = atom(initialName);

  async function saveNickname(deviceName: string) {
    const state = await invoke<{ deviceName: string }>("nearby_set_device_name", { deviceName });
    await settingsStore.set(key, state.deviceName);
    return state.deviceName;
  }

  (async () => {
    const stored = await settingsStore.get<string>(key);
    const store = getDefaultStore();
    if (store.get(base) !== initialName) return;
    store.set(base, stored?.trim() || (await saveNickname(initialName)));
  })().catch((error) => console.error("Failed to initialize Nearby nickname:", error));

  return atom(
    (get) => get(base),
    async (_get, set, value: string | typeof RESET) => {
      const deviceName = value === RESET ? pickDeviceNickname() : value;
      set(base, await saveNickname(deviceName));
    },
  );
}

export const portAtom = atomWithSettings("port", 3290);
export const nearbyEnabledAtom = nearbyEnabledSetting();
export const deviceNicknameAtom = deviceNicknameSetting();
