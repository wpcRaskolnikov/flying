import { atom } from "jotai";
import { load } from "@tauri-apps/plugin-store";

export const settingsStore = load("settings.json");
export const DEFAULT_PORT = 3290;

export function isValidPort(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 65535;
}

const savedPort = atom<number | null>(null);
savedPort.onMount = (setPort) => {
  settingsStore
    .then((store) => store.get<number>("port"))
    .then((port) => {
      if (isValidPort(port)) setPort((current) => current ?? port);
    })
    .catch((error) => console.error("Failed to load port:", error));
};

export const portAtom = atom(
  (get) => get(savedPort) ?? DEFAULT_PORT,
  async (_, set, port: number) => {
    const store = await settingsStore;
    await store.set("port", port);
    await store.save();
    set(savedPort, port);
  },
);
