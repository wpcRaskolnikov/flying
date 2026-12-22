import { invoke } from "@tauri-apps/api/core";

export type PickedEntity = {
  pathOrUri: string;
  name: string;
};

export function pickFile() {
  return invoke<PickedEntity | null>("pick_file");
}

export function pickFolder() {
  return invoke<PickedEntity | null>("pick_folder");
}
