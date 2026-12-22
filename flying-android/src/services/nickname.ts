import { objects } from "friendly-words";

export const NICKNAME_BYTE_LIMIT = 12;
const encoder = new TextEncoder();

export function fitsNickname(name: string) {
  return encoder.encode(name).length <= NICKNAME_BYTE_LIMIT;
}

const names = objects.filter(fitsNickname);

export function pickDeviceNickname() {
  return names[Math.floor(Math.random() * names.length)];
}
