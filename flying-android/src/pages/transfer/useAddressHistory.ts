import { useAtom } from "jotai";
import { atomWithStorage } from "jotai/utils";

const MAX_HISTORY = 4;
const HISTORY_ATOMS = {
  connectIp: atomWithStorage<string[]>("connectIp", []),
  relayAddr: atomWithStorage<string[]>("relayAddr", []),
};

export function useAddressHistory(kind: keyof typeof HISTORY_ATOMS) {
  const [history, setHistory] = useAtom(HISTORY_ATOMS[kind]);

  function updateHistory(update: (previous: string[]) => string[]) {
    try {
      setHistory(update);
    } catch (error) {
      console.error(`Failed to save ${kind} history:`, error);
    }
  }

  function addToHistory(value: string) {
    const address = value.trim();
    if (!address) return;
    updateHistory((previous) =>
      [address, ...previous.filter((item) => item !== address)].slice(0, MAX_HISTORY),
    );
  }

  function removeFromHistory(address: string) {
    updateHistory((previous) => previous.filter((item) => item !== address));
  }

  return { history, addToHistory, removeFromHistory };
}
