import { useAtom } from "jotai";
import { atomWithStorage } from "jotai/utils";

const MAX_HISTORY = 4;

const histories = {
  connectIp: atomWithStorage<string[]>("connectIp", []),
  relayAddr: atomWithStorage<string[]>("relayAddr", []),
  collabAddr: atomWithStorage<string[]>("collabAddr", []),
};

export function useHistory(storageKey: keyof typeof histories) {
  const [history, setHistory] = useAtom(histories[storageKey]);

  function updateHistory(update: (previous: string[]) => string[]) {
    try {
      setHistory((previous) => update(previous).slice(0, MAX_HISTORY));
    } catch (error) {
      console.error(`Failed to save ${storageKey} history:`, error);
    }
  }

  function addToHistory(value: string) {
    const trimmed = value.trim();
    if (!trimmed) return;
    updateHistory((previous) => [trimmed, ...previous.filter((item) => item !== trimmed)]);
  }

  function removeFromHistory(value: string) {
    updateHistory((previous) => previous.filter((item) => item !== value));
  }

  return {
    history: history.length > MAX_HISTORY ? history.slice(0, MAX_HISTORY) : history,
    addToHistory,
    removeFromHistory,
  };
}
