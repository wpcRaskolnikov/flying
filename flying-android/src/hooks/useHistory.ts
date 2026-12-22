import { useAtom } from "jotai";
import { atomWithStorage } from "jotai/utils";

function createHistory(storageKey: string, limit: number) {
  return { atom: atomWithStorage<string[]>(storageKey, []), limit };
}

const histories = {
  connectIp: createHistory("connectIp", 4),
  relayAddr: createHistory("relayAddr", 4),
  "collab-serverAddr": createHistory("collab-serverAddr", 3),
};

export function useHistory(storageKey: keyof typeof histories) {
  const { atom, limit } = histories[storageKey];
  const [history, setHistory] = useAtom(atom);

  function updateHistory(update: (previous: string[]) => string[]) {
    try {
      setHistory((previous) => update(previous).slice(0, limit));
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
    history: history.length > limit ? history.slice(0, limit) : history,
    addToHistory,
    removeFromHistory,
  };
}
