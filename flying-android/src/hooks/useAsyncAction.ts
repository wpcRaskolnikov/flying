import { useRef, useState } from "react";

export function useAsyncAction<Args extends unknown[]>(
  action: (...args: Args) => Promise<void>,
) {
  const inFlight = useRef(false);
  const [pending, setPending] = useState(false);

  async function run(...args: Args) {
    if (inFlight.current) return;
    inFlight.current = true;

    setPending(true);
    try {
      await action(...args);
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }

  return { pending, run };
}
