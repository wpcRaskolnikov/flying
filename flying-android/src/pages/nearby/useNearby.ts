import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { platform } from "@tauri-apps/plugin-os";
import { useAsyncAction, useSnackbar } from "../../hooks";
import { useSetAtom } from "jotai";
import { nearbyEnabledAtom } from "../../store";
import type { NearbyPeer, NearbyServiceState, NearbyTransfer, ServiceStatus } from "./types";

interface SendStatusEvent extends NearbyTransfer {
  bleAddress: string;
}

export function useNearby() {
  const [status, setStatus] = useState<ServiceStatus | null>(null);
  const [peers, setPeers] = useState<NearbyPeer[]>([]);
  const [transfers, setTransfers] = useState<Record<string, NearbyTransfer>>({});
  const setNearbyEnabled = useSetAtom(nearbyEnabledAtom);
  const revision = useRef(0);
  const { showSnackbar } = useSnackbar();

  const [isAndroid] = useState(() => {
    try {
      return platform() === "android";
    } catch {
      return false;
    }
  });


  const refreshState = useCallback(async () => {
    const request = ++revision.current;
    try {
      const { peers, ...status } = await invoke<NearbyServiceState>("nearby_get_state");
      if (request !== revision.current) return;
      setStatus(status);
      setPeers(peers);
    } catch (error) {
      console.error("Failed to fetch nearby state:", error);
    }
  }, []);

  const { pending: starting, run: startNearby } = useAsyncAction(async () => {
    try {
      const running = await setNearbyEnabled(true);
      if (running) showSnackbar("Nearby BLE discovery started", "success");
    } catch (error) {
      showSnackbar(`Failed to start Nearby: ${error}`, "error");
    }
  });

  const sendToPeer = useCallback(
    async (bleAddress: string, fileUri: string) => {
      try {
        await invoke<void>("nearby_send_to_peer", { bleAddress, fileUri });
      } catch (error) {
        showSnackbar(`Nearby send failed: ${error}`, "error");
      }
    },
    [showSnackbar],
  );

  const { pending: cancelling, run: cancelTransfer } = useAsyncAction(
    async () => {
      try {
        await invoke<void>("nearby_cancel_transfer");
      } catch (error) {
        showSnackbar(`Failed to cancel transfer: ${error}`, "error");
      }
    },
  );

  useEffect(() => {
    let active = true;
    const unlisteners: Array<() => void> = [];

    function subscribe<T>(name: string, handle: (payload: T) => void) {
      listen<T>(name, ({ payload }) => {
        if (active) handle(payload);
      }).then((unlisten) => {
        if (active) unlisteners.push(unlisten);
        else unlisten();
      });
    }

    subscribe("nearby-state-changed", refreshState);
    subscribe<NearbyPeer[]>("nearby-peers-updated", setPeers);
    subscribe<SendStatusEvent>("nearby-send-status", ({ bleAddress, ...transfer }) => {
      setTransfers((prev) => ({ ...prev, [bleAddress]: transfer }));
      if (transfer.status === "completed") {
        showSnackbar("Nearby transfer complete", "success");
      } else if (transfer.status === "rejected") {
        showSnackbar("Receiver declined the transfer", "info");
      } else if (transfer.status === "error") {
        const cancelled = transfer.message === "Nearby transfer cancelled";
        showSnackbar(
          cancelled
            ? "Transfer cancelled"
            : transfer.message || "Nearby transfer failed",
          cancelled ? "info" : "error",
        );
      }
    });

    void refreshState();
    const handleVisibilityChange = () => {
      if (document.visibilityState === "visible") void refreshState();
    };
    document.addEventListener("visibilitychange", handleVisibilityChange);

    return () => {
      active = false;
      revision.current++;
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      for (const unlisten of unlisteners) unlisten();
    };
  }, [refreshState, showSnackbar]);

  return {
    isAndroid,
    status,
    peers,
    transfers,
    sendToPeer,
    cancelling,
    cancelTransfer,
    starting,
    startNearby,
    refreshState,
  };
}
