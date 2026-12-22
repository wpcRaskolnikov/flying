import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { platform } from "@tauri-apps/plugin-os";
import { useAtom, useSetAtom } from "jotai";
import { useSnackbar } from "../../hooks";
import { nearbyPeersAtom, refreshNearbyStateAtom, type NearbyPeerDto } from "../../store";

interface NearbySendStatusEvent {
  deviceId: string;
  requestId: string;
  status:
    | "waiting"
    | "connecting"
    | "transferring"
    | "completed"
    | "rejected"
    | "error";
  progress: number | null;
  channel: string | null;
  message: string | null;
}

export type NearbyTransfer = {
  status: NearbySendStatusEvent["status"];
  progress: number;
  channel: string | null;
  message: string | null;
};

export function useNearby() {
  const [peers, setPeers] = useAtom(nearbyPeersAtom);
  const refreshState = useSetAtom(refreshNearbyStateAtom);
  const [transfers, setTransfers] = useState<Record<string, NearbyTransfer>>(
    {},
  );
  const { showSnackbar } = useSnackbar();

  const [isAndroid] = useState(() => {
    try {
      return platform() === "android";
    } catch {
      return false;
    }
  });

  const sendToPeer = useCallback(
    async (deviceId: string, fileUri: string) => {
      try {
        await invoke<string>("nearby_send_to_peer", { deviceId, fileUri });
      } catch (error) {
        showSnackbar(`Nearby send failed: ${error}`, "error");
      }
    },
    [showSnackbar],
  );

  useEffect(() => {
    refreshState();

    let active = true;
    const unlisteners: Array<() => void> = [];

    const stateEvents = isAndroid
      ? ["nearby-stopped", "nearby-availability-changed"]
      : ["nearby-stopped"];
    for (const name of stateEvents) {
      listen(name, () => {
        if (active) void refreshState();
      }).then((unlisten) => {
        if (active) unlisteners.push(unlisten);
        else unlisten();
      });
    }

    listen<NearbyPeerDto[]>("nearby-peers-updated", (event) => {
      if (!active) return;
      setPeers(event.payload);
    }).then((unlisten) => {
      if (active) unlisteners.push(unlisten);
      else unlisten();
    });

    listen<NearbySendStatusEvent>("nearby-send-status", (event) => {
      if (!active) return;
      const evt = event.payload;
      setTransfers((prev) => ({
        ...prev,
        [evt.deviceId]: {
          status: evt.status,
          progress: evt.progress ?? 0,
          channel: evt.channel,
          message: evt.message,
        },
      }));
      if (evt.status === "completed") {
        showSnackbar("Nearby transfer complete", "success");
      } else if (evt.status === "rejected") {
        showSnackbar("Receiver declined the transfer", "info");
      } else if (evt.status === "error") {
        showSnackbar(evt.message || "Nearby transfer failed", "error");
      }
    }).then((unlisten) => {
      if (active) unlisteners.push(unlisten);
      else unlisten();
    });

    const handleVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        void refreshState();
      }
    };
    document.addEventListener("visibilitychange", handleVisibilityChange);

    return () => {
      active = false;
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  }, [isAndroid, refreshState, setPeers, showSnackbar]);

  return { isAndroid, peers, transfers, sendToPeer };
}
