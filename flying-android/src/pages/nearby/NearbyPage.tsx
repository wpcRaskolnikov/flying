import { useRef, useState } from "react";
import { Alert, Stack, Typography } from "@mui/material";
import type { PhysicalPosition } from "@tauri-apps/api/dpi";
import FileField from "../../components/FileField";
import { useAsyncAction, useSnackbar } from "../../hooks";
import { useFileDrop } from "../../hooks/useFileDrop";
import { pickFile, pickFolder, type PickedEntity } from "../../services/filePicker";
import DeviceCard from "./DeviceCard";
import NearbyStatus from "./NearbyStatus";
import { useNearby } from "./useNearby";

function NearbyPage({ active }: { active: boolean }) {
  const { isAndroid, status, peers, transfers, sendToPeer, starting, startNearby, refreshState } =
    useNearby();
  const [selection, setSelection] = useState<PickedEntity | null>(null);
  const cardRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const { showSnackbar } = useSnackbar();

  function getDropTarget(position: PhysicalPosition) {
    const dpr = window.devicePixelRatio || 1;
    const x = position.x / dpr;
    const y = position.y / dpr;
    for (const [deviceId, card] of Object.entries(cardRefs.current)) {
      if (!card) continue;
      const rect = card.getBoundingClientRect();
      if (
        x >= rect.left &&
        x <= rect.right &&
        y >= rect.top &&
        y <= rect.bottom
      ) {
        return deviceId;
      }
    }
    return null;
  }

  const { isDragging, targetId: hoveredDeviceId } = useFileDrop(active, setSelection, {
    getTarget: getDropTarget,
    onTargetDrop: (deviceId, file) => sendToPeer(deviceId, file.pathOrUri),
  });

  const { pending: busy, run: pickOrSend } = useAsyncAction(
    async (kind: "file" | "folder", deviceId?: string) => {
      try {
        const item =
          (deviceId === undefined ? null : selection) ??
          (await (kind === "file" ? pickFile() : pickFolder()));
        if (!item) return;

        setSelection(item);
        if (deviceId !== undefined) {
          await sendToPeer(deviceId, item.pathOrUri);
        }
      } catch (error) {
        showSnackbar(`Nearby: ${error}`, "error");
      }
    },
  );

  return (
    <Stack spacing={2}>
      <NearbyStatus
        isAndroid={isAndroid}
        status={status}
        starting={starting}
        onStart={startNearby}
        onRefresh={refreshState}
      />

      <FileField
        selection={selection}
        disabled={busy}
        dropActive={isDragging && hoveredDeviceId === null}
        onSelectFile={() => pickOrSend("file")}
        onSelectFolder={() => pickOrSend("folder")}
        onClear={() => setSelection(null)}
      />

      <Stack spacing={1}>
        <Typography variant="subtitle1" component="h2">
          Nearby Devices
        </Typography>
        {peers.length === 0 ? (
          <Alert severity="info">
            {status?.running
              ? "Scanning for nearby Flying devices via Bluetooth…"
              : "Enable Nearby discovery to see devices around you."}
          </Alert>
        ) : (
          peers.map((peer) => (
            <DeviceCard
              key={peer.deviceId}
              ref={(el) => {
                cardRefs.current[peer.deviceId] = el;
              }}
              peer={peer}
              transfer={transfers[peer.deviceId]}
              busy={busy}
              isDropTarget={hoveredDeviceId === peer.deviceId}
              onSend={() => pickOrSend("file", peer.deviceId)}
            />
          ))
        )}
      </Stack>
    </Stack>
  );
}

export default NearbyPage;
