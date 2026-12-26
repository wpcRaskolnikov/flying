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
  const {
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
  } = useNearby();
  const [selection, setSelection] = useState<PickedEntity | null>(null);
  const cardRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const { showSnackbar } = useSnackbar();

  function getDropTarget(position: PhysicalPosition) {
    const dpr = window.devicePixelRatio || 1;
    const x = position.x / dpr;
    const y = position.y / dpr;
    for (const [bleAddress, card] of Object.entries(cardRefs.current)) {
      if (!card) continue;
      const rect = card.getBoundingClientRect();
      if (
        x >= rect.left &&
        x <= rect.right &&
        y >= rect.top &&
        y <= rect.bottom
      ) {
        return bleAddress;
      }
    }
    return null;
  }

  const { isDragging, targetId: hoveredAddress } = useFileDrop(active, setSelection, {
    getTarget: getDropTarget,
    onTargetDrop: (bleAddress, file) => sendToPeer(bleAddress, file.pathOrUri),
  });

  const { pending: busy, run: pickOrSend } = useAsyncAction(
    async (kind: "file" | "folder", bleAddress?: string) => {
      try {
        const item =
          (bleAddress === undefined ? null : selection) ??
          (await (kind === "file" ? pickFile() : pickFolder()));
        if (!item) return;

        setSelection(item);
        if (bleAddress !== undefined) {
          await sendToPeer(bleAddress, item.pathOrUri);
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
        dropActive={isDragging && hoveredAddress === null}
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
              key={peer.bleAddress}
              ref={(el) => {
                cardRefs.current[peer.bleAddress] = el;
              }}
              peer={peer}
              transfer={transfers[peer.bleAddress]}
              busy={busy}
              cancelling={cancelling}
              isDropTarget={hoveredAddress === peer.bleAddress}
              onSend={() => pickOrSend("file", peer.bleAddress)}
              onCancel={cancelTransfer}
            />
          ))
        )}
      </Stack>
    </Stack>
  );
}

export default NearbyPage;
