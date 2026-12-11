import { useState } from "react";
import {
  Alert,
  Box,
  Button,
  Card,
  CardActionArea,
  Chip,
  IconButton,
  LinearProgress,
  Paper,
  Stack,
  Typography,
} from "@mui/material";
import {
  Close as CloseIcon,
  DevicesOther as DeviceIcon,
  Computer as DesktopIcon,
  FolderOpen as FolderIcon,
  InsertDriveFile as FileIcon,
  Smartphone as MobileIcon,
} from "@mui/icons-material";
import { invoke } from "@tauri-apps/api/core";
import { useSnackbar } from "../hooks";
import type { PickedEntity } from "../types";

type NearbyTransfer =
  | { status: "waiting" }
  | { status: "transferring"; progress: number }
  | { status: "completed" }
  | { status: "rejected" }
  | { status: "error"; message: string };

export interface NearbyPeer {
  deviceId: string;
  name: string;
  kind: "desktop" | "mobile" | "unknown";
  discovery: readonly ("BLE" | "LAN")[];
  transfer?: NearbyTransfer;
}

interface NearbyPageProps {
  peers?: readonly NearbyPeer[];
  onSend?: (deviceId: string, fileUri: string) => Promise<void>;
}

const deviceIcons = { desktop: DesktopIcon, mobile: MobileIcon, unknown: DeviceIcon };

function TransferStatus({ transfer }: { transfer: NearbyTransfer }) {
  const labels = {
    waiting: "Waiting for confirmation…",
    transferring: "Transferring…",
    completed: "Transfer complete",
    rejected: "Transfer declined",
    error: "Transfer failed",
  };

  return (
    <Stack spacing={0.5} role="status">
      <Typography variant="body2" color={transfer.status === "error" ? "error" : "text.secondary"}>
        {labels[transfer.status]}
        {transfer.status === "transferring" && ` ${transfer.progress}%`}
        {transfer.status === "error" && `: ${transfer.message}`}
      </Typography>
      {transfer.status === "transferring" && (
        <LinearProgress
          aria-label="Transfer progress"
          variant="determinate"
          value={transfer.progress}
        />
      )}
    </Stack>
  );
}

function NearbyPage({ peers, onSend }: NearbyPageProps) {
  const [selection, setSelection] = useState<PickedEntity | null>(null);
  const [busy, setBusy] = useState(false);
  const { showSnackbar } = useSnackbar();

  const pickOrSend = async (kind: "file" | "folder", deviceId?: string) => {
    setBusy(true);
    try {
      const item =
        (deviceId === undefined ? null : selection) ??
        (await invoke<PickedEntity | null>(kind === "file" ? "pick_file" : "pick_folder"));
      if (!item) return;

      setSelection(item);
      if (deviceId !== undefined && onSend) {
        await onSend(deviceId, item.pathOrUri);
      }
    } catch (error) {
      showSnackbar(`Nearby: ${error}`, "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Stack spacing={2}>
      <Box>
        <Typography variant="h6" component="h1">Nearby Transfer</Typography>
        <Typography variant="body2" color="text.secondary">
          Choose a file or folder, then select a nearby device to send it.
        </Typography>
      </Box>

      <Paper variant="outlined" sx={{ p: 2 }}>
        <Stack spacing={1}>
          <Stack direction="row" spacing={1} alignItems="center">
            <Typography noWrap title={selection?.name} sx={{ flex: 1 }}>
              {selection?.name ?? "No file or folder selected"}
            </Typography>
            {selection && (
              <IconButton
                aria-label="Clear selection"
                size="small"
                disabled={busy}
                onClick={() => setSelection(null)}
              >
                <CloseIcon fontSize="small" />
              </IconButton>
            )}
          </Stack>
          <Stack direction="row" sx={{ flexWrap: "wrap", gap: 1 }}>
            <Button variant="outlined" startIcon={<FileIcon />} disabled={busy} onClick={() => pickOrSend("file")}>
              Select file
            </Button>
            <Button variant="outlined" startIcon={<FolderIcon />} disabled={busy} onClick={() => pickOrSend("folder")}>
              Select folder
            </Button>
          </Stack>
        </Stack>
      </Paper>

      <Stack spacing={1}>
        <Typography variant="subtitle1" component="h2">Nearby Devices</Typography>
        {peers === undefined ? (
          <Alert severity="info">Nearby discovery and direct transfer are not available yet.</Alert>
        ) : peers.length === 0 ? (
          <Alert severity="info">No nearby devices found.</Alert>
        ) : (
          peers.map((peer) => {
            const Icon = deviceIcons[peer.kind];
            const transferActive =
              peer.transfer?.status === "waiting" || peer.transfer?.status === "transferring";
            return (
              <Card key={peer.deviceId} variant="outlined">
                <CardActionArea
                  disabled={busy || transferActive || !onSend}
                  onClick={() => pickOrSend("file", peer.deviceId)}
                  sx={{ p: 2 }}
                >
                  <Stack spacing={1}>
                    <Stack direction="row" spacing={1} alignItems="center">
                      <Icon color="primary" />
                      <Typography noWrap title={peer.name}>{peer.name}</Typography>
                    </Stack>
                    <Stack direction="row" spacing={0.5}>
                      {peer.discovery.map((source) => <Chip key={source} label={source} size="small" />)}
                    </Stack>
                  </Stack>
                </CardActionArea>
                {peer.transfer && (
                  <Box sx={{ px: 2, pb: 2 }}>
                    <TransferStatus transfer={peer.transfer} />
                  </Box>
                )}
              </Card>
            );
          })
        )}
      </Stack>
    </Stack>
  );
}

export default NearbyPage;
