import { useEffect, useState } from "react";
import {
  Alert,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  LinearProgress,
  Stack,
  Typography,
} from "@mui/material";
import { InsertDriveFile as FileIcon } from "@mui/icons-material";
import { listen } from "@tauri-apps/api/event";
import { useSnackbar } from "../hooks";
import type { NearbyReceiveStatusEvent } from "../types";

/**
 * Displays live progress and completion status for accepted incoming Nearby transfers.
 * Confirmation (Accept / Decline) is handled globally via `tauri-plugin-notification`.
 */
function IncomingTransferDialog() {
  const [receiveStatus, setReceiveStatus] =
    useState<NearbyReceiveStatusEvent | null>(null);
  const { showSnackbar } = useSnackbar();

  useEffect(() => {
    let active = true;
    const unlisteners: Array<() => void> = [];

    listen<NearbyReceiveStatusEvent>("nearby-receive-status", (event) => {
      if (!active) return;
      const status = event.payload;
      if (status.status === "rejected") {
        setReceiveStatus((curr) =>
          curr?.requestId === status.requestId ? null : curr,
        );
        return;
      }

      setReceiveStatus(status);
      if (status.status === "completed") {
        showSnackbar(`Received ${status.fileName}`, "success");
      } else if (status.status === "error") {
        showSnackbar(status.message || "Incoming transfer failed", "error");
      }
    }).then((unlisten) => {
      if (active) unlisteners.push(unlisten);
      else unlisten();
    });

    return () => {
      active = false;
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  }, [showSnackbar]);

  const handleClose = () => {
    setReceiveStatus(null);
  };

  const open = receiveStatus !== null;
  const isInProgress =
    receiveStatus?.status === "connecting" ||
    receiveStatus?.status === "transferring";
  const isFinished =
    receiveStatus?.status === "completed" || receiveStatus?.status === "error";

  const channelLabel =
    receiveStatus?.channel === "hotspot" ? "Hotspot Direct" : null;

  return (
    <Dialog
      open={open}
      onClose={isFinished ? handleClose : undefined}
      fullWidth
      maxWidth="xs"
    >
      <DialogTitle>Incoming Transfer</DialogTitle>
      <DialogContent>
        <Stack spacing={1.5} sx={{ pt: 0.5 }}>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap">
            <Typography variant="body2" color="text.secondary">
              From <strong>{receiveStatus?.senderName ?? ""}</strong>
            </Typography>
            {channelLabel && (
              <Chip label={channelLabel} size="small" color="primary" />
            )}
          </Stack>

          <Stack direction="row" spacing={1} alignItems="center">
            <FileIcon color="primary" />
            <Typography
              variant="subtitle1"
              noWrap
              title={receiveStatus?.fileName ?? ""}
            >
              {receiveStatus?.fileName ?? ""}
            </Typography>
          </Stack>

          {receiveStatus?.status === "connecting" && (
            <Stack spacing={0.5}>
              <Typography variant="body2" color="text.secondary">
                {receiveStatus.message || "Connecting via temporary hotspot…"}
              </Typography>
              <LinearProgress />
            </Stack>
          )}

          {receiveStatus?.status === "transferring" && (
            <Stack spacing={0.5}>
              <Typography variant="body2" color="text.secondary">
                Receiving… {receiveStatus.progress ?? 0}%
              </Typography>
              <LinearProgress
                variant="determinate"
                value={receiveStatus.progress ?? 0}
              />
            </Stack>
          )}

          {receiveStatus?.status === "completed" && (
            <Alert severity="success">
              {receiveStatus.message || "Transfer complete"}
            </Alert>
          )}

          {receiveStatus?.status === "error" && (
            <Alert severity="error">
              {receiveStatus.message || "Receive failed"}
            </Alert>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        {isInProgress && <Button disabled>Receiving…</Button>}
        {isFinished && (
          <Button variant="contained" onClick={handleClose}>
            Close
          </Button>
        )}
      </DialogActions>
    </Dialog>
  );
}

export default IncomingTransferDialog;
