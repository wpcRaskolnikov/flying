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
import {
  Folder as FolderIcon,
  InsertDriveFile as FileIcon,
} from "@mui/icons-material";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useSnackbar } from "../hooks";
import type {
  IncomingTransferRequest,
  NearbyReceiveStatusEvent,
} from "../types";

function formatBytes(bytes: number): string {
  if (bytes <= 0) return "";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  return `${value.toFixed(unitIdx === 0 ? 0 : 1)} ${units[unitIdx]}`;
}

function IncomingTransferDialog() {
  const [request, setRequest] = useState<IncomingTransferRequest | null>(null);
  const [receiveStatus, setReceiveStatus] =
    useState<NearbyReceiveStatusEvent | null>(null);
  const [responding, setResponding] = useState(false);
  const { showSnackbar } = useSnackbar();

  useEffect(() => {
    let active = true;
    const unlisteners: Array<() => void> = [];

    listen<IncomingTransferRequest>("incoming-transfer-request", (event) => {
      if (!active) return;
      setRequest(event.payload);
      setReceiveStatus(null);
      setResponding(false);
    }).then((unlisten) => {
      if (active) unlisteners.push(unlisten);
      else unlisten();
    });

    listen<NearbyReceiveStatusEvent>("nearby-receive-status", (event) => {
      if (!active) return;
      const status = event.payload;
      if (status.status === "rejected") {
        setRequest((curr) =>
          curr?.requestId === status.requestId ? null : curr,
        );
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

  const handleRespond = async (accept: boolean) => {
    if (!request) return;
    setResponding(true);
    try {
      await invoke("respond_incoming_transfer", {
        requestId: request.requestId,
        accept,
      });
      if (!accept) {
        setRequest(null);
        setReceiveStatus(null);
      }
    } catch (error) {
      showSnackbar(`Failed to respond: ${error}`, "error");
      setRequest(null);
      setReceiveStatus(null);
    } finally {
      setResponding(false);
    }
  };

  const handleClose = () => {
    setRequest(null);
    setReceiveStatus(null);
  };

  const open = request !== null || receiveStatus !== null;
  const isInProgress =
    receiveStatus?.status === "connecting" ||
    receiveStatus?.status === "transferring";
  const isFinished =
    receiveStatus?.status === "completed" || receiveStatus?.status === "error";

  const displayName = receiveStatus?.fileName ?? request?.fileName ?? "";
  const displaySender = receiveStatus?.senderName ?? request?.senderName ?? "";
  const formattedSize = request ? formatBytes(request.totalSize) : "";
  const channelLabel =
    receiveStatus?.channel === "lan"
      ? "LAN Direct"
      : receiveStatus?.channel === "hotspot"
        ? "Hotspot Direct"
        : null;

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
              From <strong>{displaySender}</strong>
            </Typography>
            {request?.senderOs && (
              <Chip label={request.senderOs} size="small" variant="outlined" />
            )}
            {channelLabel && (
              <Chip label={channelLabel} size="small" color="primary" />
            )}
          </Stack>

          <Stack direction="row" spacing={1} alignItems="center">
            {request?.isFolder ? (
              <FolderIcon color="primary" />
            ) : (
              <FileIcon color="primary" />
            )}
            <Typography variant="subtitle1" noWrap title={displayName}>
              {displayName}
            </Typography>
          </Stack>

          {formattedSize && (
            <Typography variant="caption" color="text.secondary">
              Size: {formattedSize}
            </Typography>
          )}

          {receiveStatus?.status === "connecting" && (
            <Stack spacing={0.5}>
              <Typography variant="body2" color="text.secondary">
                Connecting over local network…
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
        {!receiveStatus && request && (
          <>
            <Button
              color="error"
              disabled={responding}
              onClick={() => handleRespond(false)}
            >
              Decline
            </Button>
            <Button
              variant="contained"
              disabled={responding}
              onClick={() => handleRespond(true)}
            >
              Accept
            </Button>
          </>
        )}
        {isInProgress && (
          <Button disabled>Receiving…</Button>
        )}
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
