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
import FileIcon from "@mui/icons-material/InsertDriveFile";
import { listen } from "@tauri-apps/api/event";
import { useSnackbar } from "../hooks";

interface Transfer {
  senderName: string;
  fileName: string;
  status: "connecting" | "transferring" | "completed" | "rejected" | "error";
  progress: number | null;
  channel: string | null;
  message: string | null;
}

export default function NearbyDialog() {
  const [transfer, setTransfer] = useState<Transfer | null>(null);
  const { showSnackbar } = useSnackbar();

  useEffect(() => {
    let active = true;
    const unlisten = listen<Transfer>("nearby-receive-status", ({ payload }) => {
      if (!active || payload.status === "rejected") return;
      setTransfer(payload);
      if (payload.status === "completed") {
        showSnackbar(`Received ${payload.fileName}`, "success");
      } else if (payload.status === "error") {
        showSnackbar(payload.message || "Incoming transfer failed", "error");
      }
    });
    return () => {
      active = false;
      unlisten.then((stop) => stop());
    };
  }, [showSnackbar]);

  if (!transfer) return null;

  const { senderName, fileName, status, progress, channel, message } = transfer;
  const finished = status === "completed" || status === "error";
  const close = () => setTransfer(null);

  return (
    <Dialog open onClose={finished ? close : undefined} fullWidth maxWidth="xs">
      <DialogTitle>Incoming Transfer</DialogTitle>
      <DialogContent>
        <Stack spacing={1.5} sx={{ pt: 0.5 }}>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap">
            <Typography variant="body2" color="text.secondary">
              From <strong>{senderName}</strong>
            </Typography>
            {channel === "hotspot" && (
              <Chip label="Hotspot Direct" size="small" color="primary" />
            )}
          </Stack>
          <Stack direction="row" spacing={1} alignItems="center">
            <FileIcon color="primary" />
            <Typography variant="subtitle1" noWrap title={fileName}>
              {fileName}
            </Typography>
          </Stack>
          {status === "connecting" && (
            <Stack spacing={0.5}>
              <Typography variant="body2" color="text.secondary">
                {message || "Connecting via temporary hotspot…"}
              </Typography>
              <LinearProgress />
            </Stack>
          )}
          {status === "transferring" && (
            <Stack spacing={0.5}>
              <Typography variant="body2" color="text.secondary">
                Receiving… {progress ?? 0}%
              </Typography>
              <LinearProgress variant="determinate" value={progress ?? 0} />
            </Stack>
          )}
          {status === "completed" && (
            <Alert severity="success">{message || "Transfer complete"}</Alert>
          )}
          {status === "error" && (
            <Alert severity="error">{message || "Receive failed"}</Alert>
          )}
        </Stack>
      </DialogContent>
      {finished && (
        <DialogActions>
          <Button variant="contained" onClick={close}>
            Close
          </Button>
        </DialogActions>
      )}
    </Dialog>
  );
}
