import { useEffect, useState } from "react";
import Alert from "@mui/material/Alert";
import Button from "@mui/material/Button";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogTitle from "@mui/material/DialogTitle";
import LinearProgress from "@mui/material/LinearProgress";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";
import FileIcon from "@mui/icons-material/InsertDriveFile";
import StopIcon from "@mui/icons-material/Stop";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useAsyncAction, useSnackbar } from "../hooks";

const CANCELLED_MESSAGE = "Nearby transfer cancelled";

interface Transfer {
  senderName: string;
  fileName: string;
  status: "connecting" | "transferring" | "completed" | "rejected" | "error";
  progress: number | null;
  message: string | null;
}

export default function NearbyDialog() {
  const [transfer, setTransfer] = useState<Transfer | null>(null);
  const { showSnackbar } = useSnackbar();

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
    const unlisten = listen<Transfer>("nearby-receive-status", ({ payload }) => {
      if (!active || payload.status === "rejected") return;
      setTransfer(payload);
      if (payload.status === "completed") {
        showSnackbar(`Received ${payload.fileName}`, "success");
      } else if (payload.status === "error") {
        const cancelled = payload.message === CANCELLED_MESSAGE;
        showSnackbar(
          cancelled
            ? "Transfer cancelled"
            : payload.message || "Incoming transfer failed",
          cancelled ? "info" : "error",
        );
      }
    });
    return () => {
      active = false;
      unlisten.then((stop) => stop());
    };
  }, [showSnackbar]);

  if (!transfer) return null;

  const { senderName, fileName, status, progress, message } = transfer;
  const finished = status === "completed" || status === "error";
  const cancelled = status === "error" && message === CANCELLED_MESSAGE;
  const close = () => setTransfer(null);

  return (
    <Dialog open onClose={finished ? close : undefined} fullWidth maxWidth="xs">
      <DialogTitle>Incoming Transfer</DialogTitle>
      <DialogContent>
        <Stack spacing={1.5} sx={{ pt: 0.5 }}>
          <Typography variant="body2" color="text.secondary">
            From <strong>{senderName}</strong>
          </Typography>
          <Stack direction="row" spacing={1} alignItems="center">
            <FileIcon color="primary" />
            <Typography
              variant="subtitle1"
              noWrap
              title={fileName}
              sx={{ flex: 1, minWidth: 0 }}
            >
              {fileName}
            </Typography>
          </Stack>
          {status === "connecting" ? (
            <Stack spacing={0.75}>
              <Typography variant="body2" color="text.secondary">
                {message || "Connecting via temporary hotspot…"}
              </Typography>
              <LinearProgress sx={{ borderRadius: 1 }} />
            </Stack>
          ) : null}
          {status === "transferring" ? (
            <Stack spacing={0.75}>
              <Typography variant="body2" color="text.secondary">
                Receiving… {progress ?? 0}%
              </Typography>
              <LinearProgress
                variant="determinate"
                value={progress ?? 0}
                sx={{ borderRadius: 1 }}
              />
            </Stack>
          ) : null}
          {status === "completed" ? (
            <Alert severity="success">{message || "Transfer complete"}</Alert>
          ) : null}
          {status === "error" ? (
            <Alert severity={cancelled ? "info" : "error"}>
              {cancelled ? "Transfer cancelled" : message || "Receive failed"}
            </Alert>
          ) : null}
        </Stack>
      </DialogContent>
      <DialogActions>
        {finished ? (
          <Button variant="contained" onClick={close}>
            Close
          </Button>
        ) : (
          <Button
            color="error"
            variant="outlined"
            startIcon={<StopIcon />}
            disabled={status !== "transferring" || cancelling}
            onClick={cancelTransfer}
          >
            Cancel
          </Button>
        )}
      </DialogActions>
    </Dialog>
  );
}
