import { useState } from "react";
import {

  Button,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  IconButton,
  LinearProgress,
  Stack,
  Tooltip,
  Typography,
} from "@mui/material";
import { Update as UpdateIcon } from "@mui/icons-material";
import { openUrl } from "@tauri-apps/plugin-opener";
import { platform } from "@tauri-apps/plugin-os";
import { relaunch } from "@tauri-apps/plugin-process";
import { check, type Update } from "@tauri-apps/plugin-updater";
import { useSnackbar } from "../hooks";
import { getAndroidUpdateUrl } from "./androidUpdate";


type InstallStatus = "idle" | "downloading" | "installing" | "restarting";

export default function UpdateSection({ version }: { version: string }) {
  const [update, setUpdate] = useState<Update | null>(null);
  const [checking, setChecking] = useState(false);

  const [status, setStatus] = useState<InstallStatus>("idle");
  const [installed, setInstalled] = useState(false);
  const [progress, setProgress] = useState<number | null>(null);
  const { showSnackbar } = useSnackbar();

  async function checkForUpdate() {
    setChecking(true);
    try {
      if (platform() === "android") {
        const url = await getAndroidUpdateUrl(version);
        if (url) await openUrl(url);
        else showSnackbar("You’re up to date.");
        return;
      }
      const available = await check();
      setUpdate(available);
      if (!available) showSnackbar("You’re up to date.");
    } catch (err) {
      showSnackbar(`Could not check for updates: ${String(err)}`, "error");
    } finally {
      setChecking(false);
    }
  }

  function dismissUpdate() {
    if (status !== "idle" || !update) return;
    void update.close().catch(console.error);
    setUpdate(null);
    setInstalled(false);
  }

  async function installUpdate() {
    if (!update || status !== "idle") return;
    setProgress(null);
    let applied = installed;
    try {
      if (!applied) {
        setStatus("downloading");
        let total = 0;
        let downloaded = 0;
        await update.downloadAndInstall((event) => {
          if (event.event === "Started") {
            total = event.data.contentLength ?? 0;
            setProgress(total > 0 ? 0 : null);
          } else if (event.event === "Progress") {
            downloaded += event.data.chunkLength;
            if (total > 0) setProgress(Math.min(100, (downloaded / total) * 100));
          } else {
            setStatus("installing");
            setProgress(null);
          }
        });
        applied = true;
        setInstalled(true);
      }
      setStatus("restarting");
      await relaunch();
    } catch (err) {
      showSnackbar(
        applied
          ? `Update installed, but restart failed. You can restart Flying manually. ${String(err)}`
          : `Could not install the update: ${String(err)}`,
        "error",
      );
    } finally {
      setStatus("idle");
    }
  }

  const busy = status !== "idle";

  return (
    <Stack spacing={1}>
      <Stack direction="row" alignItems="center" justifyContent="center" gap={0.5}>
        <Typography variant="body1" color="text.secondary">
          Flying{version && ` v${version}`}
        </Typography>
        <Tooltip title={checking ? "Checking for updates…" : "Check for updates"}>
          <span>
            <IconButton
              color="primary"
              aria-label={checking ? "Checking for updates" : "Check for updates"}
              disabled={checking || update !== null}
              onClick={checkForUpdate}
            >
              {checking ? (
                <CircularProgress size={24} aria-hidden />
              ) : (
                <UpdateIcon />
              )}
            </IconButton>
          </span>
        </Tooltip>
      </Stack>

      <Dialog open={update !== null} onClose={dismissUpdate} fullWidth maxWidth="sm">
        <DialogTitle>Flying v{update?.version} is available</DialogTitle>
        <DialogContent>
          <Stack spacing={2}>
            <Typography sx={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {update?.body || "No release notes were provided."}
            </Typography>

            {busy && (
              <Stack spacing={1}>
                <Typography variant="body2" role="status">
                  {status === "restarting" ? "Restarting…" : status === "installing" ? "Verifying and installing…" :
                    progress === null ? "Downloading…" : `Downloading… ${Math.floor(progress)}%`}
                </Typography>
                <LinearProgress
                  aria-label="Update progress"
                  variant={progress === null ? "indeterminate" : "determinate"}
                  value={progress ?? 0}
                />
              </Stack>
            )}

          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={dismissUpdate} disabled={busy}>{installed ? "Close" : "Later"}</Button>
          <Button variant="contained" onClick={installUpdate} disabled={busy}>
            {installed ? "Restart" : "Update and restart"}
          </Button>
        </DialogActions>
      </Dialog>
    </Stack>
  );
}
