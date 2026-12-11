import { useState } from "react";
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  LinearProgress,
  Stack,
  Typography,
} from "@mui/material";

import { openUrl } from "@tauri-apps/plugin-opener";
import { relaunch } from "@tauri-apps/plugin-process";
import { check, type Update } from "@tauri-apps/plugin-updater";
import { getAndroidUpdateUrl } from "./androidUpdate";

const isAndroid = /Android/i.test(navigator.userAgent);

type InstallStatus = "idle" | "downloading" | "installing" | "restarting";

export default function UpdateSection({ version }: { version: string }) {

  const [update, setUpdate] = useState<Update | null>(null);
  const [checking, setChecking] = useState(false);
  const [upToDate, setUpToDate] = useState(false);
  const [status, setStatus] = useState<InstallStatus>("idle");
  const [installed, setInstalled] = useState(false);
  const [progress, setProgress] = useState<number | null>(null);
  const [error, setError] = useState("");

  async function checkForUpdate() {
    setError("");
    setUpToDate(false);
    setChecking(true);
    try {
      if (isAndroid) {
        const url = await getAndroidUpdateUrl(version);
        if (url) await openUrl(url);
        else setUpToDate(true);
        return;
      }
      const available = await check();
      setUpdate(available);
      setUpToDate(available === null);
    } catch (err) {
      setError(`Could not check for updates: ${String(err)}`);
    } finally {
      setChecking(false);
    }
  }

  function dismissUpdate() {
    if (status !== "idle" || !update) return;
    void update.close().catch(console.error);
    setUpdate(null);
    setInstalled(false);
    setError("");
  }

  async function installUpdate() {
    if (!update || status !== "idle") return;
    setError("");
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
      setError(applied
        ? `Update installed, but restart failed. You can restart Flying manually. ${String(err)}`
        : `Could not install the update: ${String(err)}`);
    } finally {
      setStatus("idle");
    }
  }

  const busy = status !== "idle";

  return (
    <Stack spacing={1}>
      <Stack direction="row" alignItems="center" justifyContent="space-between" gap={1}>
        <Typography variant="subtitle1">About & Updates</Typography>
        <Button
          variant="outlined"
          size="small"
          disabled={checking || update !== null}
          onClick={checkForUpdate}
        >
          {checking ? "Checking…" : "Check for updates"}
        </Button>
      </Stack>
      <Typography variant="caption" color="text.secondary">
        Flying{version && ` v${version}`}
      </Typography>
      {upToDate && <Alert severity="success">You’re up to date.</Alert>}
      {!update && error && <Alert severity="error" sx={{ overflowWrap: "anywhere" }}>{error}</Alert>}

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
            {error && <Alert severity="error" sx={{ overflowWrap: "anywhere" }}>{error}</Alert>}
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
