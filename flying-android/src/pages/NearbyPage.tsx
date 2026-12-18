import { useCallback, useEffect, useRef, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Card,
  CardActionArea,
  Chip,
  CircularProgress,
  IconButton,
  LinearProgress,
  Paper,
  Stack,
  Typography,
} from "@mui/material";
import {
  Bluetooth as BluetoothIcon,
  BluetoothSearching as BluetoothSearchingIcon,
  Close as CloseIcon,
  Computer as DesktopIcon,
  DevicesOther as DeviceIcon,
  FolderOpen as FolderIcon,
  InsertDriveFile as FileIcon,
  Layers as OverlayIcon,
  Refresh as RefreshIcon,
  Smartphone as MobileIcon,
} from "@mui/icons-material";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { platform } from "@tauri-apps/plugin-os";
import { useSnackbar } from "../hooks";
import type {
  NearbyDeviceKind,
  NearbyPeerDto,
  NearbySendStatusEvent,
  NearbyServiceState,
  PickedEntity,
} from "../types";

type NearbyTransfer = {
  status: NearbySendStatusEvent["status"];
  progress: number;
  channel: string | null;
  message: string | null;
};

const deviceIcons: Record<NearbyDeviceKind, typeof DeviceIcon> = {
  desktop: DesktopIcon,
  mobile: MobileIcon,
  unknown: DeviceIcon,
};

function basenameFromPath(filePath: string): string {
  const normalized = filePath.replace(/\\/g, "/").replace(/\/+$/, "");
  const idx = normalized.lastIndexOf("/");
  return idx >= 0 ? normalized.slice(idx + 1) : normalized;
}

function TransferStatus({ transfer }: { transfer: NearbyTransfer }) {
  const labels: Record<NearbyTransfer["status"], string> = {
    waiting: "Waiting for confirmation…",
    connecting: transfer.message || "Connecting via hotspot…",
    transferring: "Transferring…",
    completed: "Transfer complete",
    rejected: "Transfer declined",
    error: "Transfer failed",
  };

  const channelLabel =
    transfer.channel === "hotspot" ? "Hotspot Direct" : null;

  return (
    <Stack spacing={0.5} role="status">
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap">
        <Typography
          variant="body2"
          color={transfer.status === "error" ? "error" : "text.secondary"}
        >
          {labels[transfer.status]}
          {transfer.status === "transferring" && ` ${transfer.progress}%`}
          {transfer.status === "error" &&
            transfer.message &&
            `: ${transfer.message}`}
        </Typography>
        {channelLabel && (
          <Chip label={channelLabel} size="small" color="primary" variant="outlined" />
        )}
      </Stack>
      {transfer.status === "connecting" && <LinearProgress />}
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

const BACKGROUND_TIP_DISMISSED = "nearby:background-tip-dismissed:v1";

function BackgroundTip({ status }: { status: NearbyServiceState["backgroundStatus"] }) {
  const { showSnackbar } = useSnackbar();
  const [hidden, setHidden] = useState(() => {
    try {
      return localStorage.getItem(BACKGROUND_TIP_DISMISSED) === "1";
    } catch {
      return false;
    }
  });

  const dismiss = () => {
    setHidden(true);
    try {
      localStorage.setItem(BACKGROUND_TIP_DISMISSED, "1");
    } catch {
      // Still allow dismissal for this visit if WebView storage is unavailable.
    }
  };

  const openSettings = async () => {
    try {
      await invoke("nearby_open_background_settings");
    } catch (error) {
      showSnackbar(`Failed to open app settings: ${error}`, "error");
    }
  };

  const settingsButton = (
    <Button size="small" onClick={openSettings}>
      Open app settings
    </Button>
  );

  if (hidden) {
    return (
      <Stack direction="row" sx={{ flexWrap: "wrap", gap: 1 }}>
        <Button size="small" onClick={() => setHidden(false)}>
          Background tips
        </Button>
        {settingsButton}
      </Stack>
    );
  }

  const isVivo = /vivo|iqoo/i.test(status?.manufacturer ?? "");
  const exempt = status?.ignoringBatteryOptimizations;
  const restricted = status?.backgroundRestricted;

  return (
    <Alert
      severity={restricted ? "warning" : "info"}
      onClose={dismiss}
      closeText="Dismiss background tips"
    >
      <Stack spacing={1} alignItems="flex-start">
        <Typography variant="subtitle2">Keep Nearby running in the background</Typography>
        <Typography variant="body2">
          Your phone may pause incoming requests when you switch apps or lock
          the screen, even if Android reports no restrictions.
        </Typography>
        <Typography variant="body2">
          {isVivo
            ? "On vivo or iQOO, go to Settings → Battery → Background power consumption management → Flying → Allow high background power consumption."
            : "In Flying’s app settings, open Battery and allow unrestricted background use."}
        </Typography>
        <Typography variant="caption">
          Android battery optimization: {exempt == null ? "unknown" : exempt ? "off" : "on"}.
          {" "}Background restriction: {restricted == null ? "unknown" : restricted ? "on" : "off"}.
        </Typography>
        {settingsButton}
      </Stack>
    </Alert>
  );
}

function NearbyPage() {
  const [serviceState, setServiceState] = useState<NearbyServiceState | null>(
    null,
  );
  const [peers, setPeers] = useState<NearbyPeerDto[]>([]);
  const [transfers, setTransfers] = useState<Record<string, NearbyTransfer>>(
    {},
  );
  const [selection, setSelection] = useState<PickedEntity | null>(null);
  const [busy, setBusy] = useState(false);
  const [starting, setStarting] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [hoveredDeviceId, setHoveredDeviceId] = useState<string | null>(null);
  const [isAndroid] = useState(() => {
    try {
      return platform() === "android";
    } catch {
      return false;
    }
  });
  const cardRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const { showSnackbar } = useSnackbar();

  const refreshState = useCallback(async () => {
    try {
      const state = await invoke<NearbyServiceState>("nearby_get_state");
      setServiceState(state);
      setPeers(state.peers);
    } catch (error) {
      console.error("Failed to fetch nearby state:", error);
    }
  }, []);

  const handleStartNearby = useCallback(async () => {
    setStarting(true);
    try {
      const state = await invoke<NearbyServiceState>("nearby_start");
      setServiceState(state);
      setPeers(state.peers);
      showSnackbar("Nearby BLE discovery started", "success");
    } catch (error) {
      showSnackbar(`Failed to start Nearby: ${error}`, "error");
      await refreshState();
    } finally {
      setStarting(false);
    }
  }, [refreshState, showSnackbar]);

  const handleOpenOverlaySettings = useCallback(async () => {
    try {
      await invoke("nearby_open_overlay_settings");
      await refreshState();
    } catch (error) {
      showSnackbar(`Failed to open overlay settings: ${error}`, "error");
    }
  }, [refreshState, showSnackbar]);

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

    // Desktop drag-and-drop support onto window or specific peer card
    try {
      const webview = getCurrentWebview();
      webview
        .onDragDropEvent((event) => {
          if (!active) return;
          const payload = event.payload;
          if (payload.type === "enter" || payload.type === "over") {
            setIsDragging(true);
            const pos = payload.position;
            const dpr = window.devicePixelRatio || 1;
            const x = pos.x / dpr;
            const y = pos.y / dpr;
            let hitId: string | null = null;
            for (const [devId, el] of Object.entries(cardRefs.current)) {
              if (!el) continue;
              const rect = el.getBoundingClientRect();
              if (
                x >= rect.left &&
                x <= rect.right &&
                y >= rect.top &&
                y <= rect.bottom
              ) {
                hitId = devId;
                break;
              }
            }
            setHoveredDeviceId(hitId);
          } else if (payload.type === "leave") {
            setIsDragging(false);
            setHoveredDeviceId(null);
          } else if (payload.type === "drop") {
            setIsDragging(false);
            const targetId = (() => {
              const pos = payload.position;
              const dpr = window.devicePixelRatio || 1;
              const x = pos.x / dpr;
              const y = pos.y / dpr;
              for (const [devId, el] of Object.entries(cardRefs.current)) {
                if (!el) continue;
                const rect = el.getBoundingClientRect();
                if (
                  x >= rect.left &&
                  x <= rect.right &&
                  y >= rect.top &&
                  y <= rect.bottom
                ) {
                  return devId;
                }
              }
              return null;
            })();
            setHoveredDeviceId(null);

            const firstPath = payload.paths?.[0];
            if (!firstPath) return;
            const entity: PickedEntity = {
              pathOrUri: firstPath,
              name: basenameFromPath(firstPath),
            };
            setSelection(entity);
            if (targetId) {
              void sendToPeer(targetId, entity.pathOrUri);
            }
          }
        })
        .then((unlisten) => {
          if (active) unlisteners.push(unlisten);
          else unlisten();
        })
        .catch(() => {
          // Ignore on platforms where drag-drop events aren't supported
        });
    } catch {
      // Ignore if webview API is unavailable
    }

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
  }, [isAndroid, refreshState, sendToPeer, showSnackbar]);

  const pickOrSend = async (kind: "file" | "folder", deviceId?: string) => {
    setBusy(true);
    try {
      const item =
        (deviceId === undefined ? null : selection) ??
        (await invoke<PickedEntity | null>(
          kind === "file" ? "pick_file" : "pick_folder",
        ));
      if (!item) return;

      setSelection(item);
      if (deviceId !== undefined) {
        await sendToPeer(deviceId, item.pathOrUri);
      }
    } catch (error) {
      showSnackbar(`Nearby: ${error}`, "error");
    } finally {
      setBusy(false);
    }
  };

  const isRunning = serviceState?.running ?? false;

  return (
    <Stack spacing={2}>
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 1,
          flexWrap: "wrap",
        }}
      >
        <Box>
          <Typography variant="h6" component="h1">
            Nearby Transfer
          </Typography>
          <Typography variant="body2" color="text.secondary">
            {serviceState
              ? isRunning
                ? `Visible as "${serviceState.deviceName}" via Bluetooth`
                : `Device name: ${serviceState.deviceName}`
              : "Discovering nearby Flying devices via Bluetooth…"}
          </Typography>
        </Box>
        <Stack direction="row" spacing={1} alignItems="center">
          <Chip
            icon={
              isRunning ? (
                <BluetoothSearchingIcon fontSize="small" />
              ) : (
                <BluetoothIcon fontSize="small" />
              )
            }
            label={isRunning ? "BLE Active" : "BLE Inactive"}
            color={isRunning ? "primary" : "default"}
            size="small"
            variant={isRunning ? "filled" : "outlined"}
          />
          {isAndroid && !serviceState?.overlayGranted && (
            <IconButton
              size="small"
              onClick={handleOpenOverlaySettings}
              title="Display over other apps (background popup) settings"
              aria-label="Overlay popup settings"
            >
              <OverlayIcon fontSize="small" />
            </IconButton>
          )}
          <IconButton
            size="small"
            onClick={refreshState}
            title="Refresh status"
            aria-label="Refresh status"
          >
            <RefreshIcon fontSize="small" />
          </IconButton>
        </Stack>
      </Box>

      {serviceState && !serviceState.running && (
        <Alert
          severity={serviceState.error ? "warning" : "info"}
          action={
            <Button
              color="inherit"
              size="small"
              disabled={starting}
              onClick={handleStartNearby}
            >
              {starting ? (
                <CircularProgress size={16} color="inherit" />
              ) : !serviceState.permissionsGranted ? (
                "Grant Permissions"
              ) : (
                "Enable"
              )}
            </Button>
          }
        >
          {!serviceState.permissionsGranted
            ? "Bluetooth permissions are required to discover nearby devices."
            : !serviceState.bluetoothEnabled
              ? "Please turn on Bluetooth, then click Enable."
              : serviceState.error
                ? serviceState.error
                : "Nearby discovery is currently paused."}
        </Alert>
      )}

      {isAndroid &&
        serviceState &&
        serviceState.running &&
        !serviceState.overlayGranted && (
          <Alert
            severity="info"
            action={
              <Button
                color="inherit"
                size="small"
                onClick={handleOpenOverlaySettings}
              >
                Enable
              </Button>
            }
          >
            Allow &quot;Display over other apps&quot; to show incoming transfer
            popups on your home screen.
          </Alert>
        )}

      {isAndroid && serviceState?.running && (
        <BackgroundTip status={serviceState.backgroundStatus} />
      )}

      <Paper
        variant="outlined"
        sx={{
          p: 2,
          borderStyle: isDragging && !hoveredDeviceId ? "dashed" : "solid",
          borderColor:
            isDragging && !hoveredDeviceId ? "primary.main" : "divider",
          bgcolor:
            isDragging && !hoveredDeviceId ? "action.hover" : "background.paper",
        }}
      >
        <Stack spacing={1}>
          <Stack direction="row" spacing={1} alignItems="center">
            <Typography noWrap title={selection?.name} sx={{ flex: 1 }}>
              {selection?.name ??
                (isDragging
                  ? "Drop file here to select…"
                  : "No file or folder selected")}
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
            <Button
              variant="outlined"
              startIcon={<FileIcon />}
              disabled={busy}
              onClick={() => pickOrSend("file")}
            >
              Select file
            </Button>
            <Button
              variant="outlined"
              startIcon={<FolderIcon />}
              disabled={busy}
              onClick={() => pickOrSend("folder")}
            >
              Select folder
            </Button>
          </Stack>
        </Stack>
      </Paper>

      <Stack spacing={1}>
        <Typography variant="subtitle1" component="h2">
          Nearby Devices
        </Typography>
        {peers.length === 0 ? (
          <Alert severity="info">
            {isRunning
              ? "Scanning for nearby Flying devices via Bluetooth…"
              : "Enable Nearby discovery to see devices around you."}
          </Alert>
        ) : (
          peers.map((peer) => {
            const Icon = deviceIcons[peer.kind] ?? DeviceIcon;
            const displayName =
              peer.manuName && peer.manuName !== peer.name
                ? peer.name === `Flying-${peer.deviceId.slice(0, 4)}`
                  ? peer.manuName
                  : `${peer.manuName} - ${peer.name}`
                : peer.name;
            const transfer = transfers[peer.deviceId];
            const transferActive =
              transfer?.status === "waiting" ||
              transfer?.status === "connecting" ||
              transfer?.status === "transferring";
            const isDropTarget = hoveredDeviceId === peer.deviceId;

            return (
              <Card
                key={peer.deviceId}
                ref={(el) => {
                  cardRefs.current[peer.deviceId] = el;
                }}
                variant="outlined"
                sx={{
                  borderColor: isDropTarget ? "primary.main" : undefined,
                  borderWidth: isDropTarget ? 2 : 1,
                  bgcolor: isDropTarget ? "action.hover" : undefined,
                }}
              >
                <CardActionArea
                  disabled={busy || transferActive}
                  onClick={() => pickOrSend("file", peer.deviceId)}
                  sx={{ p: 2 }}
                >
                  <Stack spacing={1}>
                    <Stack direction="row" spacing={1} alignItems="center">
                      <Icon color="primary" />
                      <Typography
                        noWrap
                        title={displayName}
                        sx={{ flex: 1, fontWeight: 500 }}
                      >
                        {displayName}
                      </Typography>
                      <Chip
                        label="BLE"
                        size="small"
                        variant="outlined"
                        color="primary"
                      />
                    </Stack>
                    {isDropTarget && (
                      <Typography variant="caption" color="primary">
                        Drop to send directly to {displayName}
                      </Typography>
                    )}
                  </Stack>
                </CardActionArea>
                {transfer && (
                  <Box sx={{ px: 2, pb: 2 }}>
                    <TransferStatus transfer={transfer} />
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
