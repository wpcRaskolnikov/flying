import { useCallback, useEffect, useRef, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Card,
  CardActionArea,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  IconButton,
  LinearProgress,
  Stack,
  Typography,
} from "@mui/material";
import {
  BatteryAlert as BatteryAlertIcon,
  BatteryStd as BatteryIcon,
  Bluetooth as BluetoothIcon,
  BluetoothSearching as BluetoothSearchingIcon,
  DevicesOther as DeviceIcon,
  Layers as OverlayIcon,
  Smartphone as MobileIcon,
} from "@mui/icons-material";
import { invoke } from "@tauri-apps/api/core";
import type { PhysicalPosition } from "@tauri-apps/api/dpi";
import { listen } from "@tauri-apps/api/event";
import { platform } from "@tauri-apps/plugin-os";
import { useAtom, useSetAtom } from "jotai";
import FileSelectionField from "../components/FileSelectionField";
import { useAsyncAction, useSnackbar } from "../hooks";
import { useFileDrop } from "../hooks/useFileDrop";
import {
  nearbyPeersAtom,
  nearbyStateAtom,
  refreshNearbyStateAtom,
} from "../store";
import type { PickedEntity } from "../contracts/filePicker";
import type {
  NearbyDeviceKind,
  NearbyPeerDto,
  NearbyServiceState,
} from "../contracts/nearby";

interface NearbySendStatusEvent {
  deviceId: string;
  requestId: string;
  status:
    | "waiting"
    | "connecting"
    | "transferring"
    | "completed"
    | "rejected"
    | "error";
  progress: number | null;
  channel: string | null;
  message: string | null;
}

type NearbyTransfer = {
  status: NearbySendStatusEvent["status"];
  progress: number;
  channel: string | null;
  message: string | null;
};

const deviceIcons: Record<NearbyDeviceKind, typeof DeviceIcon> = {
  mobile: MobileIcon,
  unknown: DeviceIcon,
};

function TransferStatus({ transfer }: { transfer: NearbyTransfer }) {
  const labels: Record<NearbyTransfer["status"], string> = {
    waiting: "Waiting for confirmation…",
    connecting: transfer.message || "Connecting via hotspot…",
    transferring: "Transferring…",
    completed: "Transfer complete",
    rejected: "Transfer declined",
    error: "Transfer failed",
  };

  const channelLabel = transfer.channel === "hotspot" ? "Hotspot Direct" : null;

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
          <Chip
            label={channelLabel}
            size="small"
            color="primary"
            variant="outlined"
          />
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

function NearbyPage({ active }: { active: boolean }) {
  const [serviceState, setServiceState] = useAtom(nearbyStateAtom);
  const [peers, setPeers] = useAtom(nearbyPeersAtom);
  const refreshState = useSetAtom(refreshNearbyStateAtom);
  const [transfers, setTransfers] = useState<Record<string, NearbyTransfer>>(
    {},
  );
  const [selection, setSelection] = useState<PickedEntity | null>(null);
  const [batteryTipsOpen, setBatteryTipsOpen] = useState(false);

  const [isAndroid] = useState(() => {
    try {
      return platform() === "android";
    } catch {
      return false;
    }
  });
  const cardRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const { showSnackbar } = useSnackbar();

  const { pending: starting, run: handleStartNearby } = useAsyncAction(
    async () => {
      try {
        const state = await invoke<NearbyServiceState>("nearby_start");
        setServiceState(state);
        if (state.running)
          showSnackbar("Nearby BLE discovery started", "success");
      } catch (error) {
        showSnackbar(`Failed to start Nearby: ${error}`, "error");
        await refreshState();
      }
    },
  );

  const handleOpenBackgroundSettings = async () => {
    try {
      await invoke("nearby_open_background_settings");
      setBatteryTipsOpen(false);
    } catch (error) {
      showSnackbar(`Failed to open app settings: ${error}`, "error");
    }
  };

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

  const getDropTarget = useCallback((position: PhysicalPosition) => {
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
  }, []);

  const handleFileDrop = useCallback(
    (item: PickedEntity, deviceId: string | null) => {
      setSelection(item);
      if (deviceId !== null) void sendToPeer(deviceId, item.pathOrUri);
    },
    [sendToPeer],
  );
  const { isDragging, targetId: hoveredDeviceId } = useFileDrop(
    active,
    handleFileDrop,
    getDropTarget,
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
  }, [isAndroid, refreshState, setPeers, showSnackbar]);

  const { pending: busy, run: pickOrSend } = useAsyncAction(
    async (kind: "file" | "folder", deviceId?: string) => {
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
      }
    },
  );

  const isRunning = serviceState?.running ?? false;
  const background = serviceState?.backgroundStatus;
  const exempt = background?.ignoringBatteryOptimizations;
  const restricted = background?.backgroundRestricted;
  const batteryReady = exempt === true && restricted === false;
  const showBatteryTip =
    isAndroid && isRunning && (exempt === false || restricted === true);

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
        <Stack
          direction="row"
          spacing={1}
          useFlexGap
          flexWrap="wrap"
          alignItems="center"
        >
          <Chip
            icon={
              isRunning ? (
                <BluetoothSearchingIcon fontSize="small" />
              ) : (
                <BluetoothIcon fontSize="small" />
              )
            }
            label={isRunning ? "Active" : "Inactive"}
            color={isRunning ? "primary" : "default"}
            size="small"
            variant={isRunning ? "filled" : "outlined"}
          />
          {isAndroid && (
            <IconButton
              size="small"
              onClick={() => setBatteryTipsOpen(true)}
              title="Background battery tips"
              aria-label={
                batteryReady
                  ? "Battery settings: unrestricted"
                  : "Review battery settings"
              }
            >
              {batteryReady ? (
                <BatteryIcon fontSize="small" color="success" />
              ) : (
                <BatteryAlertIcon fontSize="small" color="warning" />
              )}
            </IconButton>
          )}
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
              ? isAndroid
                ? "Tap Enable to turn on Bluetooth and start Nearby discovery."
                : "Please turn on Bluetooth, then click Enable."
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

      {showBatteryTip && (
        <Alert
          severity="info"
          action={
            <Button
              color="inherit"
              size="small"
              onClick={handleOpenBackgroundSettings}
            >
              Settings
            </Button>
          }
        >
          Allow background activity to receive requests while locked.
        </Alert>
      )}

      {batteryTipsOpen && (
        <Dialog
          open
          onClose={() => setBatteryTipsOpen(false)}
          aria-labelledby="battery-tips-title"
        >
          <DialogTitle id="battery-tips-title">Battery settings</DialogTitle>
          <DialogContent>
            <DialogContentText>
              Battery optimization exemption:{" "}
              {exempt == null ? "Unknown" : exempt ? "On" : "Off"}
            </DialogContentText>
            <DialogContentText>
              Background activity:{" "}
              {restricted == null ? "Unknown" : restricted ? "Off" : "On"}
            </DialogContentText>
            <DialogContentText sx={{ mt: 1 }}>
              When both settings are On, Flying is less likely to miss transfer
              requests while your screen is locked. This may use more battery.
            </DialogContentText>
            <DialogContentText sx={{ mt: 1 }}>
              Example: Settings → Apps → Flying → Battery → Unrestricted.
            </DialogContentText>
            <DialogContentText sx={{ mt: 1 }}>
              Some phones also have a separate setting to allow high background
              power consumption.
            </DialogContentText>
          </DialogContent>
          <DialogActions>
            <Button onClick={() => setBatteryTipsOpen(false)}>Close</Button>
            <Button onClick={handleOpenBackgroundSettings}>
              Open app settings
            </Button>
          </DialogActions>
        </Dialog>
      )}

      <FileSelectionField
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
            {isRunning
              ? "Scanning for nearby Flying devices via Bluetooth…"
              : "Enable Nearby discovery to see devices around you."}
          </Alert>
        ) : (
          peers.map((peer) => {
            const Icon = deviceIcons[peer.kind] ?? DeviceIcon;
            const displayName =
              peer.nickname && peer.nickname !== peer.name
                ? peer.name === `Flying-${peer.deviceId.slice(0, 4)}`
                  ? peer.nickname
                  : `${peer.nickname} - ${peer.name}`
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
