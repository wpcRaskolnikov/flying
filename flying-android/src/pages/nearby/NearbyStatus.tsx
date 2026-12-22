import { useCallback, useState } from "react";
import {
  Alert, Box, Button, Chip, CircularProgress, Dialog, DialogActions,
  DialogContent, DialogContentText, DialogTitle, IconButton, Stack, Typography,
} from "@mui/material";
import {
  BatteryAlert as BatteryAlertIcon,
  BatteryStd as BatteryIcon,
  Bluetooth as BluetoothIcon,
  BluetoothSearching as BluetoothSearchingIcon,
  Layers as OverlayIcon,
} from "@mui/icons-material";
import { invoke } from "@tauri-apps/api/core";
import { useAtom, useSetAtom } from "jotai";
import { useAsyncAction, useSnackbar } from "../../hooks";
import { nearbyStateAtom, refreshNearbyStateAtom, type NearbyServiceState } from "../../store";

export default function NearbyStatus({ isAndroid }: { isAndroid: boolean }) {
  const [serviceState, setServiceState] = useAtom(nearbyStateAtom);
  const refreshState = useSetAtom(refreshNearbyStateAtom);
  const [batteryTipsOpen, setBatteryTipsOpen] = useState(false);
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

  const isRunning = serviceState?.running ?? false;
  const background = serviceState?.backgroundStatus;
  const exempt = background?.ignoringBatteryOptimizations;
  const restricted = background?.backgroundRestricted;
  const batteryReady = exempt === true && restricted === false;
  const showBatteryTip =
    isAndroid && isRunning && (exempt === false || restricted === true);

  return (
    <>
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
    </>
  );
}
