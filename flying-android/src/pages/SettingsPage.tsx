import { useState, useEffect } from "react";
import {
  Box,
  Button,
  FormControlLabel,
  Stack,
  Switch,
  TextField,
  Typography,
  Alert,
  IconButton,
} from "@mui/material";
import { Folder as FolderIcon } from "@mui/icons-material";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getVersion } from "@tauri-apps/api/app";
import { platform } from "@tauri-apps/plugin-os";
import { useAtom } from "jotai";
import { portAtom } from "../store";
import { useSnackbar } from "../hooks";
import type { NearbyServiceState, PickedEntity } from "../types";
import UpdateSection from "./UpdateSection";

function SettingsPage() {
  const [defaultFolder, setDefaultFolder] = useState<string>("");
  const [port, setPort] = useAtom(portAtom);
  const [version, setVersion] = useState<string>("");
  const [deviceName, setDeviceName] = useState<string>("");
  const [isAndroid] = useState(() => platform() === "android");
  const nameTooLong = isAndroid && new TextEncoder().encode(deviceName.trim()).length > 5;
  const [nearbyEnabled, setNearbyEnabled] = useState<boolean>(true);
  const [savingNearby, setSavingNearby] = useState<boolean>(false);
  const { showSnackbar } = useSnackbar();

  const loadSettings = async () => {
    try {
      const folderPath = await invoke<string>("get_default_folder");
      setDefaultFolder(folderPath);
    } catch (error) {
      console.error("Failed to load settings:", error);
    }

    try {
      const nearby = await invoke<NearbyServiceState>("nearby_get_state");
      setDeviceName(nearby.deviceName);
      setNearbyEnabled(nearby.enabled);
    } catch (error) {
      console.error("Failed to load nearby settings:", error);
    }
  };

  useEffect(() => {
    const stopped = listen("nearby-stopped", () => setNearbyEnabled(false));
    loadSettings();
    getVersion().then(setVersion).catch((error) => {
      console.error("Failed to load app version:", error);
    });
    return () => {
      void stopped.then((unlisten) => unlisten());
    };
  }, []);

  const handleSaveDeviceName = async () => {
    const trimmed = deviceName.trim();
    if (!trimmed || nameTooLong) return;
    setSavingNearby(true);
    try {
      const updated = await invoke<NearbyServiceState>("nearby_update_config", {
        deviceName: trimmed,
      });
      setDeviceName(updated.deviceName);
      showSnackbar("Device name updated", "success");
    } catch (error) {
      showSnackbar(`Failed to update device name: ${error}`, "error");
    } finally {
      setSavingNearby(false);
    }
  };

  const handleToggleNearby = async (checked: boolean) => {
    setNearbyEnabled(checked);
    setSavingNearby(true);
    try {
      const updated = await invoke<NearbyServiceState>("nearby_update_config", {
        enabled: checked,
      });
      setNearbyEnabled(updated.enabled);
      showSnackbar(
        checked ? "Nearby discovery enabled" : "Nearby discovery disabled",
        "success",
      );
    } catch (error) {
      setNearbyEnabled(!checked);
      showSnackbar(`Failed to toggle Nearby: ${error}`, "error");
    } finally {
      setSavingNearby(false);
    }
  };

  const handleFolderSelect = async () => {
    try {
      const result = await invoke<PickedEntity | null>("pick_folder");
      if (result) {
        setDefaultFolder(result.pathOrUri);
        showSnackbar("Default folder updated", "success");
      }
    } catch (error) {
      console.error("Failed to select folder:", error);
      showSnackbar(`Failed to select folder: ${error}`, "error");
    }
  };

  return (
    <Stack spacing={2}>
      <Typography variant="h6">Settings</Typography>

      <Stack spacing={1}>
        <Stack spacing={0}>
          <Typography variant="body2" color="text.secondary">
            Default Receive Folder
          </Typography>
          <Box sx={{ display: "flex", gap: 1 }}>
            <TextField
              fullWidth
              placeholder="Select default folder"
              value={defaultFolder}
              slotProps={{
                input: {
                  readOnly: true,
                },
              }}
              size="small"
              title={defaultFolder}
            />
            <IconButton
              color="primary"
              onClick={handleFolderSelect}
              size="medium"
              title="Select folder"
            >
              <FolderIcon />
            </IconButton>
          </Box>
        </Stack>

        <Stack spacing={0}>
          <Typography variant="body2" color="text.secondary">
            Port Configuration
          </Typography>
          <TextField
            fullWidth
            placeholder="Port number (1-65535)"
            value={port}
            onChange={(e) => setPort(Number(e.target.value))}
            size="small"
            type="number"
            slotProps={{
              input: {
                inputProps: { min: 1, max: 65535 },
              },
            }}
          />
        </Stack>

        <Stack spacing={0.5}>
          <Typography variant="body2" color="text.secondary">
            Nearby Device Name
          </Typography>
          <Box sx={{ display: "flex", gap: 1 }}>
            <TextField
              fullWidth
              placeholder="Device nickname"
              error={nameTooLong}
              helperText={isAndroid ? "BLE nickname: up to 5 UTF-8 bytes" : undefined}
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  void handleSaveDeviceName();
                }
              }}
              size="small"
              disabled={savingNearby}
            />
            <Button
              variant="outlined"
              size="small"
              disabled={savingNearby || !deviceName.trim() || nameTooLong}
              onClick={handleSaveDeviceName}
            >
              Save
            </Button>
          </Box>
          <FormControlLabel
            control={
              <Switch
                checked={nearbyEnabled}
                disabled={savingNearby}
                onChange={(e) => void handleToggleNearby(e.target.checked)}
              />
            }
            label="Allow Nearby Bluetooth Discovery"
          />
        </Stack>
      </Stack>

      <Alert severity="info">
        Android: Files will be saved to the Download folder. The folder
        selection above is used as a reference but actual files go to Download.
      </Alert>

      <UpdateSection version={version} />
    </Stack>
  );
}

export default SettingsPage;
