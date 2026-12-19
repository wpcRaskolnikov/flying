import { useState, useEffect } from "react";
import { useForm } from "react-hook-form";
import {
  Box,
  Stack,
  Switch,
  TextField,
  Typography,
  IconButton,
} from "@mui/material";
import { Folder as FolderIcon, RestartAlt as ResetIcon } from "@mui/icons-material";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getVersion } from "@tauri-apps/api/app";
import { platform } from "@tauri-apps/plugin-os";
import { useAtom } from "jotai";
import { DEFAULT_PORT, isValidPort, portAtom } from "../store";
import { useSnackbar } from "../hooks";
import type { NearbyServiceState, PickedEntity } from "../types";
import UpdateSection from "./UpdateSection";

const encoder = new TextEncoder();
const NICKNAME_BYTE_LIMIT = 12;

type SettingFieldProps = {
  id: string;
  label: string;
  hint: string;
  value: string;
  disabled?: boolean;
  numeric?: boolean;
  validate: (value: string) => true | string;
  resetLabel: string;
  save: (value?: string) => Promise<string>;
};

function SettingField({
  id, label, hint, value, disabled, numeric, validate, resetLabel, save,
}: SettingFieldProps) {
  const { showSnackbar } = useSnackbar();
  const [resetting, setResetting] = useState(false);
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors, isDirty, isSubmitting },
  } = useForm({
    values: { draft: value },
    mode: "onChange",
    shouldFocusError: false,
  });
  const { ref, ...input } = register("draft", { validate });
  const busy = disabled || isSubmitting || resetting;
  const restoreDefault = async () => {
    setResetting(true);
    try {
      reset({ draft: await save() });
    } catch (error) {
      showSnackbar(`Failed to reset ${label}: ${error}`, "error");
    } finally {
      setResetting(false);
    }
  };
  const commit = handleSubmit(async ({ draft }) => {
    const next = numeric ? String(Number(draft)) : draft.trim();
    try {
      if (next !== value) await save(next);
      reset({ draft: next });
    } catch (error) {
      showSnackbar(`Failed to save ${label}: ${error}`, "error");
    }
  });

  return (
    <Stack spacing={0.5}>
      <Typography component="label" htmlFor={id} variant="body2" color="text.secondary">
        {label}{" "}
        <Typography component="span" variant="caption" color={errors.draft ? "error" : "inherit"}>
          ({hint})
        </Typography>
      </Typography>
      <Stack
        direction="row"
        alignItems="flex-start"
        gap={1}
        onBlur={(event) => {
          if (event.currentTarget.contains(event.relatedTarget)) return;
          if (isDirty && !busy) void commit();
        }}
      >
        <TextField
          {...input}
          inputRef={ref}
          id={id}
          fullWidth
          size="small"
          disabled={busy}
          error={!!errors.draft}
          helperText={errors.draft?.message}
          slotProps={{ htmlInput: { inputMode: numeric ? "numeric" : "text", enterKeyHint: "done" } }}
          onKeyDown={(event) => {
            if (event.key === "Enter" && !event.nativeEvent.isComposing) {
              event.preventDefault();
              (event.target as HTMLInputElement).blur();
            }
          }}
        />
        <IconButton
          color="primary"
          title={resetLabel}
          aria-label={resetLabel}
          disabled={busy}
          onMouseDown={(event) => event.preventDefault()}
          onClick={restoreDefault}
        >
          <ResetIcon />
        </IconButton>
      </Stack>
    </Stack>
  );
}

function SettingsPage() {
  const [defaultFolder, setDefaultFolder] = useState<string>("");
  const [port, setPort] = useAtom(portAtom);
  const [version, setVersion] = useState<string>("");
  const [deviceName, setDeviceName] = useState<string | null>(null);
  const [isAndroid] = useState(() => platform() === "android");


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

  const saveDeviceName = async (name?: string) => {
    const updated = await invoke<NearbyServiceState>("nearby_update_config",
      name === undefined ? { resetDeviceName: true } : { deviceName: name },
    );
    setDeviceName(updated.deviceName);
    return updated.deviceName;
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
      <Typography variant="h6" component="h1">Settings</Typography>

      <Stack spacing={0.5}>
        <Typography variant="subtitle1" component="h2">
          File Transfer
        </Typography>
        <Stack spacing={0.5}>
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
          {isAndroid && (
            <Typography variant="caption" color="text.secondary">
              Android saves received files to Download regardless of this selection.
            </Typography>
          )}
        </Stack>

        <Box sx={{ pt: 1 }}>
          <SettingField
            id="transfer-port"
            label="Port Configuration"
            hint="1–65535"
            numeric
            value={String(port)}
            validate={(value) =>
              (/^\d+$/.test(value) && isValidPort(Number(value))) || "Enter a port from 1 to 65535."
            }
            resetLabel="Reset port"
            save={async (value) => {
              const next = value === undefined ? DEFAULT_PORT : Number(value);
              if (next !== port) await setPort(next);
              return String(next);
            }}
          />
        </Box>
      </Stack>

      <Stack>
        <Stack direction="row" alignItems="center" justifyContent="space-between" gap={1}>
          <Typography id="nearby-discovery-label" variant="subtitle1" component="h2">
            Nearby Bluetooth Discovery
          </Typography>
          <Switch
            edge="end"
            slotProps={{ input: { "aria-labelledby": "nearby-discovery-label" } }}
            checked={nearbyEnabled}
            disabled={savingNearby}
            onChange={(e) => void handleToggleNearby(e.target.checked)}
          />
        </Stack>
        <SettingField
          id="device-nickname"
          label="Device Nickname"
          hint={`max ${NICKNAME_BYTE_LIMIT} bytes`}
          value={deviceName ?? ""}
          disabled={savingNearby || deviceName === null}
          validate={(value) => {
            const name = value.trim();
            if (!name) return "Enter a nickname.";
            return encoder.encode(name).length <= NICKNAME_BYTE_LIMIT || `Use at most ${NICKNAME_BYTE_LIMIT} UTF-8 bytes.`;
          }}
          resetLabel="New nickname"
          save={saveDeviceName}
        />
      </Stack>

      <UpdateSection version={version} />
    </Stack>
  );
}

export default SettingsPage;
