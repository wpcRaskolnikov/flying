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

import { getVersion } from "@tauri-apps/api/app";
import * as autostart from "@tauri-apps/plugin-autostart";
import { platform } from "@tauri-apps/plugin-os";
import { useAtom } from "jotai";
import { RESET } from "jotai/utils";
import { deviceNicknameAtom, nearbyEnabledAtom, portAtom } from "../../store";
import { useAsyncAction, useSnackbar } from "../../hooks";
import { pickFolder } from "../../services/filePicker";
import { fitsNickname, NICKNAME_BYTE_LIMIT } from "../../services/nickname";

import UpdateSection from "./UpdateSection";

type SettingFieldProps = {
  id: string;
  label: string;
  hint: string;
  value: string;
  disabled?: boolean;
  numeric?: boolean;
  validate: (value: string) => true | string;
  resetLabel: string;
  save: (value: string) => void | Promise<void>;
  reset: () => void | Promise<void>;
};

function SettingField({
  id, label, hint, value, disabled, numeric, validate, resetLabel, save, reset,
}: SettingFieldProps) {
  const { showSnackbar } = useSnackbar();
  const [resetting, setResetting] = useState(false);
  const {
    register,
    handleSubmit,
    reset: resetForm,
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
      await reset();
      resetForm();
    } catch (error) {
      showSnackbar(`Failed to reset ${label}: ${error}`, "error");
    } finally {
      setResetting(false);
    }
  };

  const commit = handleSubmit(async ({ draft }) => {
    const next = numeric ? String(Number(draft)) : draft.trim();
    try {
      if (next === value) resetForm();
      else await save(next);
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

function AutostartSetting() {
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const { showSnackbar } = useSnackbar();

  useEffect(() => {
    let active = true;
    autostart.isEnabled().then(
      (value) => { if (active) setEnabled(value); },
      (error) => { if (active) showSnackbar(`Failed to check autostart: ${error}`, "error"); },
    );
    return () => { active = false; };
  }, [showSnackbar]);

  const { pending, run: toggle } = useAsyncAction(async (checked: boolean) => {
    try {
      if (checked) await autostart.enable();
      else await autostart.disable();
      setEnabled(checked);
      showSnackbar(checked ? "Autostart enabled" : "Autostart disabled", "success");
    } catch (error) {
      showSnackbar(`Failed to change autostart: ${error}`, "error");
    }
  });

  return (
    <Stack direction="row" alignItems="center" justifyContent="space-between" gap={1}>
      <Typography component="label" htmlFor="autostart" variant="subtitle1">
        Launch at Startup
      </Typography>
      <Switch
        id="autostart"
        edge="end"
        checked={enabled ?? false}
        disabled={enabled === null || pending}
        onChange={(e) => void toggle(e.target.checked)}
      />
    </Stack>
  );
}

function SettingsPage() {
  const [defaultFolder, setDefaultFolder] = useState<string>("");
  const [port, setPort] = useAtom(portAtom);
  const [version, setVersion] = useState<string>("");
  const [os] = useState(() => platform());
  const isAndroid = os === "android";
  const isDesktop = os === "windows" || os === "macos" || os === "linux";
  const [nearbyEnabled, setNearbyEnabled] = useAtom(nearbyEnabledAtom);
  const [deviceNickname, setDeviceNickname] = useAtom(deviceNicknameAtom);
  const { showSnackbar } = useSnackbar();

  useEffect(() => {
    void invoke<string>("get_default_folder")
      .then(setDefaultFolder)
      .catch((error) => console.error("Failed to load default folder:", error));

    getVersion().then(setVersion).catch((error) => {
      console.error("Failed to load app version:", error);
    });
  }, []);

  const { pending: savingNearby, run: handleToggleNearby } = useAsyncAction(
    async (enabled: boolean) => {
      try {
        await setNearbyEnabled(enabled);
        showSnackbar(
          enabled ? "Nearby discovery enabled" : "Nearby discovery disabled",
          "success",
        );
      } catch (error) {
        showSnackbar(`Failed to toggle Nearby: ${error}`, "error");
      }
    },
  );

  const handleFolderSelect = async () => {
    try {
      const result = await pickFolder();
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

      {isDesktop && (
        <Stack spacing={0.5}>
          <Typography variant="subtitle1" component="h2">
            System
          </Typography>
          <AutostartSetting />
        </Stack>
      )}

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
              Android always saves received files to Download.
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
            validate={(value) => {
              const port = Number(value);
              return (
                (/^\d+$/.test(value) && port >= 1 && port <= 65535) ||
                "Enter a port from 1 to 65535."
              );
            }}
            resetLabel="Reset port"
            save={(value) => setPort(Number(value))}
            reset={() => setPort(RESET)}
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
          value={deviceNickname}
          disabled={savingNearby}
          validate={(value) => {
            const name = value.trim();
            if (!name) return "Enter a nickname.";
            return fitsNickname(name) || `Use at most ${NICKNAME_BYTE_LIMIT} UTF-8 bytes.`;
          }}
          resetLabel="New nickname"
          save={setDeviceNickname}
          reset={() => setDeviceNickname(RESET)}
        />
      </Stack>

      <UpdateSection version={version} />
    </Stack>
  );
}

export default SettingsPage;
