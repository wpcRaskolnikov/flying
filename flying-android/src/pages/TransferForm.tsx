import type { Dispatch, ReactNode, SetStateAction } from "react";
import Autocomplete from "@mui/material/Autocomplete";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import FormControl from "@mui/material/FormControl";
import IconButton from "@mui/material/IconButton";
import InputLabel from "@mui/material/InputLabel";
import LinearProgress from "@mui/material/LinearProgress";
import MenuItem from "@mui/material/MenuItem";
import Select from "@mui/material/Select";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";
import AutorenewIcon from "@mui/icons-material/Autorenew";
import CopyIcon from "@mui/icons-material/ContentCopy";
import DeleteIcon from "@mui/icons-material/Delete";
import DownloadIcon from "@mui/icons-material/Download";
import SendIcon from "@mui/icons-material/Send";
import StopIcon from "@mui/icons-material/Stop";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { useSnackbar } from "../hooks";
import type { ConnectionConfig } from "../contracts/transfer";

interface AddressHistory {
  history: string[];
  removeFromHistory: (value: string) => void;
}

interface AddressInputProps {
  label: string;
  placeholder: string;
  value: string;
  onChange: (value: string) => void;
  addressHistory: AddressHistory;
  disabled: boolean;
}

function AddressInput({
  label,
  placeholder,
  value,
  onChange,
  addressHistory,
  disabled,
}: AddressInputProps) {
  return (
    <Autocomplete
      freeSolo
      options={addressHistory.history}
      value={value}
      onInputChange={(_, newValue) => onChange(newValue)}
      disabled={disabled}
      renderOption={({ key, ...props }, option) => (
        <Box
          component="li"
          key={key}
          {...props}
          sx={{ display: "flex", alignItems: "center" }}
        >
          <span style={{ flexGrow: 1 }}>{option}</span>
          <IconButton
            size="small"
            onClick={(e) => {
              e.stopPropagation();
              addressHistory.removeFromHistory(option);
            }}
          >
            <DeleteIcon fontSize="small" />
          </IconButton>
        </Box>
      )}
      renderInput={(params) => (
        <TextField {...params} fullWidth label={label} placeholder={placeholder} />
      )}
    />
  );
}

interface TransferFormProps {
  children: ReactNode;
  direction: "send" | "receive";
  password: string;
  onPasswordChange: (password: string) => void;
  onGeneratePassword: () => void;
  onCopyPassword: () => void;
  config: ConnectionConfig;
  setConfig: Dispatch<SetStateAction<ConnectionConfig>>;
  connectIpHistory: AddressHistory;
  relayAddrHistory: AddressHistory;
  busy: boolean;
  status: string;
  progress: number;
  onStart: () => void;
  onStop: () => void;
}

export default function TransferForm({
  children,
  direction,
  password,
  onPasswordChange,
  onGeneratePassword,
  onCopyPassword,
  config,
  setConfig,
  connectIpHistory,
  relayAddrHistory,
  busy,
  status,
  progress,
  onStart,
  onStop,
}: TransferFormProps) {
  const { showSnackbar } = useSnackbar();

  return (
    <Stack spacing={2}>
      {children}

      <Box sx={{ display: "flex", gap: 1 }}>
        <TextField
          fullWidth
          label="Password"
          placeholder="Enter or generate password"
          value={password}
          onChange={(e) => onPasswordChange(e.target.value)}
          disabled={busy}
          type="text"
        />
        <IconButton
          onClick={onGeneratePassword}
          color="primary"
          disabled={busy}
          title="Generate password"
        >
          <AutorenewIcon />
        </IconButton>
        <IconButton onClick={onCopyPassword} color="primary" title="Copy password">
          <CopyIcon />
        </IconButton>
      </Box>

      <FormControl fullWidth disabled={busy}>
        <InputLabel>Connection Mode</InputLabel>
        <Select
          value={config.mode}
          label="Connection Mode"
          onChange={(e) => {
            const mode = e.target.value;
            switch (mode) {
              case "connect":
                setConfig({ mode, connectIp: "" });
                break;
              case "listen":
                setConfig({ mode });
                break;
              case "relay_listen":
                setConfig({ mode, relayAddr: "", peerId: "" });
                break;
              case "relay_dial":
                setConfig({ mode, relayAddr: "", remotePeerId: "" });
                break;
            }
          }}
        >
          <MenuItem value="listen">Listen</MenuItem>
          <MenuItem value="connect">Connect</MenuItem>
          <MenuItem value="relay_listen">Relay Listen</MenuItem>
          <MenuItem value="relay_dial">Relay Dial</MenuItem>
        </Select>
      </FormControl>

      {config.mode === "connect" && (
        <AddressInput
          label="Target IP Address"
          placeholder="e.g., 192.168.1.100"
          value={config.connectIp}
          onChange={(connectIp) => setConfig((prev) => ({ ...prev, connectIp }))}
          addressHistory={connectIpHistory}
          disabled={busy}
        />
      )}

      {(config.mode === "relay_listen" || config.mode === "relay_dial") && (
        <AddressInput
          label="Relay Address"
          placeholder="e.g., /ip4/1.2.3.4/tcp/4001/p2p/12D3K..."
          value={config.relayAddr}
          onChange={(relayAddr) => setConfig((prev) => ({ ...prev, relayAddr }))}
          addressHistory={relayAddrHistory}
          disabled={busy}
        />
      )}

      {config.mode === "relay_dial" && (
        <TextField
          fullWidth
          label="Remote Peer ID"
          placeholder="e.g., 12D3KooW..."
          value={config.remotePeerId}
          onChange={(e) =>
            setConfig((prev) => ({ ...prev, remotePeerId: e.target.value }))
          }
          disabled={busy}
        />
      )}

      {config.mode === "relay_listen" && (
        <Box sx={{ display: "flex", gap: 1 }}>
          <TextField
            fullWidth
            label="Your Peer ID"
            value={config.peerId}
            placeholder="Waiting for peer ID..."
            slotProps={{ input: { readOnly: true } }}
            title={config.peerId}
          />
          <IconButton
            onClick={async () => {
              try {
                await writeText(config.peerId);
                showSnackbar("Peer ID copied to clipboard", "success");
              } catch (error) {
                console.error("Failed to copy peer ID:", error);
                showSnackbar("Failed to copy peer ID", "error");
              }
            }}
            color="primary"
            title="Copy Peer ID"
          >
            <CopyIcon />
          </IconButton>
        </Box>
      )}

      {status && (
        <Box>
          <Typography variant="body2" color="primary" sx={{ mb: 1 }}>
            {status}
          </Typography>
          {progress > 0 && <LinearProgress variant="determinate" value={progress} />}
        </Box>
      )}

      {!busy ? (
        <Button
          fullWidth
          variant="contained"
          size="large"
          startIcon={direction === "send" ? <SendIcon /> : <DownloadIcon />}
          onClick={onStart}
        >
          {direction === "send" ? "START SENDING" : "START RECEIVING"}
        </Button>
      ) : (
        <Button
          fullWidth
          variant="contained"
          size="large"
          color="error"
          startIcon={<StopIcon />}
          onClick={onStop}
        >
          STOP
        </Button>
      )}
    </Stack>
  );
}
