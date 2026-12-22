import { useState, useEffect } from "react";
import {
  Box, Button, FormControl, IconButton, InputLabel, LinearProgress,
  MenuItem, Select, Stack, TextField, Typography,
} from "@mui/material";
import {
  Autorenew as AutorenewIcon,
  ContentCopy as CopyIcon,
  Folder as FolderIcon,
  Download as DownloadIcon,
  Stop as StopIcon,
} from "@mui/icons-material";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { useAtomValue } from "jotai";
import { portAtom } from "../../store";
import { useHistory, useSnackbar } from "../../hooks";
import { pickFolder, type PickedEntity } from "../../services/filePicker";
import type { ConnectionConfig, TransferState, TransferStatus } from "./types";
import AddressInput from "./AddressInput";
import { usePassword } from "./usePassword";

function ReceivePanel() {
  const [outputDir, setOutputDir] = useState<PickedEntity | null>(null);
  const { password, setPassword, generatePassword, copyPassword } = usePassword();
  const [config, setConfig] = useState<ConnectionConfig>({ mode: "connect", connectIp: "" });
  const connectIpHistory = useHistory("connectIp");
  const relayAddrHistory = useHistory("relayAddr");
  const [transfer, setTransfer] = useState<TransferState>({ phase: "idle" });
  const isReceiving = transfer.phase !== "idle" && transfer.phase !== "completed";

  const port = useAtomValue(portAtom);
  const { showSnackbar } = useSnackbar();

  useEffect(() => {
    async function loadDefaultFolder() {
      try {
        const folderPath = await invoke<string>("get_default_folder");
        setOutputDir({ pathOrUri: folderPath, name: folderPath });
      } catch (error) {
        console.error("Failed to load default folder:", error);
      }
    }
    loadDefaultFolder();
  }, []);

  useEffect(() => {
    const unlisten = listen<TransferStatus>("receive-status-update", ({ payload }) => {
      switch (payload.status) {
        case "ready":
          if (payload.data) {
            setConfig((prev) => prev.mode === "relay_listen" ? { ...prev, peerId: payload.data } : prev);
          }
          setTransfer({ phase: "ready" });
          break;
        case "processing":
          setTransfer({ phase: "processing", progress: payload.data });
          break;
        case "completed":
          setTransfer({ phase: "completed" });
          showSnackbar("File received successfully", "success");
          break;
        case "error":
          setTransfer({ phase: "idle" });
          showSnackbar(payload.data || "An error occurred", "error");
          break;
      }
    });
    return () => {
      unlisten.then((fn) => fn());
    };
  }, [showSnackbar]);

  useEffect(() => {
    if (transfer.phase !== "completed") return;
    const timer = setTimeout(() => setTransfer({ phase: "idle" }), 2000);
    return () => clearTimeout(timer);
  }, [transfer]);

  const handlePickFolder = async () => {
    try {
      const result = await pickFolder();
      if (result) setOutputDir(result);
    } catch (error) {
      console.error("Failed to pick folder:", error);
      showSnackbar(`Failed to pick folder: ${error}`, "error");
    }
  };

  const handleReceive = async () => {
    if (!outputDir?.pathOrUri) {
      showSnackbar("Please select an output folder first", "error");
      return;
    }

    if (config.mode === "connect" && !config.connectIp.trim()) {
      showSnackbar("Please enter target IP address", "error");
      return;
    }

    if (
      (config.mode === "relay_listen" || config.mode === "relay_dial") &&
      !config.relayAddr.trim()
    ) {
      showSnackbar("Please enter relay address", "error");
      return;
    }

    if (config.mode === "relay_dial" && !config.remotePeerId.trim()) {
      showSnackbar("Please enter remote peer ID", "error");
      return;
    }

    let receivePassword = password.trim();

    if (
      (config.mode === "listen" || config.mode === "relay_listen") &&
      !receivePassword
    ) {
      receivePassword = await generatePassword();
    }
    if (!receivePassword) {
      showSnackbar("Please enter or generate a password", "error");
      return;
    }

    try {
      if (config.mode === "connect") {
        connectIpHistory.addToHistory(config.connectIp);
      } else if (config.mode === "relay_listen" || config.mode === "relay_dial") {
        relayAddrHistory.addToHistory(config.relayAddr);
      }

      setTransfer({ phase: "starting" });
      await invoke("receive_file", {
        password: receivePassword,
        config,
        outputDirUri: outputDir.pathOrUri,
        port,
      });
    } catch (error) {
      setTransfer({ phase: "idle" });
      console.error("Failed to receive file:", error);
      showSnackbar(`Failed to receive file: ${error}`, "error");
    }
  };

  const handleCancelReceive = async () => {
    try {
      await invoke("cancel_receive");
      setTransfer({ phase: "idle" });
      showSnackbar("Transfer cancelled", "success");
    } catch (error) {
      console.error("Failed to cancel transfer:", error);
      showSnackbar(`Failed to cancel: ${error}`, "error");
    }
  };

  return (
    <Stack spacing={2}>
      <Box sx={{ display: "flex", gap: 1 }}>
        <TextField
          fullWidth
          label="Output Folder"
          placeholder="Select output folder"
          value={outputDir?.name ?? ""}
          slotProps={{
            input: {
              readOnly: true,
            },
          }}
          disabled={isReceiving}
          title={outputDir?.name ?? ""}
        />
        <IconButton
          color="primary"
          onClick={handlePickFolder}
          disabled={isReceiving}
          size="medium"
          title="Select folder"
        >
          <FolderIcon />
        </IconButton>
      </Box>

      <Box sx={{ display: "flex", gap: 1 }}>
        <TextField
          fullWidth
          label="Password"
          placeholder="Enter or generate password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          disabled={isReceiving}
          type="text"
        />
        <IconButton
          onClick={generatePassword}
          color="primary"
          disabled={isReceiving}
          title="Generate password"
        >
          <AutorenewIcon />
        </IconButton>
        <IconButton onClick={copyPassword} color="primary" title="Copy password">
          <CopyIcon />
        </IconButton>
      </Box>

      <FormControl fullWidth disabled={isReceiving}>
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
          history={connectIpHistory.history}
          onRemoveHistory={connectIpHistory.removeFromHistory}
          disabled={isReceiving}
        />
      )}

      {(config.mode === "relay_listen" || config.mode === "relay_dial") && (
        <AddressInput
          label="Relay Address"
          placeholder="e.g., /ip4/1.2.3.4/tcp/4001/p2p/12D3K..."
          value={config.relayAddr}
          onChange={(relayAddr) => setConfig((prev) => ({ ...prev, relayAddr }))}
          history={relayAddrHistory.history}
          onRemoveHistory={relayAddrHistory.removeFromHistory}
          disabled={isReceiving}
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
          disabled={isReceiving}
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

      {transfer.phase !== "idle" && transfer.phase !== "starting" && (
        <Box>
          <Typography variant="body2" color="primary" sx={{ mb: 1 }}>
            {transfer.phase === "ready" && "Waiting for connection..."}
            {transfer.phase === "processing" && `Receiving file... ${transfer.progress}%`}
            {transfer.phase === "completed" && "Receive completed!"}
          </Typography>
          {transfer.phase === "processing" && transfer.progress > 0 && (
            <LinearProgress variant="determinate" value={transfer.progress} />
          )}
          {transfer.phase === "completed" && <LinearProgress variant="determinate" value={100} />}
        </Box>
      )}

      {!isReceiving ? (
        <Button
          fullWidth
          variant="contained"
          size="large"
          startIcon={<DownloadIcon />}
          onClick={handleReceive}
        >
          START RECEIVING
        </Button>
      ) : (
        <Button
          fullWidth
          variant="contained"
          size="large"
          color="error"
          startIcon={<StopIcon />}
          onClick={handleCancelReceive}
        >
          STOP
        </Button>
      )}
    </Stack>
  );
}

export default ReceivePanel;
