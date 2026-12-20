import { useState, useEffect, useRef } from "react";
import { Box, TextField, IconButton } from "@mui/material";
import FolderIcon from "@mui/icons-material/Folder";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { useAtomValue } from "jotai";
import { portAtom } from "../store";
import { useSnackbar, useInputHistory } from "../hooks";
import type { PickedEntity } from "../contracts/filePicker";
import type { ConnectionConfig, TransferStatus } from "../contracts/transfer";
import TransferForm from "./TransferForm";

function ReceivePage() {
  const [outputDirUri, setOutputDirUri] = useState<string>("");
  const [outputDirName, setOutputDirName] = useState<string>("");
  const [password, setPassword] = useState("");
  const [config, setConfig] = useState<ConnectionConfig>({
    mode: "connect",
    connectIp: "",
  });
  const [isReceiving, setIsReceiving] = useState(false);
  const [status, setStatus] = useState("");
  const [progress, setProgress] = useState(0);

  const port = useAtomValue(portAtom);
  const { showSnackbar } = useSnackbar();
  const connectIpHistory = useInputHistory("receive-connectIp");
  const relayAddrHistory = useInputHistory("receive-relayAddr");

  const configModeRef = useRef(config.mode);
  configModeRef.current = config.mode;
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadDefaultFolder = async () => {
    try {
      const folderPath = await invoke<string>("get_default_folder");
      setOutputDirName(folderPath);
      setOutputDirUri(folderPath);
    } catch (error) {
      console.error("Failed to load default folder:", error);
    }
  };

  useEffect(() => {
    loadDefaultFolder();

    const unlisten = listen<TransferStatus>(
      "receive-status-update",
      (event) => {
        const { status, data } = event.payload;

        switch (status) {
          case "ready":
            if (data && configModeRef.current === "relay_listen") {
              setConfig((prev) => ({ ...prev, peerId: data }));
            }
            setIsReceiving(true);
            setStatus("Waiting for connection...");
            break;
          case "processing":
            setIsReceiving(true);
            setProgress(data as number);
            setStatus(`Receiving file... ${data}%`);
            break;
          case "completed":
            setIsReceiving(false);
            setStatus("Receive completed!");
            setProgress(100);
            showSnackbar("File received successfully", "success");

            if (timerRef.current) clearTimeout(timerRef.current);
            timerRef.current = setTimeout(() => {
              setStatus("");
              setProgress(0);
            }, 2000);
            break;
          case "error":
            setIsReceiving(false);
            setStatus("");
            setProgress(0);
            showSnackbar((data as string) || "An error occurred", "error");
            break;
        }
      },
    );

    return () => {
      unlisten.then((fn) => fn());
    };
  }, [showSnackbar]);

  const handlePickFolder = async () => {
    try {
      const result = await invoke<PickedEntity | null>("pick_folder");
      if (result) {
        setOutputDirUri(result.pathOrUri);
        setOutputDirName(result.name);
      }
    } catch (error) {
      console.error("Failed to pick folder:", error);
      showSnackbar(`Failed to pick folder: ${error}`, "error");
    }
  };

  const generatePassword = async (): Promise<string> => {
    try {
      const generatedPassword = await invoke<string>("generate_password");
      setPassword(generatedPassword);
      showSnackbar("Password generated", "success");
      return generatedPassword;
    } catch (error) {
      console.error("Failed to generate password:", error);
      showSnackbar("Failed to generate password", "error");
      return "";
    }
  };

  const handleCopyPassword = async () => {
    if (password) {
      await writeText(password);
      showSnackbar("Password copied to clipboard", "success");
    }
  };

  const handleReceive = async () => {
    if (!outputDirUri) {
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
      // Save to history
      if (config.mode === "connect") {
        connectIpHistory.addToHistory(config.connectIp);
      } else if (config.mode === "relay_listen" || config.mode === "relay_dial") {
        relayAddrHistory.addToHistory(config.relayAddr);
      }

      setIsReceiving(true);
      await invoke("receive_file", {
        password: receivePassword,
        config,
        outputDirUri: outputDirUri,
        port,
      });
    } catch (error) {
      console.error("Failed to receive file:", error);
      showSnackbar(`Failed to receive file: ${error}`, "error");
    }
  };

  const handleCancelReceive = async () => {
    try {
      await invoke("cancel_receive");
      setIsReceiving(false);
      setStatus("");
      setProgress(0);
      showSnackbar("Transfer cancelled", "success");
    } catch (error) {
      console.error("Failed to cancel transfer:", error);
      showSnackbar(`Failed to cancel: ${error}`, "error");
    }
  };

  return (
    <TransferForm
      direction="receive"
      password={password}
      onPasswordChange={setPassword}
      onGeneratePassword={generatePassword}
      onCopyPassword={handleCopyPassword}
      config={config}
      setConfig={setConfig}
      connectIpHistory={connectIpHistory}
      relayAddrHistory={relayAddrHistory}
      busy={isReceiving}
      status={status}
      progress={progress}
      onStart={handleReceive}
      onStop={handleCancelReceive}
    >
      <Box sx={{ display: "flex", gap: 1 }}>
        <TextField
          fullWidth
          label="Output Folder"
          placeholder="Select output folder"
          value={outputDirName || ""}
          slotProps={{
            input: {
              readOnly: true,
            },
          }}
          disabled={isReceiving}
          title={outputDirName || ""}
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
    </TransferForm>
  );
}

export default ReceivePage;
