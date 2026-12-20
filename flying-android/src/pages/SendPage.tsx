import { useState, useEffect, useRef } from "react";
import { Box, TextField, IconButton } from "@mui/material";
import {
  InsertDriveFile as FileIcon,
  Folder as FolderIcon,
} from "@mui/icons-material";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { useAtomValue } from "jotai";
import { portAtom } from "../store";
import { useSnackbar, useInputHistory } from "../hooks";
import type { PickedEntity } from "../contracts/filePicker";
import type { ConnectionConfig, TransferStatus } from "../contracts/transfer";
import TransferForm from "./TransferForm";

function SendPage() {
  const [selectedFile, setSelectedFile] = useState<string>("");
  const [selectedFileName, setSelectedFileName] = useState<string>("");
  const [password, setPassword] = useState("");
  const [config, setConfig] = useState<ConnectionConfig>({
    mode: "connect",
    connectIp: "",
  });
  const [isSending, setIsSending] = useState(false);
  const [status, setStatus] = useState("");
  const [progress, setProgress] = useState(0);

  const { showSnackbar } = useSnackbar();
  const port = useAtomValue(portAtom);
  const connectIpHistory = useInputHistory("send-connectIp");
  const relayAddrHistory = useInputHistory("send-relayAddr");

  const configModeRef = useRef(config.mode);
  configModeRef.current = config.mode;
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    const unlisten = listen<TransferStatus>(
      "send-status-update",
      (event) => {
        const { status, data } = event.payload;

        switch (status) {
          case "ready":
            if (data && configModeRef.current === "relay_listen") {
              setConfig((prev) => ({ ...prev, peerId: data }));
            }
            setIsSending(true);
            setStatus("Waiting for connection...");
            break;
          case "processing":
            setIsSending(true);
            setProgress(data as number);
            setStatus(`Sending file... ${data}%`);
            break;
          case "completed":
            setIsSending(false);
            setStatus("Send completed!");
            setProgress(100);
            showSnackbar("File sent successfully", "success");

            if (timerRef.current) clearTimeout(timerRef.current);
            timerRef.current = setTimeout(() => {
              setStatus("");
              setProgress(0);
            }, 2000);
            break;
          case "error":
            setIsSending(false);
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

  const handleFileSelect = async () => {
    try {
      const result = await invoke<PickedEntity | null>("pick_file");
      if (result) {
        setSelectedFile(result.pathOrUri);
        setSelectedFileName(result.name);
      }
    } catch (error) {
      console.error("Failed to select file:", error);
      showSnackbar("Failed to select file", "error");
    }
  };

  const handleFolderSelect = async () => {
    try {
      const result = await invoke<PickedEntity | null>("pick_folder");
      if (result) {
        setSelectedFile(result.pathOrUri);
        setSelectedFileName(result.name);
      }
    } catch (error) {
      console.error("Failed to select folder:", error);
      showSnackbar("Failed to select folder", "error");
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

  const handleSend = async () => {
    if (!selectedFile) {
      showSnackbar("Please select a file", "error");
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

    let sendPassword = password.trim();

    if (
      (config.mode === "listen" || config.mode === "relay_listen") &&
      !sendPassword
    ) {
      sendPassword = await generatePassword();
    }
    if (!sendPassword) {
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

      setIsSending(true);
      await invoke("send_file", {
        fileUri: selectedFile,
        password: sendPassword,
        config,
        port,
      });
    } catch (error) {
      console.error("Failed to send file:", error);
      showSnackbar(`Failed to send file: ${error}`, "error");
    }
  };

  const handleCancelSend = async () => {
    try {
      await invoke("cancel_send");
      setIsSending(false);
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
      direction="send"
      password={password}
      onPasswordChange={setPassword}
      onGeneratePassword={generatePassword}
      onCopyPassword={handleCopyPassword}
      config={config}
      setConfig={setConfig}
      connectIpHistory={connectIpHistory}
      relayAddrHistory={relayAddrHistory}
      busy={isSending}
      status={status}
      progress={progress}
      onStart={handleSend}
      onStop={handleCancelSend}
    >
      <Box sx={{ display: "flex", gap: 1 }}>
        <TextField
          fullWidth
          label="File or Folder to Send"
          placeholder="Select file or folder"
          value={selectedFileName}
          slotProps={{
            input: {
              readOnly: true,
            },
          }}
          disabled={isSending}
          title={selectedFileName}
        />
        <IconButton
          color="primary"
          onClick={handleFileSelect}
          disabled={isSending}
          size="medium"
          title="Select file"
        >
          <FileIcon />
        </IconButton>
        <IconButton
          color="primary"
          onClick={handleFolderSelect}
          disabled={isSending}
          size="medium"
          title="Select folder"
        >
          <FolderIcon />
        </IconButton>
      </Box>
    </TransferForm>
  );
}

export default SendPage;
