import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { useSnackbar } from "../../hooks";

export function usePassword() {
  const [password, setPassword] = useState("");

  const { showSnackbar } = useSnackbar();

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

  const copyPassword = async () => {
    if (password) {
      await writeText(password);
      showSnackbar("Password copied to clipboard", "success");
    }
  };

  return { password, setPassword, generatePassword, copyPassword };
}
