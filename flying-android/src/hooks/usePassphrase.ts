import { useState } from "react";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { objects, predicates } from "friendly-words";
import { useSnackbar } from "./useSnackbar";

const words = [...new Set([...predicates, ...objects])];
const limit = Math.floor(2 ** 32 / words.length) * words.length;

function randomWord() {
  const sample = new Uint32Array(1);
  // Reject the incomplete range so every word has the same probability.
  do {
    crypto.getRandomValues(sample);
  } while (sample[0] >= limit);
  return words[sample[0] % words.length];
}

export function usePassphrase(wordCount: number) {
  const [value, setValue] = useState("");
  const { showSnackbar } = useSnackbar();

  function generate() {
    try {
      const phrase = Array.from({ length: wordCount }, randomWord).join("-");
      setValue(phrase);
      showSnackbar("Generated", "success");
      return phrase;
    } catch {
      showSnackbar("Generation failed", "error");
      return "";
    }
  }

  async function copy(text = value) {
    const phrase = text.trim();
    if (!phrase) return;
    try {
      await writeText(phrase);
      showSnackbar("Copied to clipboard", "success");
    } catch {
      showSnackbar("Failed to copy to clipboard", "error");
    }
  }

  return { value, setValue, generate, copy };
}
