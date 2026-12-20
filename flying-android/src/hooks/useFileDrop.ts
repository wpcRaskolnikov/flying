import { useEffect, useState } from "react";
import type { PhysicalPosition } from "@tauri-apps/api/dpi";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { platform } from "@tauri-apps/plugin-os";
import type { PickedEntity } from "../contracts/filePicker";

export function useFileDrop(
  enabled: boolean,
  onDrop: (selection: PickedEntity, targetId: string | null) => void,
  getTarget?: (position: PhysicalPosition) => string | null,
) {
  const [drag, setDrag] = useState<{ targetId: string | null } | null>(null);

  useEffect(() => {
    if (!enabled) {
      setDrag(null);
      return;
    }

    let active = true;
    const subscribe = async () => {
      try {
        const os = platform();
        if (os === "android" || os === "ios") return;

        return await getCurrentWebview().onDragDropEvent(({ payload }) => {
          if (!active) return;

          if (payload.type === "enter" || payload.type === "over") {
            const targetId = getTarget?.(payload.position) ?? null;
            setDrag((prev) => (prev?.targetId === targetId ? prev : { targetId }));
            return;
          }

          setDrag(null);
          if (payload.type !== "drop") return;

          const [pathOrUri] = payload.paths;
          if (!pathOrUri) return;

          const path = pathOrUri.replace(/\\/g, "/").replace(/\/+$/, "");
          const name = path.slice(path.lastIndexOf("/") + 1) || pathOrUri;
          onDrop({ pathOrUri, name }, getTarget?.(payload.position) ?? null);
        });
      } catch {
        // Native drag and drop is not available on every webview.
      }
    };

    const subscription = subscribe();
    return () => {
      active = false;
      void subscription.then((unlisten) => unlisten?.());
    };
  }, [enabled, getTarget, onDrop]);

  return {
    isDragging: enabled && drag !== null,
    targetId: enabled ? (drag?.targetId ?? null) : null,
  };
}
