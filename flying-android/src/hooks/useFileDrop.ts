import { useEffect, useEffectEvent, useState } from "react";
import type { PhysicalPosition } from "@tauri-apps/api/dpi";
import { getCurrentWebview, type DragDropEvent } from "@tauri-apps/api/webview";
import { platform } from "@tauri-apps/plugin-os";
import type { PickedEntity } from "../services/filePicker";

interface DropTargetOptions {
  getTarget: (position: PhysicalPosition) => string | null;
  onTargetDrop: (targetId: string, selection: PickedEntity) => void;
}

export function useFileDrop(
  enabled: boolean,
  onDrop: (selection: PickedEntity) => void,
  options?: DropTargetOptions,
) {
  const [drag, setDrag] = useState<{ targetId: string | null } | null>(null);

  const handleDragDrop = useEffectEvent((payload: DragDropEvent) => {
    if (!enabled) return;

    if (payload.type === "enter" || payload.type === "over") {
      const targetId = options?.getTarget(payload.position) ?? null;
      setDrag((prev) => (prev?.targetId === targetId ? prev : { targetId }));
      return;
    }

    setDrag(null);
    if (payload.type !== "drop") return;

    const [pathOrUri] = payload.paths;
    if (!pathOrUri) return;

    const path = pathOrUri.replace(/\\/g, "/").replace(/\/+$/, "");
    const name = path.slice(path.lastIndexOf("/") + 1) || pathOrUri;
    const selection = { pathOrUri, name };
    const targetId = options?.getTarget(payload.position) ?? null;
    onDrop(selection);
    if (targetId !== null) options?.onTargetDrop(targetId, selection);
  });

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
          if (active) handleDragDrop(payload);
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
  }, [enabled]);

  return {
    isDragging: enabled && drag !== null,
    targetId: enabled ? (drag?.targetId ?? null) : null,
  };
}
