import { useMemo } from "react";
import { useCodeMirror } from "@uiw/react-codemirror";
import { EditorView } from "@codemirror/view";
import { yCollab } from "y-codemirror.next";
import type { CollabDocument } from "./useCollab";

export default function CollabEditor({ text, awareness, undoManager }: CollabDocument) {
  const extensions = useMemo(
    () => [yCollab(text, awareness, { undoManager }), EditorView.lineWrapping],
    [text, awareness, undoManager],
  );

  const { setContainer } = useCodeMirror({
    extensions,
    height: "100%",
    theme: "light",
    basicSetup: true,
    initialState: {
      get json() {
        return {
          doc: text.toString(),
          selection: { ranges: [{ anchor: 0, head: 0 }], main: 0 },
        };
      },
    },
  });

  return <div className="cm-theme-light" ref={setContainer} />;
}
