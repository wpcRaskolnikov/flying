import Box from "@mui/material/Box";
import IconButton from "@mui/material/IconButton";
import InputAdornment from "@mui/material/InputAdornment";
import TextField from "@mui/material/TextField";
import CloseIcon from "@mui/icons-material/Close";
import FolderIcon from "@mui/icons-material/Folder";
import FileIcon from "@mui/icons-material/InsertDriveFile";
import type { PickedEntity } from "../contracts/filePicker";

interface FileSelectionFieldProps {
  selection: PickedEntity | null;
  disabled: boolean;
  dropActive: boolean;
  onSelectFile: () => void;
  onSelectFolder: () => void;
  onClear: () => void;
}

export default function FileSelectionField({
  selection,
  disabled,
  dropActive,
  onSelectFile,
  onSelectFolder,
  onClear,
}: FileSelectionFieldProps) {
  return (
    <Box
      sx={[
        { display: "flex", gap: 1 },
        dropActive && {
          outline: "1px dashed",
          outlineColor: "primary.main",
          outlineOffset: 2,
          borderRadius: 1,
          bgcolor: "action.hover",
        },
      ]}
    >
      <TextField
        fullWidth
        label={dropActive ? "Drop file or folder to select" : "File or Folder to Send"}
        placeholder="Select file or folder"
        value={selection?.name ?? ""}
        slotProps={{
          input: {
            readOnly: true,
            endAdornment: selection ? (
              <InputAdornment position="end">
                <IconButton
                  aria-label="Clear selection"
                  title="Clear selection"
                  edge="end"
                  size="small"
                  disabled={disabled}
                  onClick={onClear}
                >
                  <CloseIcon fontSize="small" />
                </IconButton>
              </InputAdornment>
            ) : null,
          },
        }}
        disabled={disabled}
        title={selection?.name}
        sx={{ minWidth: 0 }}
      />
      <IconButton
        color="primary"
        onClick={onSelectFile}
        disabled={disabled}
        size="medium"
        aria-label="Select file"
        title="Select file"
      >
        <FileIcon />
      </IconButton>
      <IconButton
        color="primary"
        onClick={onSelectFolder}
        disabled={disabled}
        size="medium"
        aria-label="Select folder"
        title="Select folder"
      >
        <FolderIcon />
      </IconButton>
    </Box>
  );
}
