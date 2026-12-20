import Autocomplete from "@mui/material/Autocomplete";
import Box from "@mui/material/Box";
import IconButton from "@mui/material/IconButton";
import TextField from "@mui/material/TextField";
import DeleteIcon from "@mui/icons-material/Delete";

interface AddressInputProps {
  label: string;
  placeholder: string;
  value: string;
  onChange: (value: string) => void;
  history: string[];
  onRemoveHistory: (value: string) => void;
  disabled: boolean;
}

export default function AddressInput({
  label,
  placeholder,
  value,
  onChange,
  history,
  onRemoveHistory,
  disabled,
}: AddressInputProps) {
  return (
    <Autocomplete
      freeSolo
      options={history}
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
              onRemoveHistory(option);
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
