import { useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import ToggleButton from "@mui/material/ToggleButton";
import ToggleButtonGroup from "@mui/material/ToggleButtonGroup";
import Typography from "@mui/material/Typography";
import ReceivePage from "./ReceivePage";
import SendPage from "./SendPage";

const directions = [
  { id: "send", label: "Send", panel: <SendPage /> },
  { id: "receive", label: "Receive", panel: <ReceivePage /> },
] as const;

type Direction = (typeof directions)[number]["id"];

function TransferPage() {
  const [direction, setDirection] = useState<Direction>("send");

  return (
    <Stack spacing={2}>
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: 1,
        }}
      >
        <Typography variant="h6" component="h1">File Transfer</Typography>
        <ToggleButtonGroup
          aria-label="Transfer direction"
          exclusive
          size="small"
          color="primary"
          value={direction}
          onChange={(_event, value: Direction | null) => {
            if (value !== null) setDirection(value);
          }}
          sx={{ bgcolor: "background.paper" }}
        >
          {directions.map(({ id, label }) => (
            <ToggleButton
              key={id}
              aria-controls={`transfer-${id}-panel`}
              value={id}
              sx={{ width: 80, minHeight: 44, px: 1.5, textTransform: "none" }}
            >
              {label}
            </ToggleButton>
          ))}
        </ToggleButtonGroup>
      </Box>

      {directions.map(({ id, label, panel }) => (
        <Box
          key={id}
          component="section"
          id={`transfer-${id}-panel`}
          aria-label={`${label} file`}
          hidden={direction !== id}
        >
          {panel}
        </Box>
      ))}
    </Stack>
  );
}

export default TransferPage;
