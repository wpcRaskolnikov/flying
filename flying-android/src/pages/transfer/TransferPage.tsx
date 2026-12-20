import { useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import ToggleButton from "@mui/material/ToggleButton";
import ToggleButtonGroup from "@mui/material/ToggleButtonGroup";
import Typography from "@mui/material/Typography";
import ReceivePanel from "./ReceivePanel";
import SendPanel from "./SendPanel";

const TRANSFER_PANELS = [
  { id: "send", label: "Send", panel: SendPanel },
  { id: "receive", label: "Receive", panel: ReceivePanel },
] as const;

type PanelId = (typeof TRANSFER_PANELS)[number]["id"];

function TransferPage({ active }: { active: boolean }) {
  const [activePanelId, setActivePanelId] = useState<PanelId>("send");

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
          value={activePanelId}
          onChange={(_event, value: PanelId | null) => {
            if (value !== null) setActivePanelId(value);
          }}
          sx={{ bgcolor: "background.paper" }}
        >
          {TRANSFER_PANELS.map(({ id, label }) => (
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

      {TRANSFER_PANELS.map(({ id, label, panel: Panel }) => (
        <Box
          key={id}
          component="section"
          id={`transfer-${id}-panel`}
          aria-label={`${label} file`}
          hidden={activePanelId !== id}
        >
          <Panel active={active && activePanelId === id} />
        </Box>
      ))}
    </Stack>
  );
}

export default TransferPage;
