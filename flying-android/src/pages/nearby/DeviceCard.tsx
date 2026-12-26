import type { Ref } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Card from "@mui/material/Card";
import CardActionArea from "@mui/material/CardActionArea";
import Chip from "@mui/material/Chip";
import Divider from "@mui/material/Divider";
import LinearProgress from "@mui/material/LinearProgress";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";
import ComputerIcon from "@mui/icons-material/Computer";
import LaptopWindowsIcon from "@mui/icons-material/LaptopWindows";
import SmartphoneIcon from "@mui/icons-material/Smartphone";
import StopIcon from "@mui/icons-material/Stop";
import type { NearbyPeer, NearbyTransfer } from "./types";

const deviceIcons = {
  android: SmartphoneIcon,
  linux: ComputerIcon,
  windows: LaptopWindowsIcon,
};

const CANCELLED_MESSAGE = "Nearby transfer cancelled";

function TransferStatus({
  transfer,
  cancelling,
  onCancel,
}: {
  transfer: NearbyTransfer;
  cancelling: boolean;
  onCancel: () => void;
}) {
  const cancelled =
    transfer.status === "error" && transfer.message === CANCELLED_MESSAGE;
  const labels: Record<NearbyTransfer["status"], string> = {
    waiting: "Waiting for confirmation…",
    connecting: transfer.message || "Connecting via hotspot…",
    transferring: "Transferring…",
    completed: "Transfer complete",
    rejected: "Transfer declined",
    error: cancelled ? "Transfer cancelled" : "Transfer failed",
  };

  return (
    <Stack direction="row" spacing={1.5} alignItems="center" role="status">
      <Stack spacing={0.75} sx={{ flex: 1, minWidth: 0 }}>
        <Typography
          variant="body2"
          color={
            transfer.status === "error" && !cancelled
              ? "error"
              : "text.secondary"
          }
        >
          {labels[transfer.status]}
          {transfer.status === "transferring"
            ? ` ${transfer.progress ?? 0}%`
            : null}
          {transfer.status === "error" && !cancelled && transfer.message
            ? `: ${transfer.message}`
            : null}
        </Typography>
        {transfer.status === "connecting" ? (
          <LinearProgress sx={{ borderRadius: 1 }} />
        ) : null}
        {transfer.status === "transferring" ? (
          <LinearProgress
            aria-label="Transfer progress"
            variant="determinate"
            value={transfer.progress ?? 0}
            sx={{ borderRadius: 1 }}
          />
        ) : null}
      </Stack>
      {transfer.status === "transferring" ? (
        <Button
          size="small"
          color="error"
          variant="outlined"
          startIcon={<StopIcon />}
          disabled={cancelling}
          onClick={onCancel}
          sx={{ flexShrink: 0 }}
        >
          Cancel
        </Button>
      ) : null}
    </Stack>
  );
}

interface DeviceCardProps {
  ref: Ref<HTMLDivElement>;
  peer: NearbyPeer;
  transfer?: NearbyTransfer;
  busy: boolean;
  cancelling: boolean;
  isDropTarget: boolean;
  onSend: () => void;
  onCancel: () => void;
}

export default function DeviceCard({
  ref,
  peer,
  transfer,
  busy,
  cancelling,
  isDropTarget,
  onSend,
  onCancel,
}: DeviceCardProps) {
  const Icon = deviceIcons[peer.os];
  const displayName = peer.name ?? peer.bleAddress;
  const transferActive =
    transfer?.status === "waiting" ||
    transfer?.status === "connecting" ||
    transfer?.status === "transferring";

  return (
    <Card
      ref={ref}
      variant="outlined"
      sx={[
        isDropTarget && {
          borderColor: "primary.main",
          borderWidth: 2,
          bgcolor: "action.hover",
        },
      ]}
    >
      <CardActionArea
        disabled={busy || transferActive}
        onClick={onSend}
        sx={{ p: 2 }}
      >
        <Stack spacing={1}>
          <Stack direction="row" spacing={1} alignItems="center">
            <Icon color="primary" />
            <Typography
              noWrap
              title={displayName}
              sx={{ flex: 1, fontWeight: 500 }}
            >
              {displayName}
            </Typography>
            <Chip
              label="BLE"
              size="small"
              variant="outlined"
              color="primary"
            />
          </Stack>
          {isDropTarget ? (
            <Typography variant="caption" color="primary">
              Drop to send directly to {displayName}
            </Typography>
          ) : null}
        </Stack>
      </CardActionArea>
      {transfer ? (
        <>
          <Divider />
          <Box sx={{ px: 2, py: 1.5 }}>
            <TransferStatus
              transfer={transfer}
              cancelling={cancelling}
              onCancel={onCancel}
            />
          </Box>
        </>
      ) : null}
    </Card>
  );
}
