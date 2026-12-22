import type { Ref } from "react";
import { Box, Card, CardActionArea, Chip, LinearProgress, Stack, Typography } from "@mui/material";
import { DevicesOther as DeviceIcon, Smartphone as MobileIcon } from "@mui/icons-material";
import type { NearbyPeer, NearbyTransfer } from "./types";

const deviceIcons: Record<NearbyPeer["kind"], typeof DeviceIcon> = {
  mobile: MobileIcon,
  unknown: DeviceIcon,
};

function TransferStatus({ transfer }: { transfer: NearbyTransfer }) {
  const labels: Record<NearbyTransfer["status"], string> = {
    waiting: "Waiting for confirmation…",
    connecting: transfer.message || "Connecting via hotspot…",
    transferring: "Transferring…",
    completed: "Transfer complete",
    rejected: "Transfer declined",
    error: "Transfer failed",
  };

  const channelLabel = transfer.channel === "hotspot" ? "Hotspot Direct" : null;

  return (
    <Stack spacing={0.5} role="status">
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap">
        <Typography
          variant="body2"
          color={transfer.status === "error" ? "error" : "text.secondary"}
        >
          {labels[transfer.status]}
          {transfer.status === "transferring" && ` ${transfer.progress ?? 0}%`}
          {transfer.status === "error" &&
            transfer.message &&
            `: ${transfer.message}`}
        </Typography>
        {channelLabel && (
          <Chip
            label={channelLabel}
            size="small"
            color="primary"
            variant="outlined"
          />
        )}
      </Stack>
      {transfer.status === "connecting" && <LinearProgress />}
      {transfer.status === "transferring" && (
        <LinearProgress
          aria-label="Transfer progress"
          variant="determinate"
          value={transfer.progress ?? 0}
        />
      )}
    </Stack>
  );
}

interface DeviceCardProps {
  ref: Ref<HTMLDivElement>;
  peer: NearbyPeer;
  transfer?: NearbyTransfer;
  busy: boolean;
  isDropTarget: boolean;
  onSend: () => void;
}

export default function DeviceCard({
  ref,
  peer,
  transfer,
  busy,
  isDropTarget,
  onSend,
}: DeviceCardProps) {
  const Icon = deviceIcons[peer.kind] ?? DeviceIcon;
  const displayName =
    peer.nickname && peer.nickname !== peer.name
      ? peer.name === `Flying-${peer.deviceId.slice(0, 4)}`
        ? peer.nickname
        : `${peer.nickname} - ${peer.name}`
      : peer.name;
  const transferActive =
    transfer?.status === "waiting" ||
    transfer?.status === "connecting" ||
    transfer?.status === "transferring";

  return (
    <Card
      ref={ref}
      variant="outlined"
      sx={{
        borderColor: isDropTarget ? "primary.main" : undefined,
        borderWidth: isDropTarget ? 2 : 1,
        bgcolor: isDropTarget ? "action.hover" : undefined,
      }}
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
          {isDropTarget && (
            <Typography variant="caption" color="primary">
              Drop to send directly to {displayName}
            </Typography>
          )}
        </Stack>
      </CardActionArea>
      {transfer && (
        <Box sx={{ px: 2, pb: 2 }}>
          <TransferStatus transfer={transfer} />
        </Box>
      )}
    </Card>
  );
}
