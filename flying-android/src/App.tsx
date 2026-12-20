import { useState } from "react";
import {
  Box,
  ThemeProvider,
  createTheme,
  CssBaseline,
  Paper,
  BottomNavigation,
  BottomNavigationAction,
} from "@mui/material";
import {
  Search as SearchIcon,
  Edit as EditIcon,
  Radar as RadarIcon,
  Settings as SettingsIcon,
} from "@mui/icons-material";
import TransferIcon from "@mui/icons-material/SwapHoriz";
import {
  DiscoverPage,
  TransferPage,
  SettingsPage,
  CollabEditPage,
  NearbyPage,
} from "./pages";
import { SnackbarProvider } from "./hooks";
import IncomingTransferDialog from "./components/IncomingTransferDialog";

const tabs = [
  { label: "Discover", icon: <SearchIcon />, component: DiscoverPage },
  { label: "Transfer", icon: <TransferIcon />, component: TransferPage },
  { label: "Nearby", icon: <RadarIcon />, component: NearbyPage },
  { label: "Collab", icon: <EditIcon />, component: CollabEditPage },
  { label: "Settings", icon: <SettingsIcon />, component: SettingsPage },
];

const theme = createTheme({
  palette: {
    mode: "light",
    primary: {
      main: "#1976d2",
    },
  },
});

function App() {
  const [currentTab, setCurrentTab] = useState(0);

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <Box
        sx={{
          display: "flex",
          flexDirection: "column",
          height: "100vh",
          bgcolor: "#f5f5f5",
        }}
      >
        {/* Main content area */}
        <SnackbarProvider>
          <Box
            sx={{
              flexGrow: 1,
              overflow: "auto",
              p: 3,
              pt: 5,
              pb: 7,
            }}
          >
            {tabs.map(({ component: Page }, index) => (
              <Box key={index} hidden={currentTab !== index}>
                <Page active={currentTab === index} />
              </Box>
            ))}
          </Box>
          <IncomingTransferDialog />
        </SnackbarProvider>

        {/* Bottom Navigation */}
        <Paper
          sx={{
            position: "fixed",
            bottom: 0,
            left: 0,
            right: 0,
            pb: "env(safe-area-inset-bottom)",
            pl: "env(safe-area-inset-left)",
            pr: "env(safe-area-inset-right)",
          }}
          elevation={3}
        >
          <BottomNavigation
            value={currentTab}
            onChange={(_event, newValue) => setCurrentTab(newValue)}
            showLabels
          >
            {tabs.map((tab, index) => (
              <BottomNavigationAction
                key={index}
                label={tab.label}
                icon={tab.icon}
                sx={{ minWidth: 0, px: 0.25 }}
              />
            ))}
          </BottomNavigation>
        </Paper>
      </Box>
    </ThemeProvider>
  );
}

export default App;
