use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tauri::{
    ipc::{Channel, InvokeResponseBody},
    plugin::{PluginApi, PluginHandle},
    AppHandle, Emitter, Runtime,
};
use tracing::warn;

use crate::error::Result;
use crate::models::*;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RegisterListenerArgs {
    event: &'static str,
    handler: Channel,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiscoveredPeersResponse {
    peers: Vec<BlePeer>,
}

#[derive(Serialize)]
struct EmptyArgs {}

// Initializes the Android Kotlin plugin class (`com.flying.plugin.ble.BlePlugin`)
// and wires native events through Tauri IPC channels onto `AppHandle`.
pub fn init<R: Runtime, C: DeserializeOwned>(
    app: &AppHandle<R>,
    api: PluginApi<R, C>,
) -> Result<Ble<R>> {
    #[cfg(target_os = "android")]
    let handle = api.register_android_plugin("com.flying.plugin.ble", "BlePlugin")?;

    let app_peer = app.clone();
    let peer_channel = Channel::new(move |body| {
        if let InvokeResponseBody::Json(json) = body {
            match serde_json::from_str::<BlePeer>(&json) {
                Ok(peer) => {
                    let _ = app_peer.emit(EVENT_PEER_DISCOVERED, peer);
                }
                Err(e) => warn!("Failed to parse peer-discovered payload: {e}"),
            }
        }
        Ok(())
    });

    let app_signal = app.clone();
    let signal_channel = Channel::new(move |body| {
        if let InvokeResponseBody::Json(json) = body {
            match serde_json::from_str::<IncomingSignalEvent>(&json) {
                Ok(evt) => {
                    let _ = app_signal.emit(EVENT_SIGNAL_RECEIVED, evt);
                }
                Err(e) => warn!("Failed to parse signal-received payload: {e}"),
            }
        }
        Ok(())
    });

    let app_decision = app.clone();
    let decision_channel = Channel::new(move |body| {
        if let InvokeResponseBody::Json(json) = body {
            match serde_json::from_str::<IncomingTransferDecisionEvent>(&json) {
                Ok(evt) => {
                    let _ = app_decision.emit(EVENT_INCOMING_DECISION, evt);
                }
                Err(e) => warn!("Failed to parse incoming-transfer-decision payload: {e}"),
            }
        }
        Ok(())
    });

    let _: serde_json::Value = handle.run_mobile_plugin(
        "registerListener",
        RegisterListenerArgs {
            event: "peer-discovered",
            handler: peer_channel,
        },
    )?;

    let _: serde_json::Value = handle.run_mobile_plugin(
        "registerListener",
        RegisterListenerArgs {
            event: "signal-received",
            handler: signal_channel,
        },
    )?;

    let _: serde_json::Value = handle.run_mobile_plugin(
        "registerListener",
        RegisterListenerArgs {
            event: "incoming-transfer-decision",
            handler: decision_channel,
        },
    )?;

    Ok(Ble(handle))
}

/// Access to the mobile BLE APIs backed by Android `SimpleDroidBLE`.
pub struct Ble<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> Ble<R> {
    pub async fn check_permissions(&self) -> Result<PermissionStatus> {
        self.0
            .run_mobile_plugin_async("checkBlePermissions", EmptyArgs {})
            .await
            .map_err(Into::into)
    }

    pub async fn request_permissions(&self) -> Result<PermissionStatus> {
        self.0
            .run_mobile_plugin_async("requestBlePermissions", EmptyArgs {})
            .await
            .map_err(Into::into)
    }

    pub async fn start(&self, config: LocalDeviceInfo) -> Result<()> {
        let _: serde_json::Value = self
            .0
            .run_mobile_plugin_async("start", config)
            .await?;
        Ok(())
    }

    pub async fn stop(&self) -> Result<()> {
        let _: serde_json::Value = self
            .0
            .run_mobile_plugin_async("stop", EmptyArgs {})
            .await?;
        Ok(())
    }

    pub async fn get_discovered_peers(&self) -> Result<Vec<BlePeer>> {
        let res: DiscoveredPeersResponse = self
            .0
            .run_mobile_plugin_async("getDiscoveredPeers", EmptyArgs {})
            .await?;
        Ok(res.peers)
    }

    pub async fn send_signal(&self, req: SendSignalRequest) -> Result<SignalResponse> {
        self.0
            .run_mobile_plugin_async("sendSignal", req)
            .await
            .map_err(Into::into)
    }

    pub async fn disconnect_peer(&self, req: DisconnectPeerRequest) -> Result<()> {
        let _: serde_json::Value = self
            .0
            .run_mobile_plugin_async("disconnectPeer", req)
            .await?;
        Ok(())
    }

    pub async fn reply_signal(&self, req: ReplySignalRequest) -> Result<()> {
        let _: serde_json::Value = self
            .0
            .run_mobile_plugin_async("replySignal", req)
            .await?;
        Ok(())
    }

    pub async fn start_hotspot(&self) -> Result<HotspotCredentialsDto> {
        self.0
            .run_mobile_plugin_async("startHotspot", EmptyArgs {})
            .await
            .map_err(Into::into)
    }

    pub async fn join_hotspot(&self, req: JoinHotspotRequest) -> Result<JoinHotspotResponse> {
        self.0
            .run_mobile_plugin_async("joinHotspot", req)
            .await
            .map_err(Into::into)
    }

    pub async fn stop_hotspot(&self) -> Result<()> {
        let _: serde_json::Value = self
            .0
            .run_mobile_plugin_async("stopHotspot", EmptyArgs {})
            .await?;
        Ok(())
    }

    pub async fn show_incoming_prompt(
        &self,
        req: ShowIncomingPromptRequest,
    ) -> Result<ShowIncomingPromptResponse> {
        self.0
            .run_mobile_plugin_async("showIncomingPrompt", req)
            .await
            .map_err(Into::into)
    }

    pub async fn dismiss_incoming_prompt(&self, req: DismissIncomingPromptRequest) -> Result<()> {
        let _: serde_json::Value = self
            .0
            .run_mobile_plugin_async("dismissIncomingPrompt", req)
            .await?;
        Ok(())
    }

    pub async fn open_notification_settings(&self) -> Result<()> {
        let _: serde_json::Value = self
            .0
            .run_mobile_plugin_async("openNotificationSettings", EmptyArgs {})
            .await?;
        Ok(())
    }

    pub async fn open_overlay_settings(&self) -> Result<()> {
        let _: serde_json::Value = self
            .0
            .run_mobile_plugin_async("openOverlaySettings", EmptyArgs {})
            .await?;
        Ok(())
    }
}
