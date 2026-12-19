use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConfirmRequest {
    pub message: String,
    pub title: Option<String>,
    pub ok_label: Option<String>,
    pub cancel_label: Option<String>,
}
