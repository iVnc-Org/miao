use axum::{
    extract::{Query, State},
    http::StatusCode,
};
use serde::Deserialize;
use std::sync::Arc;

use crate::{
    responses::{status_error, success, HandlerResult},
    services::{programs::Report, singbox::sing_box_is_running},
    state::AppState,
};

#[derive(Deserialize)]
pub struct Draft {
    #[serde(default)]
    names: String,
}

pub async fn get(
    State(state): State<Arc<AppState>>,
    Query(draft): Query<Draft>,
) -> HandlerResult<Report> {
    let mut names = Vec::new();
    if !draft.names.is_empty() {
        for name in draft.names.split(',') {
            if names.len() >= 64 || name.len() > 255 {
                return Err(status_error(
                    StatusCode::BAD_REQUEST,
                    "Expected at most 64 program names of up to 255 bytes each",
                ));
            }
            names.push(name.to_owned());
        }
    }
    let app = state.clone();
    let mut report = tokio::task::spawn_blocking(move || app.programs.report(names))
        .await
        .map_err(|_| status_error(StatusCode::INTERNAL_SERVER_ERROR, "Program lookup failed"))?;
    report.set_running(sing_box_is_running(&state).await);
    Ok(success("Programs loaded", report))
}

#[cfg(test)]
mod tests {
    use crate::test_support::{empty_request, response_json, test_app};
    use axum::http::StatusCode;
    use tower::ServiceExt;

    #[tokio::test]
    async fn draft_limits_count_decoded_bytes_and_allow_lookup_when_stopped() {
        let app = test_app(Default::default()).await;
        let max_name = "猫".repeat(85);
        let mut names = vec!["curl"; 64];
        names[0] = &max_name;
        let uri = |s: &str| format!("/api/programs?names={}", urlencoding::encode(s));
        for invalid in [format!("{max_name}x"), format!("{},ssh", names.join(","))] {
            let response = app
                .clone()
                .oneshot(empty_request("GET", &uri(&invalid)))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        let response = app
            .oneshot(empty_request("GET", &uri(&names.join(","))))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let json = response_json(response).await;
        assert_eq!(json["success"], true);
        assert_eq!(json["data"]["observing"], false);
        assert!(json["data"]["programs"].is_array());
        assert_eq!(json["data"]["names"].as_array().unwrap().len(), 64);
        assert_eq!(json["data"]["names"][0]["name"], max_name);
    }
}
