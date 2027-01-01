use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use serde::Deserialize;
use std::sync::Arc;

use crate::{
    models::ApiResponse,
    services::autostart::{self, Reason, Status},
    state::AppState,
};

fn context(state: &AppState) -> autostart::Context {
    state
        .autostart
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone()
}

pub async fn get_autostart(State(state): State<Arc<AppState>>) -> Json<ApiResponse<Status>> {
    let status = autostart::status(&context(&state)).await;
    Json(ApiResponse::success("Autostart status", status))
}

#[derive(Deserialize)]
pub struct AutostartRequest {
    enabled: bool,
}

fn failure(error: autostart::ServiceError) -> Response {
    let status = if error.refusal {
        StatusCode::CONFLICT
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    let reason = error.reason;
    (
        status,
        Json(ApiResponse::<Reason> {
            success: false,
            message: reason.message.clone(),
            data: Some(reason),
        }),
    )
        .into_response()
}

pub async fn put_autostart(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AutostartRequest>,
) -> Response {
    let context = context(&state);
    let result = if body.enabled {
        autostart::install(&context).await
    } else {
        autostart::remove(&context).await
    };
    match result {
        Ok(status) => Json(ApiResponse::success("Autostart updated", status)).into_response(),
        Err(error) => failure(error),
    }
}
