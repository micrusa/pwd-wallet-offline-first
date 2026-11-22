use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use sea_orm::DbErr;

pub(crate) struct ApiError(pub(crate) StatusCode, pub(crate) &'static str);
pub(crate) type ResultApi<T> = Result<T, ApiError>;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, self.1).into_response()
    }
}

impl From<DbErr> for ApiError {
    fn from(error: DbErr) -> Self {
        eprintln!("database error: {error}");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "Internal database error")
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(error: serde_json::Error) -> Self {
        eprintln!("serialization error: {error}");
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal serialization error",
        )
    }
}

pub(crate) fn bad_request() -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, "Invalid request")
}

pub(crate) fn unauthorized() -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, "Authentication failed")
}

pub(crate) fn conflict(message: &'static str) -> ApiError {
    ApiError(StatusCode::CONFLICT, message)
}

pub(crate) fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "The server has no vault yet")
}
