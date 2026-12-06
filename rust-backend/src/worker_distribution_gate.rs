//! Fail-closed public Worker distribution gate.
//!
//! The baseline mounts the installer and `/worker/dist/*` routes behind a
//! source-reviewed gate that answers 503 until an owner-approved, signed and
//! independently verified release exists. This port has no signing material
//! and no public artifact to serve, so it registers the same paths with the
//! same fail-closed answer instead of letting them fall through to a generic
//! 404 that a client could mistake for "not found, try another path".
//!
//! Every mounted path answers `503 WORKER_SIGNED_RELEASE_PENDING` with
//! `Cache-Control: no-store`, the exact baseline code and message. The fallback
//! only claims the `/worker/install*` and `/worker/dist/*` prefixes; any other
//! path is answered with the shared canonical not-found body, so a `/worker/*`
//! near-miss is refused while an unrelated path keeps the gateway's own
//! unknown-path contract. Replacing this with a 200 requires a reviewed source
//! change supplying signing trust, not a runtime toggle.

use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;

const PENDING_CODE: &str = "WORKER_SIGNED_RELEASE_PENDING";
const PENDING_MESSAGE: &str = "Verified Worker installer requires a signed and approved release.";
const NOT_FOUND_CODE: &str = "NOT_FOUND";
const NOT_FOUND_MESSAGE: &str = "Endpoint not found";

/// router
///
/// @description Mount the baseline installer and distribution paths with the
/// fail-closed pending response. Every method answers 503 because the gate is
/// a distribution policy, not a route implementation. Never registered by the
/// default application; the canonical fixture gateway mounts it.
pub fn router() -> Router {

    Router::new()
        .route("/worker/install.sh", any(pending))
        .route("/worker/install-linux.sh", any(pending))
        .route("/worker/install-macos.sh", any(pending))
        .route("/worker/install.ps1", any(pending))
        .route("/worker/install-windows.ps1", any(pending))
        .route("/worker/dist/WORKER_RELEASE", any(pending))
        .route("/worker/dist/SHA256SUMS", any(pending))
        .route("/worker/dist/SHA256SUMS.sig", any(pending))
        .route("/worker/dist/{file}", any(pending))
        .fallback(distribution_fallback)
}

/// distribution_fallback
///
/// @description Any other `/worker/install*` or `/worker/dist/*` path is still
/// gated rather than exposed. A path this module does not own is answered with
/// the shared canonical not-found body, so the terminal gateway response is
/// identical to any other unknown route and this module cannot claim a route
/// it does not own.
async fn distribution_fallback(request: Request) -> Response {

    let path = request.uri().path();
    if !is_gated_path(path) {
        return not_found();
    }

    pending().await
}

/// is_gated_path
///
/// @description Exact baseline prefix rule for the distribution surface. The
/// installer prefix intentionally matches the whole `/worker/install` family,
/// and the distribution prefix requires the trailing slash.
pub fn is_gated_path(path: &str) -> bool {

    path.starts_with("/worker/install") || path.starts_with("/worker/dist/")
}

async fn pending() -> Response {

    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({"code": PENDING_CODE, "error": PENDING_MESSAGE})),
    ).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

/// not_found
///
/// @description Shared canonical unknown-path body. The canonical gateway uses
/// this same function as its terminal fallback so a path that this module does
/// not own is indistinguishable from any other unknown route.
pub fn not_found() -> Response {

    let mut response = (
        StatusCode::NOT_FOUND,
        axum::Json(serde_json::json!({"code": NOT_FOUND_CODE, "error": NOT_FOUND_MESSAGE})),
    ).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}
