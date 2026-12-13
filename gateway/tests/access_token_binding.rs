use chrono::{DateTime, Utc};
use laravel::db::sqlx;
use laravel::db::sqlx::{Connection, SqliteConnection};

use app::auth::oauth_resource_service::{AuthenticationError, hash_token, verify_access_token};
use app::database::migrations;

const RESOURCE: &str = "https://example.invalid/mcp";
const FUTURE_EXPIRY: &str = "2026-12-05T12:00:00Z";
const EXPIRED_AT_NOW: &str = "2026-12-04T12:00:00Z";
const READ_ONLY_SCOPES: &str = "[\"mcp_worker.read\"]";
const READ_AND_TERMINAL_SCOPES: &str = "[\"mcp_worker.read\",\"mcp_worker.terminal\"]";

const CONFIDENTIAL_TOKEN: &str = "synthetic-confidential-bearer";
const LEGACY_TOKEN: &str = "synthetic-legacy-bearer";
const SCOPE_TOKEN: &str = "synthetic-scope-bearer";
const PUBLIC_TOKEN: &str = "synthetic-public-bearer";
const REVOKED_TOKEN: &str = "synthetic-revoked-bearer";
const EXPIRED_TOKEN: &str = "synthetic-expired-bearer";
const DISABLED_OWNER_TOKEN: &str = "synthetic-disabled-owner-bearer";

fn now() -> DateTime<Utc> {

    DateTime::parse_from_rfc3339("2026-12-04T12:00:00Z")
        .expect("fixture timestamp").to_utc()
}

async fn seed_access_token(
    connection: &mut SqliteConnection,
    identity: (&str, &str),
    client_id: &str,
    principal_id: &str,
    owner_user_id: Option<&str>,
    scopes_json: &str,
    expires_at: &str,
) {

    let (row_id,token)=identity;
    sqlx::query(
        "INSERT INTO mcp_oauth_access_tokens
         (id,owner_user_id,token_hash,client_id,principal_id,resource,scopes_json,expires_at,created_at)
         VALUES (?,?,?,?,?,?,?,?,'2026-12-04T12:00:00Z')",
    )
    .bind(row_id)
    .bind(owner_user_id)
    .bind(hash_token(token))
    .bind(client_id)
    .bind(principal_id)
    .bind(RESOURCE)
    .bind(scopes_json)
    .bind(expires_at)
    .execute(connection).await.expect("seed synthetic access token");
}

async fn last_used_at(connection: &mut SqliteConnection, row_id: &str) -> Option<String> {

    let used_at: Option<String> = sqlx::query_scalar(
        "SELECT last_used_at FROM mcp_oauth_access_tokens WHERE id=?",
    )
    .bind(row_id)
    .fetch_one(connection).await.expect("read usage timestamp");

    used_at
}

async fn fixture_connection() -> SqliteConnection {

    let mut connection = SqliteConnection::connect("sqlite::memory:")
        .await.expect("open fixture");
    migrations::migrate_schema(&mut connection).await.expect("migrate fixture");

    sqlx::raw_sql(
        "INSERT INTO users
         (id,username,password_hash,role,status,principal_id,profile_id,created_at,updated_at)
         VALUES
         ('owner-a','owner-a','synthetic','user','active','principal-a','profile-a','2026-12-04','2026-12-04'),
         ('owner-b','owner-b','synthetic','user','active','principal-b','profile-b','2026-12-04','2026-12-04'),
         ('owner-pub','owner-pub','synthetic','user','active','principal-pub','profile-pub','2026-12-04','2026-12-04');
         INSERT INTO mcp_oauth_clients
         (id,client_id,client_secret_hash,is_public,display_name,principal_id,profile_id,
          owner_user_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at)
         VALUES
         ('confidential-row-client','confidential-client','placeholder',0,'Confidential','principal-a',
          'profile-a','owner-a','[]','[\"mcp_worker.read\",\"mcp_worker.terminal\"]','2026-12-04','2026-12-04'),
         ('legacy-row-client','legacy-client','placeholder',0,'Legacy','principal-legacy',
          'profile-legacy',NULL,'[]','[\"mcp_worker.read\",\"mcp_worker.terminal\"]','2026-12-04','2026-12-04'),
         ('public-row-client','public-client','placeholder',1,'Public','principal-public',
          'profile-public',NULL,'[]','[\"mcp_worker.read\",\"offline_access\"]','2026-12-04','2026-12-04');",
    ).execute(&mut connection).await.expect("seed synthetic clients");

    seed_access_token(
        &mut connection, ("confidential-row", CONFIDENTIAL_TOKEN), "confidential-client",
        "principal-a", Some("owner-a"), READ_ONLY_SCOPES, FUTURE_EXPIRY,
    ).await;
    seed_access_token(
        &mut connection, ("legacy-row", LEGACY_TOKEN), "legacy-client",
        "principal-legacy", None, READ_AND_TERMINAL_SCOPES, FUTURE_EXPIRY,
    ).await;
    seed_access_token(
        &mut connection, ("scope-row", SCOPE_TOKEN), "confidential-client",
        "principal-a", Some("owner-a"), READ_AND_TERMINAL_SCOPES, FUTURE_EXPIRY,
    ).await;
    seed_access_token(
        &mut connection, ("public-row", PUBLIC_TOKEN), "public-client",
        "principal-pub", Some("owner-pub"), READ_ONLY_SCOPES, FUTURE_EXPIRY,
    ).await;
    seed_access_token(
        &mut connection, ("revoked-row", REVOKED_TOKEN), "confidential-client",
        "principal-a", Some("owner-a"), READ_ONLY_SCOPES, FUTURE_EXPIRY,
    ).await;
    seed_access_token(
        &mut connection, ("expired-row", EXPIRED_TOKEN), "confidential-client",
        "principal-a", Some("owner-a"), READ_ONLY_SCOPES, EXPIRED_AT_NOW,
    ).await;
    seed_access_token(
        &mut connection, ("disabled-owner-row", DISABLED_OWNER_TOKEN), "confidential-client",
        "principal-a", Some("owner-a"), READ_ONLY_SCOPES, FUTURE_EXPIRY,
    ).await;

    sqlx::query(
        "UPDATE mcp_oauth_access_tokens SET revoked_at='2026-12-04T11:00:00Z' WHERE id='revoked-row'",
    ).execute(&mut connection).await.expect("revoke synthetic token");

    connection
}

#[tokio::test]
async fn confidential_grant_rejected_when_client_principal_changed() {

    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET principal_id='principal-recentered'
         WHERE client_id='confidential-client'",
    ).execute(&mut connection).await.expect("recenter synthetic client identity");

    let denied = verify_access_token(
        &mut connection, CONFIDENTIAL_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InvalidPrincipal)));
    assert_eq!(last_used_at(&mut connection, "confidential-row").await, None);
}

#[tokio::test]
async fn confidential_grant_rejected_when_client_owner_reassigned() {

    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET owner_user_id='owner-b'
         WHERE client_id='confidential-client'",
    ).execute(&mut connection).await.expect("reassign synthetic client owner");

    let denied = verify_access_token(
        &mut connection, CONFIDENTIAL_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InvalidPrincipal)));
    assert_eq!(last_used_at(&mut connection, "confidential-row").await, None);
}

#[tokio::test]
async fn legacy_confidential_grant_with_null_owner_remains_valid() {

    let mut connection = fixture_connection().await;
    let principal = verify_access_token(
        &mut connection, LEGACY_TOKEN, RESOURCE, now(),
    ).await.expect("legacy grant without stored owner");

    assert_eq!(principal.owner_user_id, None);
    assert_eq!(principal.principal_id, "principal-legacy");
    assert_eq!(
        principal.scopes,
        vec!["mcp_worker.read".to_string(), "mcp_worker.terminal".to_string()],
    );
}

#[tokio::test]
async fn null_owner_grant_rejected_when_client_later_gains_owner() {

    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET owner_user_id='owner-b' WHERE client_id='legacy-client'",
    ).execute(&mut connection).await.expect("assign owner to legacy client");

    let denied = verify_access_token(
        &mut connection, LEGACY_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InvalidPrincipal)));
    assert_eq!(last_used_at(&mut connection, "legacy-row").await, None);
}

#[tokio::test]
async fn stored_owner_mismatch_rejected_after_client_owner_removed() {

    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET owner_user_id=NULL WHERE client_id='confidential-client'",
    ).execute(&mut connection).await.expect("remove owner from owned client");

    let denied = verify_access_token(
        &mut connection, CONFIDENTIAL_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InvalidPrincipal)));
    assert_eq!(last_used_at(&mut connection, "confidential-row").await, None);
}

#[tokio::test]
async fn malformed_client_allowlist_fails_closed() {

    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET allowed_scopes_json='not-json' WHERE client_id='confidential-client'",
    ).execute(&mut connection).await.expect("corrupt allowlist");

    let denied = verify_access_token(
        &mut connection, CONFIDENTIAL_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InsufficientScope)));
    assert_eq!(last_used_at(&mut connection, "confidential-row").await, None);
}

#[tokio::test]
async fn confidential_grant_rejects_scope_outside_current_client_allowlist() {

    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET allowed_scopes_json='[\"mcp_worker.read\"]'
         WHERE client_id='confidential-client'",
    ).execute(&mut connection).await.expect("narrow synthetic client allowlist");

    let denied = verify_access_token(
        &mut connection, SCOPE_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InsufficientScope)));
    assert_eq!(last_used_at(&mut connection, "scope-row").await, None);
}

#[tokio::test]
async fn confidential_grant_with_empty_client_allowlist_is_denied() {

    // Converted from the historical "empty allowlist preserves issued scopes"
    // positive test. An empty-but-valid allowlist is corrupt/legacy-inconsistent
    // metadata for a confidential grant (no baseline creation path writes it),
    // so it must fail closed instead of grandfathering the stored scopes.
    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET allowed_scopes_json='[]' WHERE client_id='confidential-client'",
    ).execute(&mut connection).await.expect("seed empty allowlist");

    let denied = verify_access_token(
        &mut connection, SCOPE_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InsufficientScope)));
    assert_eq!(last_used_at(&mut connection, "scope-row").await, None);
}

#[tokio::test]
async fn mixed_element_client_allowlist_fails_closed() {

    // Non-string elements must not be silently dropped. Dropping them would
    // turn a mixed array into a valid-looking partial allowlist.
    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET allowed_scopes_json='[\"mcp_worker.read\",42]'
         WHERE client_id='confidential-client'",
    ).execute(&mut connection).await.expect("seed mixed allowlist");

    let denied = verify_access_token(
        &mut connection, CONFIDENTIAL_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InsufficientScope)));
    assert_eq!(last_used_at(&mut connection, "confidential-row").await, None);
}

#[tokio::test]
async fn non_string_client_allowlist_fails_closed() {

    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET allowed_scopes_json='[42]' WHERE client_id='confidential-client'",
    ).execute(&mut connection).await.expect("seed non-string allowlist");

    let denied = verify_access_token(
        &mut connection, CONFIDENTIAL_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InsufficientScope)));
    assert_eq!(last_used_at(&mut connection, "confidential-row").await, None);
}

#[tokio::test]
async fn scope_narrowing_to_empty_on_confidential_client_is_denied() {

    // A grant whose stored scopes were narrowed to an empty list cannot satisfy
    // any request and must not be silently accepted.
    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_access_tokens SET scopes_json='[]' WHERE id='scope-row'",
    ).execute(&mut connection).await.expect("narrow synthetic grant to empty");

    let denied = verify_access_token(
        &mut connection, SCOPE_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InsufficientScope)));
    assert_eq!(last_used_at(&mut connection, "scope-row").await, None);
}

#[tokio::test]
async fn owned_public_client_with_foreign_owner_is_rejected() {

    // The client row carries an owner different from the grant's raw stored
    // owner. Even though the effective (COALESCE) owner of the grant is the
    // grant owner, the client's own owner is a foreign identity.
    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET owner_user_id='owner-b', principal_id='principal-pub'
         WHERE client_id='public-client'",
    ).execute(&mut connection).await.expect("assign foreign client owner");

    let denied = verify_access_token(
        &mut connection, PUBLIC_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InvalidPrincipal)));
    assert_eq!(last_used_at(&mut connection, "public-row").await, None);
}

#[tokio::test]
async fn owned_public_client_matching_grant_owner_remains_valid() {

    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET owner_user_id='owner-pub', principal_id='principal-pub'
         WHERE client_id='public-client'",
    ).execute(&mut connection).await.expect("assign matching client owner");

    let principal = verify_access_token(
        &mut connection, PUBLIC_TOKEN, RESOURCE, now(),
    ).await.expect("owned public client bound to same owner");

    assert_eq!(principal.owner_user_id.as_deref(), Some("owner-pub"));
    assert_eq!(principal.principal_id, "principal-pub");
}

#[tokio::test]
async fn owned_public_client_with_wrong_principal_is_rejected() {

    // The owner matches the raw grant owner, but the client was re-centred on a
    // different principal. validate_owned_public_client rejects that; the
    // access verifier must too, or the old human authority would survive a
    // client re-principalling.
    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET owner_user_id='owner-pub', principal_id='principal-other'
         WHERE client_id='public-client'",
    ).execute(&mut connection).await.expect("re-centre owned public client principal");

    let denied = verify_access_token(
        &mut connection, PUBLIC_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InvalidPrincipal)));
    assert_eq!(last_used_at(&mut connection, "public-row").await, None);
}

#[tokio::test]
async fn public_grant_with_null_raw_owner_and_current_client_owner_is_rejected() {

    // The raw stored owner is NULL while the client gained an owner whose
    // principal would otherwise match. That owner appeared after issuance, so
    // the grant must not inherit it.
    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_access_tokens SET owner_user_id=NULL WHERE id='public-row'",
    ).execute(&mut connection).await.expect("drop raw grant owner");
    sqlx::query(
        "UPDATE mcp_oauth_clients SET owner_user_id='owner-pub', principal_id='principal-pub'
         WHERE client_id='public-client'",
    ).execute(&mut connection).await.expect("assign current client owner");

    let denied = verify_access_token(
        &mut connection, PUBLIC_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InvalidPrincipal)));
    assert_eq!(last_used_at(&mut connection, "public-row").await, None);
}

#[tokio::test]
async fn valid_unowned_public_grant_with_user_principal_is_accepted() {

    // Real registration writes an unowned client whose principal is the
    // synthetic "principal:public:<id>", while the grant principal is the
    // consenting user's principal. That is the shape real issuance produces.
    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET principal_id='principal:public:public-client'
         WHERE client_id='public-client'",
    ).execute(&mut connection).await.expect("set synthetic public client principal");

    let principal = verify_access_token(
        &mut connection, PUBLIC_TOKEN, RESOURCE, now(),
    ).await.expect("real-shape unowned public grant verifies");

    assert_eq!(principal.owner_user_id.as_deref(), Some("owner-pub"));
    assert_eq!(principal.principal_id, "principal-pub");
    assert_eq!(
        last_used_at(&mut connection, "public-row").await.as_deref(),
        Some("2026-12-04T12:00:00.000Z"),
    );
}

#[tokio::test]
async fn public_grant_with_null_stored_owner_is_rejected() {

    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_access_tokens SET owner_user_id=NULL WHERE id='public-row'",
    ).execute(&mut connection).await.expect("drop public grant owner");

    let denied = verify_access_token(
        &mut connection, PUBLIC_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InvalidPrincipal)));
    assert_eq!(last_used_at(&mut connection, "public-row").await, None);
}

#[tokio::test]
async fn public_grant_promoted_to_confidential_client_is_rejected() {

    let mut connection = fixture_connection().await;
    let public_principal = verify_access_token(
        &mut connection, PUBLIC_TOKEN, RESOURCE, now(),
    ).await.expect("public grant starts valid");
    assert_eq!(public_principal.principal_id, "principal-pub");

    // Promotion to confidential must not inherit the public identity.
    sqlx::query(
        "UPDATE mcp_oauth_clients SET is_public=0, principal_id='principal-service'
         WHERE client_id='public-client'",
    ).execute(&mut connection).await.expect("promote synthetic public client");

    let denied = verify_access_token(
        &mut connection, PUBLIC_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InvalidPrincipal)));
}

#[tokio::test]
async fn confidential_grant_with_non_user_owner_role_is_rejected() {

    // Refresh validate_public_owner requires an owned client's user to be
    // role="user". The access verifier must apply the same rule, otherwise a
    // promoted or re-roled owner keeps acting through an issued grant.
    let mut connection = fixture_connection().await;
    sqlx::query("UPDATE users SET role='admin' WHERE id='owner-a'")
        .execute(&mut connection).await.expect("promote grant owner role");

    let denied = verify_access_token(
        &mut connection, CONFIDENTIAL_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InvalidPrincipal)));
    assert_eq!(last_used_at(&mut connection, "confidential-row").await, None);

    // An unowned env-admin grant has no user row and stays exempt from the
    // role rule, so it must still verify.
    let legacy = verify_access_token(
        &mut connection, LEGACY_TOKEN, RESOURCE, now(),
    ).await.expect("unowned legacy grant remains valid");
    assert!(legacy.owner_user_id.is_none());
}

#[tokio::test]
async fn revoked_and_expired_take_precedence_over_binding_change() {

    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients
         SET principal_id='principal-changed', owner_user_id='owner-b'
         WHERE client_id='confidential-client'",
    ).execute(&mut connection).await.expect("invalidate synthetic binding");

    let revoked = verify_access_token(
        &mut connection, REVOKED_TOKEN, RESOURCE, now(),
    ).await;
    assert!(matches!(revoked, Err(AuthenticationError::RevokedToken)));
    assert_eq!(last_used_at(&mut connection, "revoked-row").await, None);

    let expired = verify_access_token(
        &mut connection, EXPIRED_TOKEN, RESOURCE, now(),
    ).await;
    assert!(matches!(expired, Err(AuthenticationError::TokenExpired)));
    assert_eq!(last_used_at(&mut connection, "expired-row").await, None);
}

#[tokio::test]
async fn owner_disabled_still_rejected() {

    let mut connection = fixture_connection().await;
    let valid = verify_access_token(
        &mut connection, CONFIDENTIAL_TOKEN, RESOURCE, now(),
    ).await.expect("binding-correct grant before owner disable");
    assert_eq!(valid.owner_user_id.as_deref(), Some("owner-a"));

    sqlx::query("UPDATE users SET status='disabled' WHERE id='owner-a'")
        .execute(&mut connection).await.expect("disable synthetic owner");

    // A separate unused token keeps its telemetry NULL for this denial.
    let denied = verify_access_token(
        &mut connection, DISABLED_OWNER_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::UserDisabled)));
    assert_eq!(last_used_at(&mut connection, "disabled-owner-row").await, None);
}

#[tokio::test]
async fn empty_client_allowlist_is_rejected_even_when_grant_scopes_are_present() {

    // Pins the end-to-end behavior: an empty client allowlist denies a
    // confidential grant that still carries issued scopes. Two independent
    // guards produce this result (the explicit empty-allowlist check and the
    // scope-membership loop, which cannot match anything against an empty
    // list), so removing either one alone does not flip this test. It guards
    // the contract, not the individual line.
    let mut connection = fixture_connection().await;
    sqlx::query(
        "UPDATE mcp_oauth_clients SET allowed_scopes_json='[]' WHERE client_id='confidential-client'",
    ).execute(&mut connection).await.expect("seed empty allowlist");

    let denied = verify_access_token(
        &mut connection, CONFIDENTIAL_TOKEN, RESOURCE, now(),
    ).await;

    assert!(matches!(denied, Err(AuthenticationError::InsufficientScope)));
    assert_eq!(last_used_at(&mut connection, "confidential-row").await, None);
}

#[tokio::test]
async fn concurrent_revoke_during_usage_write_is_refused() {

    // Simulates the race the verification SELECT cannot see: the grant is
    // revoked in the database before the last-used write. With the
    // `revoked_at IS NULL` predicate the write affects zero rows, and the
    // service must refuse rather than return a principal for a revoked grant.
    let mut connection = fixture_connection().await;
    sqlx::query("UPDATE mcp_oauth_access_tokens SET revoked_at='2026-12-04T11:30:00Z' WHERE id='confidential-row'")
        .execute(&mut connection).await.expect("revoke before usage");

    let usage_rows = app::repositories::mcp_oauth_repository::record_access_token_usage(
        &mut connection, "confidential-row", "2026-12-04T12:00:00.000Z",
    ).await.expect("attempt usage write after revoke");

    assert_eq!(usage_rows, 0, "a revoked grant must not receive a usage write");
    assert_eq!(last_used_at(&mut connection, "confidential-row").await, None);
}

#[tokio::test]
async fn narrowed_public_client_allowlist_is_enforced() {

    // A public client is registered with an explicit scope list, so a later
    // restriction must apply the same way it does for confidential clients.
    // The registered public fixture holds read + offline_access with a
    // read-only grant; narrowing its allowlist to read alone keeps that grant
    // valid, while a grant that also carries offline_access is refused.
    let mut connection = fixture_connection().await;

    let allowed = verify_access_token(
        &mut connection, PUBLIC_TOKEN, RESOURCE, now(),
    ).await.expect("read-only public grant within a narrowed allowlist");
    assert_eq!(allowed.principal_id, "principal-pub");

    sqlx::query(
        "UPDATE mcp_oauth_clients SET allowed_scopes_json='[\"mcp_worker.read\"]'
         WHERE client_id='public-client'",
    ).execute(&mut connection).await.expect("narrow public allowlist");

    seed_access_token(
        &mut connection, ("public-offline-row", "synthetic-public-offline-bearer"),
        "public-client", "principal-pub", Some("owner-pub"),
        "[\"mcp_worker.read\",\"offline_access\"]", FUTURE_EXPIRY,
    ).await;
    let denied = verify_access_token(
        &mut connection, "synthetic-public-offline-bearer", RESOURCE, now(),
    ).await;
    assert!(matches!(denied, Err(AuthenticationError::InsufficientScope)));
    assert_eq!(last_used_at(&mut connection, "public-offline-row").await, None);
}
