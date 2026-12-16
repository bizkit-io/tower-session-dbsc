//! The browser side of DBSC, played with a P-256 key against an axum app behind `DbscLayer`.

use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use metrics::{SharedString, Unit};
use metrics_util::CompositeKey;
use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::{
  Bound, Dbsc, DbscConfig, DbscLayer, MemoryKeyStore, MemorySessionStore, RequireBoundLayer,
};

const ORIGIN: &str = "https://w.bizkit.io";
const CLEARED_COOKIE: &str = "__Host-dbsc=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict";

fn app(config: DbscConfig) -> Router {
  async fn login(dbsc: Dbsc, headers: HeaderMap) -> Response {
    let binding = headers["x-binding"].to_str().unwrap();
    let header = dbsc.registration_header(binding).await.unwrap();
    ([("secure-session-registration", header)], "logged in").into_response()
  }
  async fn bound(dbsc: Dbsc, headers: HeaderMap) -> String {
    let binding = headers["x-binding"].to_str().unwrap();
    format!("{:?}", dbsc.bound(binding).await.unwrap())
  }
  async fn logout(dbsc: Dbsc, headers: HeaderMap) -> Response {
    let binding = headers["x-binding"].to_str().unwrap();
    let clear_cookie = dbsc.end(binding).await.unwrap();
    ([("set-cookie", clear_cookie)], "logged out").into_response()
  }
  Router::new()
    .route("/login", get(login))
    .route("/bound", get(bound))
    .route("/logout", get(logout))
    .route(
      "/protected",
      get(|| async { "protected" }).route_layer(RequireBoundLayer::new(header_binding)),
    )
    .layer(DbscLayer::new(
      config,
      MemorySessionStore::default(),
      MemoryKeyStore::default(),
    ))
}

fn header_binding(request: &Request) -> Option<String> {
  let binding = request.headers().get("x-binding")?;
  binding.to_str().ok().map(str::to_string)
}

fn signing_key() -> SigningKey {
  loop {
    if let Ok(key) = SigningKey::from_slice(&rand::random::<[u8; 32]>()) {
      return key;
    }
  }
}

fn jwk(key: &SigningKey) -> Value {
  let point = key.verifying_key().to_sec1_point(false);
  json!({
    "kty": "EC",
    "crv": "P-256",
    "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
    "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
  })
}

fn jwt(header: Value, payload: Value, key: &SigningKey) -> String {
  let header = URL_SAFE_NO_PAD.encode(header.to_string());
  let payload = URL_SAFE_NO_PAD.encode(payload.to_string());
  let signing_input = format!("{header}.{payload}");
  let signature: Signature = key.sign(signing_input.as_bytes());
  format!(
    "{signing_input}.{}",
    URL_SAFE_NO_PAD.encode(signature.to_bytes())
  )
}

fn registration_proof(key: &SigningKey, challenge: &str, authorization: &str) -> String {
  jwt(
    json!({"typ": "dbsc+jwt", "alg": "ES256", "jwk": jwk(key)}),
    json!({"jti": challenge, "authorization": authorization}),
    key,
  )
}

fn refresh_proof(key: &SigningKey, challenge: &str) -> String {
  jwt(
    json!({"typ": "dbsc+jwt", "alg": "ES256"}),
    json!({"jti": challenge}),
    key,
  )
}

/// The value of an sf-string parameter, enough for the headers this crate writes.
fn parameter(header: &str, name: &str) -> String {
  let start = header.find(&format!("{name}=\"")).unwrap() + name.len() + 2;
  header[start..][..header[start..].find('"').unwrap()].to_string()
}

async fn send(app: &Router, request: Request) -> Response {
  app.clone().oneshot(request).await.unwrap()
}

async fn body(response: Response) -> String {
  String::from_utf8(
    to_bytes(response.into_body(), 1 << 16)
      .await
      .unwrap()
      .to_vec(),
  )
  .unwrap()
}

/// The registration header's challenge and authorization.
async fn log_in(app: &Router, binding: &str) -> (String, String) {
  let request = Request::get("/login")
    .header("x-binding", binding)
    .body(Body::empty())
    .unwrap();
  let response = send(app, request).await;
  let header = response.headers()["secure-session-registration"]
    .to_str()
    .unwrap();
  assert!(
    header.starts_with("(ES256 ES384 RS256);path=\"/api/dbsc/register\";"),
    "{header}"
  );
  (
    parameter(header, "challenge"),
    parameter(header, "authorization"),
  )
}

/// Like Chrome, which sends the authorization only in the proof.
fn register_request(proof: &str) -> Request {
  Request::post("/api/dbsc/register")
    .header("secure-session-response", format!("\"{proof}\""))
    .body(Body::empty())
    .unwrap()
}

fn refresh_request(session_id: &str, proof: Option<&str>) -> Request {
  let mut request =
    Request::post("/api/dbsc/refresh").header("sec-secure-session-id", format!("\"{session_id}\""));
  if let Some(proof) = proof {
    request = request.header("secure-session-response", format!("\"{proof}\""));
  }
  request.body(Body::empty()).unwrap()
}

/// The bound cookie's value and the session id.
async fn register(app: &Router, binding: &str, key: &SigningKey) -> (String, String) {
  let (challenge, authorization) = log_in(app, binding).await;
  let response = send(
    app,
    register_request(&registration_proof(key, &challenge, &authorization)),
  )
  .await;
  assert_eq!(response.status(), StatusCode::OK);
  assert_eq!(response.headers()["cache-control"], "no-store");
  let cookie = bound_cookie(&response);
  let challenge_header = response.headers()["secure-session-challenge"].clone();
  let instructions: Value = serde_json::from_str(&body(response).await).unwrap();
  let id = instructions["session_identifier"].as_str().unwrap();
  assert!(
    challenge_header
      .to_str()
      .unwrap()
      .ends_with(&format!(";id=\"{id}\"")),
    "the first refresh needs no 403 round trip"
  );
  assert_eq!(instructions["refresh_url"], "/api/dbsc/refresh");
  assert_eq!(
    instructions["scope"],
    json!({"origin": ORIGIN, "include_site": false, "scope_specification": []})
  );
  assert_eq!(
    instructions["credentials"],
    json!([{"type": "cookie", "name": "__Host-dbsc", "attributes": "Path=/; Secure; HttpOnly; SameSite=Strict"}])
  );
  (
    cookie,
    instructions["session_identifier"]
      .as_str()
      .unwrap()
      .to_string(),
  )
}

fn bound_cookie(response: &Response) -> String {
  let set_cookie = response.headers()["set-cookie"].to_str().unwrap();
  assert!(
    set_cookie.ends_with("; Max-Age=600; Path=/; Secure; HttpOnly; SameSite=Strict"),
    "{set_cookie}"
  );
  set_cookie
    .strip_prefix("__Host-dbsc=")
    .unwrap()
    .split(';')
    .next()
    .unwrap()
    .to_string()
}

async fn bound(app: &Router, binding: &str, cookie: Option<&str>) -> String {
  let mut request = Request::get("/bound").header("x-binding", binding);
  if let Some(cookie) = cookie {
    request = request.header("cookie", format!("JSESSIONID=x; __Host-dbsc={cookie}"));
  }
  body(send(app, request.body(Body::empty()).unwrap()).await).await
}

async fn protected(app: &Router, binding: Option<&str>, cookie: Option<&str>) -> StatusCode {
  let mut request = Request::get("/protected");
  if let Some(binding) = binding {
    request = request.header("x-binding", binding);
  }
  if let Some(cookie) = cookie {
    request = request.header("cookie", format!("JSESSIONID=x; __Host-dbsc={cookie}"));
  }
  send(app, request.body(Body::empty()).unwrap())
    .await
    .status()
}

/// The challenge of a 403 refresh answer.
fn challenge(response: &Response, session_id: &str) -> String {
  assert_eq!(response.status(), StatusCode::FORBIDDEN);
  next_challenge(response, session_id)
}

/// The `Secure-Session-Challenge` of any answer.
fn next_challenge(response: &Response, session_id: &str) -> String {
  let header = response.headers()["secure-session-challenge"]
    .to_str()
    .unwrap();
  assert!(
    header.ends_with(&format!(";id=\"{session_id}\"")),
    "{header}"
  );
  header[1..].split('"').next().unwrap().to_string()
}

#[tokio::test]
async fn binds_the_session_to_the_key_and_refreshes_the_cookie() {
  let app = app(DbscConfig::new(ORIGIN));
  let key = signing_key();
  assert_eq!(
    bound(&app, "b1", None).await,
    format!("{:?}", Bound::NotRegistered)
  );

  let (cookie, id) = register(&app, "b1", &key).await;
  assert_eq!(bound(&app, "b1", Some(&cookie)).await, "Valid");
  assert_eq!(
    bound(&app, "b1", None).await,
    "Invalid",
    "a stolen session cookie alone"
  );
  assert_eq!(bound(&app, "b1", Some("forged")).await, "Invalid");
  assert_eq!(bound(&app, "b2", Some(&cookie)).await, "NotRegistered");

  let first = challenge(&send(&app, refresh_request(&id, None)).await, &id);
  let proof = refresh_proof(&key, &first);
  let response = send(&app, refresh_request(&id, Some(&proof))).await;
  assert_eq!(response.status(), StatusCode::OK);
  let refreshed = bound_cookie(&response);
  assert_eq!(
    body(response).await,
    "",
    "an empty body keeps the instructions"
  );
  assert_eq!(bound(&app, "b1", Some(&refreshed)).await, "Valid");
  assert_eq!(
    bound(&app, "b1", Some(&cookie)).await,
    "Valid",
    "the old cookie still works for a minute"
  );

  let replay = send(&app, refresh_request(&id, Some(&proof))).await;
  let second = challenge(&replay, &id);
  assert_ne!(first, second, "a used challenge is answered with a new one");
}

#[tokio::test]
async fn accepts_a_proof_for_an_older_outstanding_challenge() {
  let app = app(DbscConfig::new(ORIGIN));
  let key = signing_key();
  let (_, id) = register(&app, "b1", &key).await;
  let older = challenge(&send(&app, refresh_request(&id, None)).await, &id);
  challenge(&send(&app, refresh_request(&id, None)).await, &id);
  let response = send(
    &app,
    refresh_request(&id, Some(&refresh_proof(&key, &older))),
  )
  .await;
  assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn treats_an_expired_cookie_as_invalid() {
  let mut config = DbscConfig::new(ORIGIN);
  config.cookie_lifetime = Duration::ZERO;
  let app = app(config);
  let key = signing_key();
  let (challenge, authorization) = log_in(&app, "b1").await;
  let response = send(
    &app,
    register_request(&registration_proof(&key, &challenge, &authorization)),
  )
  .await;
  let set_cookie = response.headers()["set-cookie"].to_str().unwrap();
  let value = set_cookie
    .strip_prefix("__Host-dbsc=")
    .unwrap()
    .split(';')
    .next()
    .unwrap();
  assert_eq!(bound(&app, "b1", Some(value)).await, "Invalid");
}

#[tokio::test]
async fn rejects_bad_registrations() {
  let app = app(DbscConfig::new(ORIGIN));
  let key = signing_key();
  let (challenge, authorization) = log_in(&app, "b1").await;
  let reject = async |proof: String| send(&app, register_request(&proof)).await.status();

  let other = signing_key();
  let signed_by_another_key = jwt(
    json!({"typ": "dbsc+jwt", "alg": "ES256", "jwk": jwk(&key)}),
    json!({"jti": challenge, "authorization": authorization}),
    &other,
  );
  assert_eq!(reject(signed_by_another_key).await, StatusCode::BAD_REQUEST);
  let wrong_type = jwt(
    json!({"typ": "JWT", "alg": "ES256", "jwk": jwk(&key)}),
    json!({"jti": challenge, "authorization": authorization}),
    &key,
  );
  assert_eq!(reject(wrong_type).await, StatusCode::BAD_REQUEST);
  let header = URL_SAFE_NO_PAD.encode(json!({"typ": "dbsc+jwt", "alg": "none"}).to_string());
  let payload =
    URL_SAFE_NO_PAD.encode(json!({"jti": challenge, "authorization": authorization}).to_string());
  assert_eq!(
    reject(format!("{header}.{payload}.")).await,
    StatusCode::BAD_REQUEST
  );
  assert_eq!(
    reject(registration_proof(&key, "made-up", &authorization)).await,
    StatusCode::BAD_REQUEST
  );
  assert_eq!(
    reject(registration_proof(&key, &challenge, "made-up")).await,
    StatusCode::BAD_REQUEST
  );
  let without_authorization = jwt(
    json!({"typ": "dbsc+jwt", "alg": "ES256", "jwk": jwk(&key)}),
    json!({"jti": challenge}),
    &key,
  );
  assert_eq!(reject(without_authorization).await, StatusCode::BAD_REQUEST);

  // The rejections above used neither the challenge nor the token.
  assert_eq!(
    reject(registration_proof(&key, &challenge, &authorization)).await,
    StatusCode::OK
  );
  assert_eq!(
    reject(registration_proof(&key, &challenge, &authorization)).await,
    StatusCode::BAD_REQUEST,
    "a registration is single use"
  );
  let missing = Request::post("/api/dbsc/register")
    .body(Body::empty())
    .unwrap();
  assert_eq!(send(&app, missing).await.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn rejects_refresh_proofs_from_another_key() {
  let app = app(DbscConfig::new(ORIGIN));
  let key = signing_key();
  let (cookie, id) = register(&app, "b1", &key).await;
  let challenge = challenge(&send(&app, refresh_request(&id, None)).await, &id);
  let response = send(
    &app,
    refresh_request(&id, Some(&refresh_proof(&signing_key(), &challenge))),
  )
  .await;
  assert_eq!(response.status(), StatusCode::BAD_REQUEST);
  let with_key = jwt(
    json!({"typ": "dbsc+jwt", "alg": "ES256", "jwk": jwk(&key)}),
    json!({"jti": challenge}),
    &key,
  );
  let response = send(&app, refresh_request(&id, Some(&with_key))).await;
  assert_eq!(
    response.status(),
    StatusCode::BAD_REQUEST,
    "a refresh proof brings no key"
  );
  assert_eq!(
    bound(&app, "b1", Some(&cookie)).await,
    "Valid",
    "the real device keeps its session"
  );
}

#[tokio::test]
async fn ends_the_session_on_logout_and_for_unknown_ids() {
  let app = app(DbscConfig::new(ORIGIN));
  let key = signing_key();
  let (cookie, id) = register(&app, "b1", &key).await;
  let request = Request::get("/logout")
    .header("x-binding", "b1")
    .body(Body::empty())
    .unwrap();
  let response = send(&app, request).await;
  assert_eq!(response.status(), StatusCode::OK);
  assert_eq!(response.headers()["set-cookie"], CLEARED_COOKIE);
  assert_eq!(bound(&app, "b1", Some(&cookie)).await, "NotRegistered");

  for id in [id.as_str(), "unknown"] {
    let response = send(&app, refresh_request(id, None)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["set-cookie"], CLEARED_COOKIE);
    assert_eq!(body(response).await, r#"{"continue":false}"#);
  }
}

#[tokio::test]
async fn a_new_registration_replaces_the_earlier_one() {
  let app = app(DbscConfig::new(ORIGIN));
  let (first_cookie, first_id) = register(&app, "b1", &signing_key()).await;
  let (second_cookie, _) = register(&app, "b1", &signing_key()).await;
  assert_eq!(bound(&app, "b1", Some(&first_cookie)).await, "Invalid");
  assert_eq!(bound(&app, "b1", Some(&second_cookie)).await, "Valid");
  let response = send(&app, refresh_request(&first_id, None)).await;
  assert_eq!(body(response).await, r#"{"continue":false}"#);
}

#[tokio::test]
async fn leaves_the_endpoints_to_another_app_when_asked() {
  let response = send(&app(DbscConfig::check_only()), refresh_request("id", None)).await;
  assert_eq!(response.status(), StatusCode::NOT_FOUND);
  let response = send(
    &app(DbscConfig::new(ORIGIN)),
    Request::get("/api/dbsc/refresh")
      .body(Body::empty())
      .unwrap(),
  )
  .await;
  assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn refreshes_with_the_challenge_of_the_previous_answer() {
  let app = app(DbscConfig::new(ORIGIN));
  let key = signing_key();
  let (_, id) = register(&app, "b1", &key).await;
  let first = challenge(&send(&app, refresh_request(&id, None)).await, &id);
  let response = send(
    &app,
    refresh_request(&id, Some(&refresh_proof(&key, &first))),
  )
  .await;
  assert_eq!(response.status(), StatusCode::OK);
  let next = next_challenge(&response, &id);
  let response = send(
    &app,
    refresh_request(&id, Some(&refresh_proof(&key, &next))),
  )
  .await;
  assert_eq!(response.status(), StatusCode::OK, "no 403 round trip");
}

#[tokio::test]
async fn the_old_cookie_ends_with_the_grace() {
  let mut config = DbscConfig::new(ORIGIN);
  config.rotation_grace = Duration::ZERO;
  let app = app(config);
  let key = signing_key();
  let (cookie, id) = register(&app, "b1", &key).await;
  let first = challenge(&send(&app, refresh_request(&id, None)).await, &id);
  let response = send(
    &app,
    refresh_request(&id, Some(&refresh_proof(&key, &first))),
  )
  .await;
  let refreshed = bound_cookie(&response);
  assert_eq!(bound(&app, "b1", Some(&cookie)).await, "Invalid");
  assert_eq!(bound(&app, "b1", Some(&refreshed)).await, "Valid");
}

/// The value of a counter in a snapshot, 0 when it is missing.
fn counter(
  snapshot: &[(CompositeKey, Option<Unit>, Option<SharedString>, DebugValue)],
  name: &str,
  label: (&str, &str),
) -> u64 {
  snapshot
    .iter()
    .find(|(key, ..)| {
      key.key().name() == name && key.key().labels().any(|l| (l.key(), l.value()) == label)
    })
    .map_or(0, |(.., value)| match value {
      DebugValue::Counter(count) => *count,
      other => panic!("{name} is {other:?}"),
    })
}

/// The metrics recorder is local to the thread, so this runs on one.
#[test]
fn counts_bad_signatures_and_skipped_refreshes() {
  let recorder = DebuggingRecorder::new();
  let snapshotter = recorder.snapshotter();
  let runtime = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();
  metrics::with_local_recorder(&recorder, || {
    crate::describe_metrics();
    let snapshot = snapshotter.snapshot().into_vec();
    assert_eq!(
      snapshot
        .iter()
        .filter(|(key, ..)| key.key().name() == "dbsc_refreshes_total")
        .count(),
      1,
      "bad_signature starts at 0, so that increase() sees the first one"
    );
    runtime.block_on(async {
      let app = app(DbscConfig::new(ORIGIN));
      let (_, id) = register(&app, "b1", &signing_key()).await;
      let challenge = challenge(&send(&app, refresh_request(&id, None)).await, &id);
      let stolen = refresh_proof(&signing_key(), &challenge);
      let response = send(&app, refresh_request(&id, Some(&stolen))).await;
      assert_eq!(response.status(), StatusCode::BAD_REQUEST);
      let malformed = send(&app, refresh_request(&id, Some("not-a-jwt"))).await;
      assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

      let request = Request::get("/bound")
        .header("x-binding", "b1")
        .header(
          "secure-session-skipped",
          r#"unreachable;session_identifier="1", made_up"#,
        )
        .body(Body::empty())
        .unwrap();
      send(&app, request).await;
    });
  });
  let snapshot = snapshotter.snapshot().into_vec();
  assert_eq!(
    counter(
      &snapshot,
      "dbsc_refreshes_total",
      ("result", "bad_signature")
    ),
    1
  );
  assert_eq!(
    counter(&snapshot, "dbsc_refreshes_total", ("result", "rejected")),
    1
  );
  assert_eq!(
    counter(&snapshot, "dbsc_skipped_total", ("reason", "unreachable")),
    1
  );
  assert_eq!(
    counter(&snapshot, "dbsc_skipped_total", ("reason", "other")),
    1
  );
}

/// Like Chrome, which signs the challenge it got in advance only when the cookie is about to
/// expire, long after a 403 challenge would have.
#[tokio::test]
async fn challenges_sent_in_advance_outlive_the_cookie_and_expired_ones_are_replaced() {
  let mut config = DbscConfig::new(ORIGIN);
  config.challenge_lifetime = Duration::from_secs(1);
  let app = app(config);
  let key = signing_key();
  let (_, id) = register(&app, "b1", &key).await;

  let expiring = challenge(&send(&app, refresh_request(&id, None)).await, &id);
  tokio::time::sleep(Duration::from_millis(1200)).await;
  let response = send(
    &app,
    refresh_request(&id, Some(&refresh_proof(&key, &expiring))),
  )
  .await;
  let fresh = challenge(&response, &id);
  let response = send(
    &app,
    refresh_request(&id, Some(&refresh_proof(&key, &fresh))),
  )
  .await;
  assert_eq!(
    response.status(),
    StatusCode::OK,
    "Chrome retries with the fresh one"
  );

  let in_advance = next_challenge(&response, &id);
  tokio::time::sleep(Duration::from_millis(1200)).await;
  let response = send(
    &app,
    refresh_request(&id, Some(&refresh_proof(&key, &in_advance))),
  )
  .await;
  assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn require_bound_rejects_only_device_bound_sessions_without_their_cookie() {
  let app = app(DbscConfig::new(ORIGIN));
  assert_eq!(
    protected(&app, None, None).await,
    StatusCode::OK,
    "no app session"
  );
  assert_eq!(
    protected(&app, Some("b1"), None).await,
    StatusCode::OK,
    "a browser without DBSC"
  );

  let (cookie, _) = register(&app, "b1", &signing_key()).await;
  assert_eq!(
    protected(&app, Some("b1"), None).await,
    StatusCode::UNAUTHORIZED
  );
  assert_eq!(
    protected(&app, Some("b1"), Some("wrong")).await,
    StatusCode::UNAUTHORIZED
  );
  assert_eq!(
    protected(&app, Some("b1"), Some(&cookie)).await,
    StatusCode::OK
  );
  assert_eq!(
    protected(&app, Some("b2"), Some(&cookie)).await,
    StatusCode::OK,
    "another app session that never registered"
  );
}

#[tokio::test]
async fn require_bound_fails_outside_dbsc_layer() {
  let app = Router::new().route(
    "/protected",
    get(|| async { "protected" }).route_layer(RequireBoundLayer::new(header_binding)),
  );
  assert_eq!(
    protected(&app, None, None).await,
    StatusCode::INTERNAL_SERVER_ERROR
  );
}
