use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{FromRequestParts, Request};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, SET_COOKIE};
use http::request::Parts;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use metrics::counter;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tower::{Layer, Service};
use tracing::{error, info, warn};

use crate::proof::{ProofError, verify_refresh, verify_registration};
use crate::protocol::{self, Credential, END_SESSION, Scope, ScopeRule, SessionInstructions};
use crate::store::{self, DbscSession, KeyStore, PreviousCookie, SessionStore};

#[derive(Clone, Debug)]
pub struct DbscConfig {
  pub registration_path: String,
  pub refresh_path: String,
  /// Off in an app that shares the stores but leaves registration and refresh to another app on
  /// the same origin.
  pub handle_endpoints: bool,
  pub cookie_name: String,
  /// Chrome only attaches the bound cookie when its Domain, Path, Secure, HttpOnly and SameSite
  /// match these.
  pub cookie_attributes: String,
  pub cookie_lifetime: Duration,
  /// How long the cookie before a refresh stays valid, for the requests already on their way.
  pub rotation_grace: Duration,
  pub session_lifetime: Duration,
  /// Challenges sent in advance, with a registration or a refresh, also cover the cookie lifetime.
  pub challenge_lifetime: Duration,
  /// The origin the session covers, like `https://w.bizkit.io`.
  pub scope_origin: String,
  /// Without rules the session covers the whole origin.
  pub scope_specification: Vec<ScopeRule>,
}

impl DbscConfig {
  pub fn new(scope_origin: impl Into<String>) -> Self {
    Self {
      registration_path: "/api/dbsc/register".into(),
      refresh_path: "/api/dbsc/refresh".into(),
      handle_endpoints: true,
      cookie_name: "__Host-dbsc".into(),
      cookie_attributes: "Path=/; Secure; HttpOnly; SameSite=Strict".into(),
      cookie_lifetime: Duration::from_secs(10 * 60),
      rotation_grace: Duration::from_secs(60),
      session_lifetime: Duration::from_secs(60 * 24 * 60 * 60),
      challenge_lifetime: Duration::from_secs(5 * 60),
      scope_origin: scope_origin.into(),
      scope_specification: Vec::new(),
    }
  }

  /// For an app that only checks bound cookies, and leaves registration and refresh to another
  /// app on the same origin that shares the stores.
  pub fn check_only() -> Self {
    Self {
      handle_endpoints: false,
      ..Self::new("")
    }
  }
}

/// Whether a request carries a valid bound cookie for the app session it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
  /// The app session has no DBSC session: the browser lacks DBSC, or has not registered yet.
  NotRegistered,
  Valid,
  /// The app session is device bound, but the cookie is missing, wrong or expired. The request
  /// may come from a stolen app session cookie.
  Invalid,
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Hides the store types, so that the handle and the service have no type parameters for them.
trait Engine: Send + Sync {
  fn bound<'a>(
    &'a self,
    binding: &'a str,
    cookie: Option<&'a str>,
  ) -> BoxFuture<'a, store::Result<Bound>>;
  fn registration_header<'a>(
    &'a self,
    binding: &'a str,
  ) -> BoxFuture<'a, store::Result<HeaderValue>>;
  fn end<'a>(&'a self, binding: &'a str) -> BoxFuture<'a, store::Result<HeaderValue>>;
  fn register<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Response>;
  fn refresh<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Response>;
  fn config(&self) -> &DbscConfig;
}

struct Inner<S, K> {
  config: DbscConfig,
  sessions: S,
  keys: K,
}

fn now() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .unwrap_or_default()
    .as_secs()
}

fn random_token() -> String {
  URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

fn hash(cookie: &str) -> [u8; 32] {
  Sha256::digest(cookie.as_bytes()).into()
}

/// The draft makes these headers sf-strings, but tolerating a bare value costs nothing.
fn sf_string_header(headers: &HeaderMap, name: &str) -> Option<String> {
  let value = headers.get(name)?.to_str().ok()?.trim();
  if value.starts_with('"') {
    protocol::parse_sf_string(value)
  } else {
    Some(value.to_string()).filter(|value| !value.is_empty())
  }
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
  headers
    .get_all(COOKIE)
    .iter()
    .filter_map(|value| value.to_str().ok())
    .flat_map(|value| value.split(';'))
    .filter_map(|pair| pair.trim().split_once('='))
    .find(|(cookie_name, _)| *cookie_name == name)
    .map(|(_, value)| value)
}

fn rejected(status: StatusCode) -> Response {
  (status, [(CACHE_CONTROL, "no-store")]).into_response()
}

fn json(body: String) -> Response {
  (
    [
      (CONTENT_TYPE, "application/json"),
      (CACHE_CONTROL, "no-store"),
    ],
    body,
  )
    .into_response()
}

impl<S: SessionStore, K: KeyStore> Inner<S, K> {
  fn set_cookie(&self, value: &str) -> Option<HeaderValue> {
    let config = &self.config;
    let max_age = config.cookie_lifetime.as_secs();
    let cookie = format!(
      "{}={value}; Max-Age={max_age}; {}",
      config.cookie_name, config.cookie_attributes
    );
    HeaderValue::from_str(&cookie).ok()
  }

  fn clear_cookie(&self) -> store::Result<HeaderValue> {
    let config = &self.config;
    let cookie = format!(
      "{}=; Max-Age=0; {}",
      config.cookie_name, config.cookie_attributes
    );
    HeaderValue::from_str(&cookie).map_err(|_| store::Error("invalid cookie configuration".into()))
  }

  async fn bound(&self, binding: &str, cookie: Option<&str>) -> store::Result<Bound> {
    let Some(id) = self.sessions.find_by_binding(binding).await? else {
      return Ok(Bound::NotRegistered);
    };
    let Some(session) = self.sessions.get(&id).await? else {
      return Ok(Bound::NotRegistered);
    };
    let Some(cookie) = cookie.map(hash) else {
      return Ok(Bound::Invalid);
    };
    let now = now();
    let current = session.cookie_expires > now && bool::from(cookie.ct_eq(&session.cookie_hash));
    let previous = session
      .previous_cookie
      .is_some_and(|previous| previous.expires > now && bool::from(cookie.ct_eq(&previous.hash)));
    Ok(if current || previous {
      Bound::Valid
    } else {
      Bound::Invalid
    })
  }

  async fn registration_header(&self, binding: &str) -> store::Result<HeaderValue> {
    let token = random_token();
    let challenge = random_token();
    let ttl = self.config.challenge_lifetime;
    self.sessions.add_registration(&token, binding, ttl).await?;
    self.sessions.add_challenge(&token, &challenge, ttl).await?;
    let header = protocol::registration_header(&self.config.registration_path, &challenge, &token);
    HeaderValue::from_str(&header).map_err(|e| store::Error(e.to_string()))
  }

  async fn end(&self, binding: &str) -> store::Result<HeaderValue> {
    self.delete_binding(binding).await?;
    self.clear_cookie()
  }

  async fn delete_binding(&self, binding: &str) -> store::Result<()> {
    if let Some(id) = self.sessions.find_by_binding(binding).await? {
      self.sessions.delete(&id).await?;
      self.keys.delete(&id).await?;
    }
    Ok(())
  }

  async fn register(&self, headers: &HeaderMap) -> Response {
    let token = headers
      .get(AUTHORIZATION)
      .and_then(|value| value.to_str().ok());
    let proof = sf_string_header(headers, protocol::RESPONSE);
    let (Some(token), Some(proof)) = (token, proof) else {
      warn!("DBSC registration without authorization or proof");
      counter!("dbsc_registrations_total", "result" => "rejected").increment(1);
      return rejected(StatusCode::BAD_REQUEST);
    };
    let proof = match verify_registration(&proof, token) {
      Ok(proof) => proof,
      Err(e) => {
        warn!(reason = %e, "DBSC registration proof rejected");
        counter!("dbsc_registrations_total", "result" => "rejected").increment(1);
        return rejected(StatusCode::BAD_REQUEST);
      }
    };
    match self.create_session(token, proof).await {
      Ok(Some(response)) => {
        counter!("dbsc_registrations_total", "result" => "registered").increment(1);
        response
      }
      Ok(None) => {
        warn!("DBSC registration with an unknown token or challenge");
        counter!("dbsc_registrations_total", "result" => "rejected").increment(1);
        rejected(StatusCode::BAD_REQUEST)
      }
      Err(e) => {
        error!(error = %e, "DBSC registration failed");
        counter!("dbsc_registrations_total", "result" => "error").increment(1);
        rejected(StatusCode::INTERNAL_SERVER_ERROR)
      }
    }
  }

  /// `None` when the token or the challenge is unknown, expired or already used.
  async fn create_session(
    &self,
    token: &str,
    proof: crate::proof::Proof,
  ) -> store::Result<Option<Response>> {
    if !self
      .sessions
      .take_challenge(token, &proof.challenge)
      .await?
    {
      return Ok(None);
    }
    let Some(binding) = self.sessions.take_registration(token).await? else {
      return Ok(None);
    };
    let Some(key) = proof.key else {
      return Ok(None);
    };
    // A second login in the same app session replaces the first device binding.
    self.delete_binding(&binding).await?;

    let config = &self.config;
    let id = random_token();
    let cookie = random_token();
    let now = now();
    let session = DbscSession {
      id: id.clone(),
      binding,
      algorithm: proof.algorithm,
      cookie_hash: hash(&cookie),
      cookie_expires: now + config.cookie_lifetime.as_secs(),
      previous_cookie: None,
      expires: now + config.session_lifetime.as_secs(),
    };
    self.keys.put(&id, &key, config.session_lifetime).await?;
    self.sessions.create(&session).await?;

    let instructions = SessionInstructions {
      session_identifier: &id,
      refresh_url: &config.refresh_path,
      scope: Scope {
        origin: &config.scope_origin,
        include_site: false,
        scope_specification: &config.scope_specification,
      },
      credentials: [Credential {
        kind: "cookie",
        name: &config.cookie_name,
        attributes: &config.cookie_attributes,
      }],
    };
    let body = serde_json::to_string(&instructions).map_err(|e| store::Error(e.to_string()))?;
    let set_cookie = self
      .set_cookie(&cookie)
      .ok_or_else(|| store::Error("invalid cookie configuration".into()))?;
    let next_challenge = self
      .new_challenge(&id, self.next_challenge_lifetime())
      .await?;
    info!(session = %id, "DBSC session registered");
    let mut response = json(body);
    response.headers_mut().insert(SET_COOKIE, set_cookie);
    response
      .headers_mut()
      .insert(protocol::CHALLENGE, next_challenge);
    Ok(Some(response))
  }

  async fn refresh(&self, headers: &HeaderMap) -> Response {
    let Some(id) = sf_string_header(headers, protocol::SESSION_ID) else {
      warn!("DBSC refresh without a session id");
      counter!("dbsc_refreshes_total", "result" => "rejected").increment(1);
      return rejected(StatusCode::BAD_REQUEST);
    };
    let proof = sf_string_header(headers, protocol::RESPONSE);
    match self.refresh_session(&id, proof.as_deref()).await {
      Ok(response) => response,
      Err(e) => {
        error!(error = %e, session = %id, "DBSC refresh failed");
        counter!("dbsc_refreshes_total", "result" => "error").increment(1);
        rejected(StatusCode::INTERNAL_SERVER_ERROR)
      }
    }
  }

  async fn refresh_session(&self, id: &str, proof: Option<&str>) -> store::Result<Response> {
    let session = self.sessions.get(id).await?;
    let key = match &session {
      Some(_) => self.keys.get(id).await?,
      None => None,
    };
    let (Some(session), Some(key)) = (session, key) else {
      info!(session = %id, "DBSC refresh of an ended session");
      counter!("dbsc_refreshes_total", "result" => "ended").increment(1);
      let mut response = json(END_SESSION.into());
      response
        .headers_mut()
        .insert(SET_COOKIE, self.clear_cookie()?);
      return Ok(response);
    };
    let Some(proof) = proof else {
      counter!("dbsc_refreshes_total", "result" => "challenged").increment(1);
      return self.challenge(id).await;
    };
    let proof = match verify_refresh(proof, &key, session.algorithm) {
      Ok(proof) => proof,
      // Chrome ends its session on these 4xx answers. Only a client without the key gets here,
      // so the stored session is kept for the real device.
      Err(ProofError::BadSignature) => {
        // The client knows a live session id, but not its key: someone else may be using it.
        warn!(session = %id, "DBSC refresh signed by another key, the session id may be stolen");
        counter!("dbsc_refreshes_total", "result" => "bad_signature").increment(1);
        return Ok(rejected(StatusCode::BAD_REQUEST));
      }
      Err(e) => {
        warn!(reason = %e, session = %id, "DBSC refresh proof rejected");
        counter!("dbsc_refreshes_total", "result" => "rejected").increment(1);
        return Ok(rejected(StatusCode::BAD_REQUEST));
      }
    };
    if !self.sessions.take_challenge(id, &proof.challenge).await? {
      // A stale or reused challenge: Chrome retries with the new one.
      counter!("dbsc_refreshes_total", "result" => "challenged").increment(1);
      return self.challenge(id).await;
    }
    let cookie = random_token();
    let now = now();
    let mut session = session;
    session.previous_cookie = Some(PreviousCookie {
      hash: session.cookie_hash,
      expires: session
        .cookie_expires
        .min(now + self.config.rotation_grace.as_secs()),
    });
    session.cookie_hash = hash(&cookie);
    session.cookie_expires = now + self.config.cookie_lifetime.as_secs();
    self.sessions.update(&session).await?;
    let set_cookie = self
      .set_cookie(&cookie)
      .ok_or_else(|| store::Error("invalid cookie configuration".into()))?;
    // Chrome keeps it for the next refresh, which then needs no 403 round trip.
    let next_challenge = self
      .new_challenge(id, self.next_challenge_lifetime())
      .await?;
    counter!("dbsc_refreshes_total", "result" => "refreshed").increment(1);
    // An empty body keeps the session instructions from the registration.
    Ok(
      (
        [
          (SET_COOKIE, set_cookie),
          (CACHE_CONTROL, HeaderValue::from_static("no-store")),
          (HeaderName::from_static(protocol::CHALLENGE), next_challenge),
        ],
        "",
      )
        .into_response(),
    )
  }

  async fn challenge(&self, id: &str) -> store::Result<Response> {
    let header = self
      .new_challenge(id, self.config.challenge_lifetime)
      .await?;
    let mut response = rejected(StatusCode::FORBIDDEN);
    response.headers_mut().insert(protocol::CHALLENGE, header);
    Ok(response)
  }

  /// Chrome signs the challenge it got in advance only when the cookie is about to expire. A
  /// shorter life would make every refresh fall back to the 403 round trip.
  fn next_challenge_lifetime(&self) -> Duration {
    self.config.cookie_lifetime + self.config.challenge_lifetime
  }

  /// A `Secure-Session-Challenge` value for the session `id`.
  async fn new_challenge(&self, id: &str, lifetime: Duration) -> store::Result<HeaderValue> {
    let challenge = random_token();
    self
      .sessions
      .add_challenge(id, &challenge, lifetime)
      .await?;
    HeaderValue::from_str(&protocol::challenge_header(&challenge, id))
      .map_err(|e| store::Error(e.to_string()))
  }
}

impl<S: SessionStore, K: KeyStore> Engine for Inner<S, K> {
  fn bound<'a>(
    &'a self,
    binding: &'a str,
    cookie: Option<&'a str>,
  ) -> BoxFuture<'a, store::Result<Bound>> {
    Box::pin(Inner::bound(self, binding, cookie))
  }

  fn registration_header<'a>(
    &'a self,
    binding: &'a str,
  ) -> BoxFuture<'a, store::Result<HeaderValue>> {
    Box::pin(Inner::registration_header(self, binding))
  }

  fn end<'a>(&'a self, binding: &'a str) -> BoxFuture<'a, store::Result<HeaderValue>> {
    Box::pin(Inner::end(self, binding))
  }

  fn register<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Response> {
    Box::pin(Inner::register(self, headers))
  }

  fn refresh<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Response> {
    Box::pin(Inner::refresh(self, headers))
  }

  fn config(&self) -> &DbscConfig {
    &self.config
  }
}

/// What a request handler sees of DBSC. Extract it in axum handlers.
#[derive(Clone)]
pub struct Dbsc {
  engine: Arc<dyn Engine>,
  cookie: Option<String>,
}

impl Dbsc {
  /// Checks the request's bound cookie against the DBSC session of the app session `binding`.
  pub async fn bound(&self, binding: &str) -> store::Result<Bound> {
    self.engine.bound(binding, self.cookie.as_deref()).await
  }

  /// The `Secure-Session-Registration` header value that makes the browser bind the app session
  /// `binding` to a device key. Add it to the response that completes a login.
  pub async fn registration_header(&self, binding: &str) -> store::Result<HeaderValue> {
    self.engine.registration_header(binding).await
  }

  /// Ends the DBSC session of the app session `binding`, for example on logout. Add the returned
  /// `Set-Cookie` value to the response, so the browser drops the bound cookie as well.
  pub async fn end(&self, binding: &str) -> store::Result<HeaderValue> {
    self.engine.end(binding).await
  }
}

impl<St: Send + Sync> FromRequestParts<St> for Dbsc {
  type Rejection = StatusCode;

  async fn from_request_parts(parts: &mut Parts, _state: &St) -> Result<Self, Self::Rejection> {
    parts.extensions.get::<Dbsc>().cloned().ok_or_else(|| {
      error!("Dbsc extracted on a route without DbscLayer");
      StatusCode::INTERNAL_SERVER_ERROR
    })
  }
}

#[derive(Clone)]
pub struct DbscLayer {
  engine: Arc<dyn Engine>,
}

impl DbscLayer {
  pub fn new<S: SessionStore, K: KeyStore>(config: DbscConfig, sessions: S, keys: K) -> Self {
    Self {
      engine: Arc::new(Inner {
        config,
        sessions,
        keys,
      }),
    }
  }
}

impl<I> Layer<I> for DbscLayer {
  type Service = DbscService<I>;

  fn layer(&self, inner: I) -> Self::Service {
    DbscService {
      engine: self.engine.clone(),
      inner,
    }
  }
}

#[derive(Clone)]
pub struct DbscService<I> {
  engine: Arc<dyn Engine>,
  inner: I,
}

enum Endpoint {
  Registration,
  Refresh,
}

impl<I> Service<Request> for DbscService<I>
where
  I: Service<Request, Response = Response, Error = Infallible> + Clone + Send + 'static,
  I::Future: Send + 'static,
{
  type Response = Response;
  type Error = Infallible;
  type Future = BoxFuture<'static, Result<Response, Infallible>>;

  fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
    self.inner.poll_ready(cx)
  }

  fn call(&mut self, mut request: Request) -> Self::Future {
    let engine = self.engine.clone();
    let config = engine.config();
    let path = request.uri().path();
    let endpoint = if !config.handle_endpoints {
      None
    } else if path == config.registration_path {
      Some(Endpoint::Registration)
    } else if path == config.refresh_path {
      Some(Endpoint::Refresh)
    } else {
      None
    };

    if let Some(endpoint) = endpoint {
      return Box::pin(async move {
        if request.method() != Method::POST {
          return Ok(StatusCode::METHOD_NOT_ALLOWED.into_response());
        }
        Ok(match endpoint {
          Endpoint::Registration => engine.register(request.headers()).await,
          Endpoint::Refresh => engine.refresh(request.headers()).await,
        })
      });
    }

    if let Some(skipped) = request.headers().get(protocol::SKIPPED) {
      report_skipped(skipped);
    }
    let cookie = cookie_value(request.headers(), &config.cookie_name).map(str::to_string);
    request.extensions_mut().insert(Dbsc { engine, cookie });
    // The clone that was polled ready serves this request.
    let clone = self.inner.clone();
    let mut inner = std::mem::replace(&mut self.inner, clone);
    Box::pin(async move { inner.call(request).await })
  }
}

/// Chrome sends `Secure-Session-Skipped` when it could not refresh the bound cookie before this
/// request. It explains a 401 that is not a stolen cookie.
fn report_skipped(value: &HeaderValue) {
  let value = String::from_utf8_lossy(value.as_bytes());
  for reason in protocol::skipped_reasons(&value) {
    counter!("dbsc_skipped_total", "reason" => reason).increment(1);
  }
  info!(skipped = %value, "the browser could not refresh the bound cookie");
}
