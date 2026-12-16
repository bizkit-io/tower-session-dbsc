# tower-session-dbsc

The server side of [Device Bound Session Credentials](https://w3c.github.io/webappsec-dbsc/) (DBSC) as a [tower](https://github.com/tower-rs/tower) middleware for [axum](https://github.com/tokio-rs/axum).

DBSC lets a browser keep a private key on the device, in the TPM where it has one, and bind a login to it. The server then also requires a short-lived "bound" cookie, which the browser can only renew by signing a fresh challenge with that key. A stolen session cookie is worthless without the bound cookie, and the bound cookie expires within minutes.

Browsers without DBSC never register, so their sessions keep working as before.

> The DBSC specification is an early W3C Editor's Draft (14 December 2026). Header and JSON names may still change. They are kept in one module, `protocol`.

## Features

- Registration and refresh endpoints, answered by the middleware.
- A layer that requires the bound cookie on every route behind it.
- Proofs signed with ES256, ES384 or RS256 and checked against the key from the registration. `none` is rejected.
- Single-use challenges. Several can be open per session, and challenges sent in advance outlive the bound cookie, so a refresh needs no extra 403 round trip.
- A bound cookie stored only as a SHA-256 hash, with a grace period after each refresh for requests that were already on their way.
- `{"continue": false}` for ended sessions, and a `Set-Cookie` that clears the bound cookie on logout.
- Session and key storage behind the `SessionStore` and `KeyStore` traits, with in-memory and Redis implementations.
- Metrics through the [`metrics`](https://crates.io/crates/metrics) facade and logs through [`tracing`](https://crates.io/crates/tracing).

## Installation

The crate is published on [crates.io](https://crates.io/crates/tower-session-dbsc):

```sh
cargo add tower-session-dbsc --features redis
```

or in `Cargo.toml`:

```toml
[dependencies]
tower-session-dbsc = { version = "0.1", features = ["redis"] }
```

The `redis` feature adds `RedisSessionStore` and `RedisKeyStore`, built on [fred](https://crates.io/crates/fred).

## Usage

The middleware binds a DBSC session to an app session, here the [tower-sessions](https://crates.io/crates/tower-sessions) session id. The app asks the browser to register after a login, and checks the bound cookie wherever the login matters.

```rust
use axum::Router;
use axum::http::StatusCode;
use axum::http::header::SET_COOKIE;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use fred::prelude::{ClientLike, Config, Pool};
use tower_session_dbsc::protocol::REGISTRATION;
use tower_session_dbsc::{Bound, Dbsc, DbscConfig, DbscLayer, RedisKeyStore, RedisSessionStore};
use tower_sessions::{MemoryStore, Session, SessionManagerLayer};

#[tokio::main]
async fn main() {
  let redis = Pool::new(
    Config::from_url("redis://127.0.0.1:6379").unwrap(),
    None,
    None,
    None,
    4,
  )
  .unwrap();
  redis.init().await.unwrap();

  let dbsc = DbscLayer::new(
    DbscConfig::new("https://example.com"),
    RedisSessionStore::new(redis.clone()),
    RedisKeyStore::new(redis),
  );

  let app = Router::new()
    .route("/login", post(login))
    .route("/account", get(account))
    .route("/logout", post(logout))
    .layer(SessionManagerLayer::new(MemoryStore::default()))
    // Outside the session layer, so the browser's DBSC requests create no app sessions.
    .layer(dbsc);

  let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
  axum::serve(listener, app).await.unwrap();
}

async fn login(session: Session, dbsc: Dbsc) -> Response {
  // Check the credentials first.
  session.cycle_id().await.unwrap();
  session.insert("user", "alice").await.unwrap();
  session.save().await.unwrap();
  let session_id = session.id().unwrap().to_string();

  let mut response = Redirect::to("/account").into_response();
  // Chrome binds the session to a key on the device. Other browsers ignore the header.
  match dbsc.registration_header(&session_id).await {
    Ok(registration) => {
      response.headers_mut().insert(REGISTRATION, registration);
    }
    Err(e) => tracing::error!(error = %e, "cannot start the DBSC registration"),
  }
  response
}

async fn account(session: Session, dbsc: Dbsc) -> StatusCode {
  let Some(session_id) = session.id() else {
    return StatusCode::UNAUTHORIZED;
  };
  match dbsc.bound(&session_id.to_string()).await {
    // NotRegistered: a browser without DBSC, which works as before.
    Ok(Bound::Valid | Bound::NotRegistered) => StatusCode::OK,
    // The session cookie came without its bound cookie, it may be stolen.
    Ok(Bound::Invalid) => StatusCode::UNAUTHORIZED,
    Err(e) => {
      tracing::error!(error = %e, "cannot check the DBSC session");
      StatusCode::INTERNAL_SERVER_ERROR
    }
  }
}

async fn logout(session: Session, dbsc: Dbsc) -> Response {
  let Some(session_id) = session.id() else {
    return Redirect::to("/").into_response();
  };
  let clear_bound_cookie = dbsc.end(&session_id.to_string()).await;
  session.flush().await.unwrap();
  match clear_bound_cookie {
    Ok(clear_bound_cookie) => {
      ([(SET_COOKIE, clear_bound_cookie)], Redirect::to("/")).into_response()
    }
    Err(e) => {
      tracing::error!(error = %e, "cannot end the DBSC session");
      StatusCode::INTERNAL_SERVER_ERROR.into_response()
    }
  }
}
```

### One check for many routes

`RequireBoundLayer` does the check of `account` above for every route behind it. A request of a device bound session without a valid bound cookie gets 401, and the handlers stay unaware of DBSC. Requests without an app session, and those of sessions that never registered, pass. The layer must be inside `DbscLayer` and inside the layer that gives the request its app session. `login` and `logout` are the handlers of the first sample.

```rust
use axum::Router;
use axum::extract::Request;
use axum::routing::{get, post};
use fred::prelude::{ClientLike, Config, Pool};
use tower_session_dbsc::{
  DbscConfig, DbscLayer, RedisKeyStore, RedisSessionStore, RequireBoundLayer,
};
use tower_sessions::{MemoryStore, Session, SessionManagerLayer};

#[tokio::main]
async fn main() {
  let redis = Pool::new(
    Config::from_url("redis://127.0.0.1:6379").unwrap(),
    None,
    None,
    None,
    4,
  )
  .unwrap();
  redis.init().await.unwrap();

  let dbsc = DbscLayer::new(
    DbscConfig::new("https://example.com"),
    RedisSessionStore::new(redis.clone()),
    RedisKeyStore::new(redis),
  );

  let app = Router::new()
    .route("/account", get(account))
    .route("/orders", get(orders).post(place_order))
    // Only the routes above: a device bound session needs its bound cookie for them.
    .route_layer(RequireBoundLayer::new(session_binding))
    .route("/login", post(login))
    .route("/logout", post(logout))
    .layer(SessionManagerLayer::new(MemoryStore::default()))
    .layer(dbsc);

  let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
  axum::serve(listener, app).await.unwrap();
}

/// The binding that `login` registered, the tower-sessions session id.
fn session_binding(request: &Request) -> Option<String> {
  let session = request.extensions().get::<Session>()?;
  session.id().map(|id| id.to_string())
}

async fn account() -> &'static str {
  "account"
}

async fn orders() -> &'static str {
  "orders"
}

async fn place_order() -> &'static str {
  "order placed"
}
```

### Several services on one origin

One service answers registration and refresh. Other services on the same origin share its stores and only check the bound cookie:

```rust
let dbsc = DbscLayer::new(
  DbscConfig::check_only(),
  RedisSessionStore::new(redis.clone()),
  RedisKeyStore::new(redis),
);
```

## Configuration

`DbscConfig::new(origin)` starts from these defaults. All fields are public.

| Field | Default |
|---|---|
| `registration_path` | `/api/dbsc/register` |
| `refresh_path` | `/api/dbsc/refresh` |
| `handle_endpoints` | `true`, `false` with `check_only()` |
| `cookie_name` | `__Host-dbsc` |
| `cookie_attributes` | `Path=/; Secure; HttpOnly; SameSite=Strict` |
| `cookie_lifetime` | 10 minutes |
| `rotation_grace` | 60 seconds |
| `session_lifetime` | 60 days |
| `challenge_lifetime` | 5 minutes |
| `scope_origin` | the `origin` argument |
| `scope_specification` | empty, so the whole origin |

Chrome only sends the bound cookie when its Domain, Path, Secure, HttpOnly and SameSite match `cookie_attributes`, so keep them in line with the app's session cookie. DBSC does not allow `Partitioned`.

## Metrics

Call `tower_session_dbsc::describe_metrics()` after installing a metrics recorder.

| Metric | Labels |
|---|---|
| `dbsc_registrations_total` | `result`: `registered`, `rejected`, `error` |
| `dbsc_refreshes_total` | `result`: `refreshed`, `challenged`, `ended`, `rejected`, `bad_signature`, `error` |
| `dbsc_skipped_total` | `reason`: `unreachable`, `server_error`, `quota_exceeded`, `other` |

`bad_signature` counts refreshes for a live session id signed by another key, a sign that the session id is used elsewhere. `describe_metrics()` starts it at 0, so an `increase()` alert sees the first one.

## Development

```sh
cargo test
# The Redis store tests run only with a Redis to use.
docker run -d --rm --name dbsc-test-redis -p 16379:6379 redis:8
DBSC_TEST_REDIS_URL=redis://127.0.0.1:16379 cargo test --features redis
```

## License

[MIT](LICENSE)
