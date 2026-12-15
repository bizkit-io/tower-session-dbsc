//! Stores in Redis, so several instances share the sessions and survive restarts. Every key expires
//! with what it belongs to.
//!
//! - `dbsc:session:{id}`: the session as JSON, until the session expires
//! - `dbsc:binding:{binding}`: the session id of a binding, until the session expires
//! - `dbsc:challenge:{owner}:{challenge}`: until the challenge expires
//! - `dbsc:registration:{token}`: the binding of a registration token, until it expires
//! - `dbsc:key:{id}`: the session key as a JWK, until the session expires

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fred::prelude::{Expiration, KeysInterface, Pool, SetOptions};
use jsonwebtoken::jwk::Jwk;

use super::{DbscSession, Error, KeyStore, Result, SessionStore};

fn session_key(id: &str) -> String {
  format!("dbsc:session:{id}")
}

fn binding_key(binding: &str) -> String {
  format!("dbsc:binding:{binding}")
}

fn challenge_key(owner: &str, challenge: &str) -> String {
  format!("dbsc:challenge:{owner}:{challenge}")
}

fn registration_key(token: &str) -> String {
  format!("dbsc:registration:{token}")
}

fn key_key(session_id: &str) -> String {
  format!("dbsc:key:{session_id}")
}

fn redis_error(e: fred::error::Error) -> Error {
  Error(e.to_string())
}

/// Redis needs at least one second.
fn seconds(ttl: Duration) -> i64 {
  ttl.as_secs().max(1) as i64
}

fn until(unix_seconds: u64) -> i64 {
  let now = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .unwrap_or_default()
    .as_secs();
  unix_seconds.saturating_sub(now).max(1) as i64
}

#[derive(Clone)]
pub struct RedisSessionStore {
  pool: Pool,
}

impl RedisSessionStore {
  /// The pool must be initialized.
  pub fn new(pool: Pool) -> Self {
    Self { pool }
  }
}

impl SessionStore for RedisSessionStore {
  async fn create(&self, session: &DbscSession) -> Result<()> {
    let json = serde_json::to_string(session).map_err(|e| Error(e.to_string()))?;
    let ttl = Some(Expiration::EX(until(session.expires)));
    let _: () = self
      .pool
      .set(session_key(&session.id), json, ttl.clone(), None, false)
      .await
      .map_err(redis_error)?;
    let earlier: Option<String> = self
      .pool
      .set(
        binding_key(&session.binding),
        session.id.as_str(),
        ttl,
        None,
        true,
      )
      .await
      .map_err(redis_error)?;
    if let Some(earlier) = earlier.filter(|earlier| *earlier != session.id) {
      let _: i64 = self
        .pool
        .del(session_key(&earlier))
        .await
        .map_err(redis_error)?;
    }
    Ok(())
  }

  async fn get(&self, id: &str) -> Result<Option<DbscSession>> {
    let json: Option<String> = self.pool.get(session_key(id)).await.map_err(redis_error)?;
    json
      .map(|json| serde_json::from_str(&json).map_err(|e| Error(e.to_string())))
      .transpose()
  }

  async fn find_by_binding(&self, binding: &str) -> Result<Option<String>> {
    self
      .pool
      .get(binding_key(binding))
      .await
      .map_err(redis_error)
  }

  async fn update(&self, session: &DbscSession) -> Result<()> {
    let json = serde_json::to_string(session).map_err(|e| Error(e.to_string()))?;
    // XX: only an existing session, so a concurrent delete wins.
    let _: Option<String> = self
      .pool
      .set(
        session_key(&session.id),
        json,
        Some(Expiration::KEEPTTL),
        Some(SetOptions::XX),
        false,
      )
      .await
      .map_err(redis_error)?;
    Ok(())
  }

  async fn delete(&self, id: &str) -> Result<()> {
    let Some(session) = self.get(id).await? else {
      return Ok(());
    };
    let mut keys = vec![session_key(id)];
    if self.find_by_binding(&session.binding).await?.as_deref() == Some(id) {
      keys.push(binding_key(&session.binding));
    }
    let _: i64 = self.pool.del(keys).await.map_err(redis_error)?;
    Ok(())
  }

  async fn add_challenge(&self, owner: &str, challenge: &str, ttl: Duration) -> Result<()> {
    let key = challenge_key(owner, challenge);
    let expire = Some(Expiration::EX(seconds(ttl)));
    self
      .pool
      .set(key, 1, expire, None, false)
      .await
      .map_err(redis_error)
  }

  async fn take_challenge(&self, owner: &str, challenge: &str) -> Result<bool> {
    // DEL answers 1 only to the first of concurrent callers.
    let deleted: i64 = self
      .pool
      .del(challenge_key(owner, challenge))
      .await
      .map_err(redis_error)?;
    Ok(deleted == 1)
  }

  async fn add_registration(&self, token: &str, binding: &str, ttl: Duration) -> Result<()> {
    let expire = Some(Expiration::EX(seconds(ttl)));
    self
      .pool
      .set(registration_key(token), binding, expire, None, false)
      .await
      .map_err(redis_error)
  }

  async fn take_registration(&self, token: &str) -> Result<Option<String>> {
    self
      .pool
      .getdel(registration_key(token))
      .await
      .map_err(redis_error)
  }
}

#[derive(Clone)]
pub struct RedisKeyStore {
  pool: Pool,
}

impl RedisKeyStore {
  /// The pool must be initialized.
  pub fn new(pool: Pool) -> Self {
    Self { pool }
  }
}

impl KeyStore for RedisKeyStore {
  async fn put(&self, session_id: &str, key: &Jwk, ttl: Duration) -> Result<()> {
    let json = serde_json::to_string(key).map_err(|e| Error(e.to_string()))?;
    let expire = Some(Expiration::EX(seconds(ttl)));
    self
      .pool
      .set(key_key(session_id), json, expire, None, false)
      .await
      .map_err(redis_error)
  }

  async fn get(&self, session_id: &str) -> Result<Option<Jwk>> {
    let json: Option<String> = self
      .pool
      .get(key_key(session_id))
      .await
      .map_err(redis_error)?;
    json
      .map(|json| serde_json::from_str(&json).map_err(|e| Error(e.to_string())))
      .transpose()
  }

  async fn delete(&self, session_id: &str) -> Result<()> {
    let _: i64 = self
      .pool
      .del(key_key(session_id))
      .await
      .map_err(redis_error)?;
    Ok(())
  }
}

/// Runs against the Redis in `DBSC_TEST_REDIS_URL`, and is skipped without it.
#[cfg(test)]
mod tests {
  use super::*;
  use crate::store::contract;
  use fred::prelude::{ClientLike, Config};

  async fn pool() -> Option<Pool> {
    let url = std::env::var("DBSC_TEST_REDIS_URL").ok()?;
    let pool = Pool::new(Config::from_url(&url).unwrap(), None, None, None, 2).unwrap();
    pool.init().await.unwrap();
    Some(pool)
  }

  /// A fresh prefix for each run, so runs against the same Redis do not meet.
  fn prefix() -> String {
    format!("test-{}", rand::random::<u64>())
  }

  #[tokio::test]
  async fn keeps_the_session_store_contract() {
    let Some(pool) = pool().await else {
      eprintln!("DBSC_TEST_REDIS_URL is not set, skipped");
      return;
    };
    contract::sessions(RedisSessionStore::new(pool.clone()), &prefix()).await;
    contract::challenges(RedisSessionStore::new(pool), &prefix()).await;
  }

  #[tokio::test]
  async fn keeps_the_key_store_contract() {
    let Some(pool) = pool().await else {
      eprintln!("DBSC_TEST_REDIS_URL is not set, skipped");
      return;
    };
    contract::keys(RedisKeyStore::new(pool), &prefix()).await;
  }
}
