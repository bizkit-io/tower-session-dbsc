//! Stores that keep everything in the process. For tests, and for a single instance that may lose
//! its sessions on restart.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::Jwk;

use super::{DbscSession, KeyStore, Result, SessionStore};

#[derive(Default)]
struct Sessions {
  sessions: HashMap<String, DbscSession>,
  bindings: HashMap<String, String>,
  challenges: HashMap<(String, String), Instant>,
  registrations: HashMap<String, (String, Instant)>,
}

#[derive(Clone, Default)]
pub struct MemorySessionStore(Arc<Mutex<Sessions>>);

impl SessionStore for MemorySessionStore {
  async fn create(&self, session: &DbscSession) -> Result<()> {
    let mut sessions = self.0.lock().unwrap();
    if let Some(earlier) = sessions
      .bindings
      .insert(session.binding.clone(), session.id.clone())
    {
      sessions.sessions.remove(&earlier);
    }
    sessions
      .sessions
      .insert(session.id.clone(), session.clone());
    Ok(())
  }

  async fn get(&self, id: &str) -> Result<Option<DbscSession>> {
    Ok(self.0.lock().unwrap().sessions.get(id).cloned())
  }

  async fn find_by_binding(&self, binding: &str) -> Result<Option<String>> {
    Ok(self.0.lock().unwrap().bindings.get(binding).cloned())
  }

  async fn update(&self, session: &DbscSession) -> Result<()> {
    if let Some(stored) = self.0.lock().unwrap().sessions.get_mut(&session.id) {
      *stored = session.clone();
    }
    Ok(())
  }

  async fn delete(&self, id: &str) -> Result<()> {
    let mut sessions = self.0.lock().unwrap();
    if let Some(session) = sessions.sessions.remove(id) {
      sessions.bindings.remove(&session.binding);
    }
    Ok(())
  }

  async fn add_challenge(&self, owner: &str, challenge: &str, ttl: Duration) -> Result<()> {
    let mut sessions = self.0.lock().unwrap();
    let now = Instant::now();
    sessions.challenges.retain(|_, expires| *expires > now);
    sessions
      .challenges
      .insert((owner.into(), challenge.into()), now + ttl);
    Ok(())
  }

  async fn take_challenge(&self, owner: &str, challenge: &str) -> Result<bool> {
    let key = (owner.to_string(), challenge.to_string());
    let expires = self.0.lock().unwrap().challenges.remove(&key);
    Ok(expires.is_some_and(|expires| expires > Instant::now()))
  }

  async fn add_registration(&self, token: &str, binding: &str, ttl: Duration) -> Result<()> {
    let mut sessions = self.0.lock().unwrap();
    let now = Instant::now();
    sessions
      .registrations
      .retain(|_, (_, expires)| *expires > now);
    sessions
      .registrations
      .insert(token.into(), (binding.into(), now + ttl));
    Ok(())
  }

  async fn take_registration(&self, token: &str) -> Result<Option<String>> {
    let registration = self.0.lock().unwrap().registrations.remove(token);
    Ok(
      registration
        .filter(|(_, expires)| *expires > Instant::now())
        .map(|(binding, _)| binding),
    )
  }
}

#[derive(Clone, Default)]
pub struct MemoryKeyStore(Arc<Mutex<HashMap<String, Jwk>>>);

impl KeyStore for MemoryKeyStore {
  async fn put(&self, session_id: &str, key: &Jwk, _ttl: Duration) -> Result<()> {
    self
      .0
      .lock()
      .unwrap()
      .insert(session_id.into(), key.clone());
    Ok(())
  }

  async fn get(&self, session_id: &str) -> Result<Option<Jwk>> {
    Ok(self.0.lock().unwrap().get(session_id).cloned())
  }

  async fn delete(&self, session_id: &str) -> Result<()> {
    self.0.lock().unwrap().remove(session_id);
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::store::contract;

  #[tokio::test]
  async fn keeps_the_session_store_contract() {
    contract::sessions(MemorySessionStore::default(), "memory").await;
    contract::challenges(MemorySessionStore::default(), "memory").await;
  }

  #[tokio::test]
  async fn keeps_the_key_store_contract() {
    contract::keys(MemoryKeyStore::default(), "memory").await;
  }
}
