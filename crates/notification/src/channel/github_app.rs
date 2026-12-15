//! Process-local installation credentials shared by immediate and queued
//! deliveries.

use std::{
  collections::HashMap,
  sync::{Arc, LazyLock, Mutex, PoisonError},
};

use jiff::Timestamp;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::GithubAppChannel;

#[derive(PartialEq, Eq, Hash)]
struct CacheKey {
  app_id:     u64,
  key_digest: [u8; 32],
  repository: String,
}

#[derive(Deserialize)]
pub(super) struct InstallationToken {
  token:      String,
  expires_at: Timestamp,
}

#[derive(Default)]
pub(super) struct Installation {
  credentials: Option<(u64, InstallationToken)>,
}

type Entry = Arc<tokio::sync::Mutex<Installation>>;

// Channels are reconstructed for each delivery. Keep the cache out of the
// serialized channel and isolate credentials across key rotations.
pub(super) fn installation(app: &GithubAppChannel, repository: &str) -> Entry {
  static CACHE: LazyLock<Mutex<HashMap<CacheKey, Entry>>> =
    LazyLock::new(Mutex::default);
  const CAPACITY: usize = 1024;
  let key = CacheKey {
    app_id:     app.app_id,
    key_digest: Sha256::digest(app.private_key.as_bytes()).into(),
    repository: repository.to_ascii_lowercase(),
  };
  let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
  if let Some(entry) = cache.get(&key) {
    return Arc::clone(entry);
  }
  if cache.len() >= CAPACITY {
    let now = Timestamp::now();
    cache.retain(|_, entry| {
      Arc::strong_count(entry) > 1
        || entry.try_lock().is_ok_and(|i| i.fresh_token(now).is_some())
    });
    if cache.len() >= CAPACITY {
      return Entry::default();
    }
  }
  Arc::clone(cache.entry(key).or_default())
}

impl Installation {
  fn fresh_token(&self, now: Timestamp) -> Option<&str> {
    let (_, token) = self.credentials.as_ref()?;
    (token.expires_at.as_second() > now.as_second() + 60)
      .then_some(&token.token)
  }

  // Hold only this repository's lock during a refresh, never during the status
  // POST.
  pub(super) async fn token(
    &mut self,
    refresh: impl AsyncFnOnce(
      Option<u64>,
    ) -> Result<(u64, InstallationToken), String>,
  ) -> Result<String, String> {
    if let Some(token) = self.fresh_token(Timestamp::now()) {
      return Ok(token.to_owned());
    }
    // A failed refresh may indicate a replacement installation. Rediscover
    // it on the next attempt instead of pinning the old ID indefinitely.
    let cached_id = self.credentials.take().map(|(id, _)| id);
    let (id, token) = refresh(cached_id).await?;
    let value = token.token.clone();
    self.credentials = Some((id, token));
    Ok(value)
  }

  pub(super) fn invalidate(&mut self, rejected: &str) {
    if self
      .credentials
      .as_ref()
      .is_some_and(|(_, t)| t.token == rejected)
    {
      *self = Self::default();
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn refreshes_near_expiry_and_ignores_stale_rejections()
  -> Result<(), String> {
    let mut installation = Installation::default();
    let mut refreshes = Vec::new();
    let mut refresh = async |id| {
      refreshes.push(id);
      Ok((7, InstallationToken {
        token:      refreshes.len().to_string(),
        expires_at: Timestamp::MAX,
      }))
    };
    assert_eq!(installation.token(&mut refresh).await?, "1");
    assert_eq!(installation.token(&mut refresh).await?, "1");
    if let Some((_, token)) = &mut installation.credentials {
      token.expires_at = Timestamp::now() + std::time::Duration::from_secs(30);
    }
    assert_eq!(installation.token(&mut refresh).await?, "2");
    installation.invalidate("1");
    assert_eq!(installation.token(&mut refresh).await?, "2");
    installation.invalidate("2");
    assert_eq!(installation.token(&mut refresh).await?, "3");
    assert_eq!(refreshes, [None, Some(7), None]);
    Ok(())
  }

  #[test]
  fn shared_entries_are_scoped_by_repository_and_app_credentials() {
    let mut app = GithubAppChannel {
      app_id:      1,
      private_key: String::new(),
    };
    let entry = installation(&app, "Owner/Repo");
    assert!(Arc::ptr_eq(
      &entry,
      &installation(&app.clone(), "owner/repo")
    ));
    assert!(!Arc::ptr_eq(&entry, &installation(&app, "other/repo")));
    app.private_key = uuid::Uuid::new_v4().to_string();
    assert!(!Arc::ptr_eq(&entry, &installation(&app, "owner/repo")));
  }
}
