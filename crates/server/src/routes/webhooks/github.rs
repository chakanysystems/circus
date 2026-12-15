use std::{sync::Arc, time::Instant};

use axum::{
  Extension,
  Json,
  body::Bytes,
  extract::{Path, State},
  http::{HeaderMap, StatusCode},
};
use circus_common::{models::ForgeType, repo};
use serde::Deserialize;
use serde_json::Value;
use url::Url;
use uuid::Uuid;

use super::{
  ChangeRequestEvaluation,
  PushedRef,
  WebhookResponse,
  branch_deletion_response,
  header_value,
  invalid_signature_response,
  is_deleted_commit,
  parse_push_ref,
  rate_limit::{self, WebhookRateLimiter},
  trace_webhook_repo,
  trigger_change_request_evaluations,
  trigger_push_evaluations,
  triggered_push_response,
  verify_signature,
  webhook_not_configured,
};
use crate::{error::ApiError, state::AppState};

const CONFIG_TYPE: ForgeType = ForgeType::Github;
const DISPLAY_NAME: &str = "GitHub";
const SIGNATURE_HEADER: &str = "x-hub-signature-256";
const EVENT_HEADER: &str = "x-github-event";

#[derive(Debug, Deserialize)]
struct GithubPushPayload {
  #[serde(alias = "ref")]
  git_ref:    Option<String>,
  before:     Option<String>,
  after:      Option<String>,
  repository: Option<GithubRepo>,
}

#[derive(Debug, Deserialize)]
struct GithubRepo {
  clone_url: Option<String>,
  html_url:  Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubPullRequestPayload {
  action:       Option<String>,
  before:       Option<String>,
  number:       Option<u64>,
  pull_request: Option<GithubPullRequest>,
}

#[derive(Debug, Deserialize)]
struct GithubPullRequest {
  head:  Option<GithubPrRef>,
  base:  Option<GithubPrRef>,
  draft: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct GithubPrRef {
  sha:      Option<String>,
  #[serde(alias = "ref")]
  ref_name: Option<String>,
}

/// Handle the global GitHub App webhook. The HMAC is checked before JSON
/// parsing.
pub(super) async fn handle_app_webhook(
  State(state): State<AppState>,
  Extension(limiter): Extension<Arc<WebhookRateLimiter>>,
  headers: HeaderMap,
  body: Bytes,
) -> Result<(StatusCode, Json<WebhookResponse>), ApiError> {
  let Some(secret) = state
    .config
    .notifications
    .github_app
    .as_ref()
    .and_then(|app| app.webhook_secret.as_deref())
  else {
    return Ok(webhook_not_configured("GitHub App"));
  };

  let signature = header_value(&headers, SIGNATURE_HEADER);
  if !verify_signature(secret.as_bytes(), &body, signature) {
    return Ok(invalid_signature_response());
  }

  let event_type = header_value(&headers, EVENT_HEADER);
  if !matches!(event_type, "push" | "pull_request") {
    return Ok((
      StatusCode::OK,
      Json(WebhookResponse {
        accepted: true,
        message:  format!("Ignored GitHub event: {event_type}"),
      }),
    ));
  }

  if !limiter.allow_app_lookup(Instant::now()) {
    return Ok(rate_limit::exceeded());
  }
  let payload: Value = serde_json::from_slice(&body).map_err(|error| {
    ApiError(circus_common::CiError::Validation(format!(
      "Invalid GitHub App webhook payload: {error}"
    )))
  })?;
  let Some(full_name) = github_webhook_repository_name(event_type, &payload)
  else {
    return Ok((
      StatusCode::BAD_REQUEST,
      Json(WebhookResponse {
        accepted: false,
        message:  "GitHub webhook payload has no target repository".to_string(),
      }),
    ));
  };

  let Some(project_id) =
    find_project_for_github_repo(&state, full_name).await?
  else {
    return Ok(ignored_unmatched_repository_response());
  };
  if !limiter.allow(project_id, Instant::now()) {
    return Ok(rate_limit::exceeded());
  }

  match event_type {
    "push" => handle_push(state, project_id, &body).await,
    "pull_request" => handle_pull_request(state, project_id, &body).await,
    _ => unreachable!(),
  }
}

fn ignored_unmatched_repository_response() -> (StatusCode, Json<WebhookResponse>)
{
  (
    StatusCode::OK,
    Json(WebhookResponse {
      accepted: true,
      message:  "Ignored GitHub App webhook because no unique Circus project \
                 matches its repository"
        .to_string(),
    }),
  )
}

fn github_webhook_repository_name<'a>(
  event_type: &str,
  payload: &'a Value,
) -> Option<&'a str> {
  let path = match event_type {
    "pull_request" => "/pull_request/base/repo/full_name",
    "push" => "/repository/full_name",
    _ => return None,
  };
  payload.pointer(path).and_then(Value::as_str)
}

async fn find_project_for_github_repo(
  state: &AppState,
  full_name: &str,
) -> Result<Option<Uuid>, ApiError> {
  // GitHub sends an owner/repo pair, not a clone URL.
  let identity = full_name.to_ascii_lowercase();
  let count = repo::projects::count(&state.pool).await?;
  let mut matched = None;
  for offset in (0..count).step_by(200) {
    for project in repo::projects::list(&state.pool, 200, offset).await? {
      if github_repo_identity(&project.repository_url).as_deref()
        == Some(&identity)
      {
        if matched.is_some() {
          return Ok(None);
        }
        matched = Some(project.id);
      }
    }
  }
  Ok(matched)
}

fn github_repo_identity(value: &str) -> Option<String> {
  let (host, path) = if let Some(path) = value.strip_prefix("git@github.com:") {
    ("github.com".to_owned(), path.to_owned())
  } else {
    let url = Url::parse(value).ok()?;
    (
      url.host_str()?.to_owned(),
      url.path().trim_start_matches('/').to_owned(),
    )
  };
  if !host.eq_ignore_ascii_case("github.com") {
    return None;
  }
  let path = path
    .trim_end_matches('/')
    .strip_suffix(".git")
    .unwrap_or(path.trim_end_matches('/'));
  let mut parts = path.split('/');
  let owner = parts.next()?;
  let repository = parts.next()?;
  if owner.is_empty() || repository.is_empty() || parts.next().is_some() {
    return None;
  }
  Some(format!(
    "{}/{}",
    owner.to_ascii_lowercase(),
    repository.to_ascii_lowercase()
  ))
}

pub(super) async fn handle_webhook(
  State(state): State<AppState>,
  Path(project_id): Path<Uuid>,
  headers: HeaderMap,
  body: Bytes,
) -> Result<(StatusCode, Json<WebhookResponse>), ApiError> {
  let webhook_config = repo::webhook_configs::get_by_project_and_forge(
    &state.pool,
    project_id,
    CONFIG_TYPE,
    state.config.server.webhook_secret_encryption_key.as_deref(),
  )
  .await?;

  let Some(webhook_config) = webhook_config else {
    return Ok(webhook_not_configured(DISPLAY_NAME));
  };

  let Some(ref secret) = webhook_config.secret_hash else {
    return Ok(webhook_not_configured(DISPLAY_NAME));
  };
  let signature = header_value(&headers, SIGNATURE_HEADER);
  if !verify_signature(secret.as_bytes(), &body, signature) {
    return Ok(invalid_signature_response());
  }

  let event_type = header_value(&headers, EVENT_HEADER);

  match event_type {
    "push" => handle_push(state, project_id, &body).await,
    "pull_request" => handle_pull_request(state, project_id, &body).await,
    _ => {
      Ok((
        StatusCode::OK,
        Json(WebhookResponse {
          accepted: true,
          message:  format!("Ignored GitHub event: {event_type}"),
        }),
      ))
    },
  }
}

async fn handle_push(
  state: AppState,
  project_id: Uuid,
  body: &[u8],
) -> Result<(StatusCode, Json<WebhookResponse>), ApiError> {
  let payload: GithubPushPayload =
    serde_json::from_slice(body).map_err(|e| {
      ApiError(circus_common::CiError::Validation(format!(
        "Invalid payload: {e}"
      )))
    })?;
  if let Some(repo) = payload.repository.as_ref() {
    trace_webhook_repo(
      CONFIG_TYPE.as_str(),
      project_id,
      repo.clone_url.as_deref(),
      repo.html_url.as_deref(),
    );
  }

  let commit = payload.after.unwrap_or_default();
  if is_deleted_commit(&commit) {
    return Ok(branch_deletion_response());
  }

  let pushed_ref = payload
    .git_ref
    .as_deref()
    .map_or(PushedRef::Other(""), parse_push_ref);

  let triggered = trigger_push_evaluations(
    &state,
    project_id,
    &commit,
    payload.before.as_deref(),
    pushed_ref,
  )
  .await?;

  Ok(triggered_push_response(triggered, &commit))
}

async fn handle_pull_request(
  state: AppState,
  project_id: Uuid,
  body: &[u8],
) -> Result<(StatusCode, Json<WebhookResponse>), ApiError> {
  let payload: GithubPullRequestPayload = serde_json::from_slice(body)
    .map_err(|e| {
      ApiError(circus_common::CiError::Validation(format!(
        "Invalid GitHub PR payload: {e}"
      )))
    })?;

  let action = payload.action.as_deref().unwrap_or("");

  if !matches!(action, "opened" | "synchronize" | "reopened") {
    return Ok((
      StatusCode::OK,
      Json(WebhookResponse {
        accepted: true,
        message:  format!("Ignored PR action: {action}"),
      }),
    ));
  }

  let Some(pr) = payload.pull_request else {
    return Ok((
      StatusCode::OK,
      Json(WebhookResponse {
        accepted: true,
        message:  "No pull request data, skipping".to_string(),
      }),
    ));
  };

  if pr.draft.unwrap_or(false) {
    return Ok((
      StatusCode::OK,
      Json(WebhookResponse {
        accepted: true,
        message:  "Draft pull request, skipping".to_string(),
      }),
    ));
  }

  let commit = pr
    .head
    .as_ref()
    .and_then(|h| h.sha.clone())
    .unwrap_or_default();
  if commit.is_empty() {
    return Ok((
      StatusCode::OK,
      Json(WebhookResponse {
        accepted: true,
        message:  "No commit in pull request, skipping".to_string(),
      }),
    ));
  }

  let pr_number = payload.number.map(|n| n as i32);
  let pr_head_branch = pr.head.as_ref().and_then(|h| h.ref_name.clone());
  let pr_base_branch = pr.base.as_ref().and_then(|b| b.ref_name.clone());
  let pr_action = Some(action.to_string());

  let triggered = trigger_change_request_evaluations(
    &state,
    project_id,
    &ChangeRequestEvaluation {
      commit:          commit.clone(),
      previous_commit: payload.before,
      revision:        None,
      first:           action == "opened",
      number:          pr_number,
      head_branch:     pr_head_branch,
      base_branch:     pr_base_branch,
      action:          pr_action,
    },
  )
  .await?;

  let pr_num = payload.number.unwrap_or(0);
  Ok((
    StatusCode::OK,
    Json(WebhookResponse {
      accepted: true,
      message:  format!(
        "Triggered {triggered} evaluations for PR #{pr_num} commit {commit}"
      ),
    }),
  ))
}

#[cfg(test)]
mod tests {
  #![expect(clippy::unwrap_used, reason = "Fine in tests")]

  use super::*;

  #[test]
  fn test_parse_github_push_payload() {
    let payload = r#"{
      "ref": "refs/heads/main",
      "before": "def456",
      "after": "abc123def456789012345678901234567890abcd"
    }"#;

    let parsed: GithubPushPayload = serde_json::from_str(payload).unwrap();
    assert_eq!(
      parsed.after,
      Some("abc123def456789012345678901234567890abcd".to_string())
    );
    assert_eq!(parsed.before, Some("def456".to_string()));
    assert_eq!(parsed.git_ref, Some("refs/heads/main".to_string()));
  }

  #[test]
  fn test_parse_github_pr_payload() {
    let payload = r#"{
      "action": "opened",
      "before": "def456",
      "number": 42,
      "pull_request": {
        "head": {"sha": "abc123", "ref": "feature-branch"},
        "base": {"sha": "def456", "ref": "main"},
        "draft": false
      }
    }"#;

    let parsed: GithubPullRequestPayload =
      serde_json::from_str(payload).unwrap();
    assert_eq!(parsed.action, Some("opened".to_string()));
    assert_eq!(parsed.before, Some("def456".to_string()));
    assert_eq!(parsed.number, Some(42));

    let pr = parsed.pull_request.unwrap();
    assert_eq!(pr.draft, Some(false));
    assert_eq!(
      pr.head.as_ref().and_then(|h| h.sha.clone()),
      Some("abc123".to_string())
    );
    assert_eq!(
      pr.head.as_ref().and_then(|h| h.ref_name.clone()),
      Some("feature-branch".to_string())
    );
  }

  #[test]
  fn test_parse_github_pr_draft() {
    let payload = r#"{
      "action": "opened",
      "number": 99,
      "pull_request": {
        "head": {"sha": "abc123", "ref": "draft-branch"},
        "base": {"sha": "def456", "ref": "main"},
        "draft": true
      }
    }"#;

    let parsed: GithubPullRequestPayload =
      serde_json::from_str(payload).unwrap();
    let pr = parsed.pull_request.unwrap();
    assert_eq!(pr.draft, Some(true));
  }

  #[test]
  fn app_webhook_targets_pull_request_base_repository() {
    let payload = serde_json::json!({
      "pull_request": {
        "base": { "repo": { "full_name": "base-owner/project" } },
        "head": { "repo": { "full_name": "fork-owner/project" } }
      }
    });
    assert_eq!(
      github_webhook_repository_name("pull_request", &payload),
      Some("base-owner/project")
    );
  }

  #[test]
  fn app_webhook_targets_push_repository() {
    let payload = serde_json::json!({
      "repository": { "full_name": "owner/project" }
    });
    assert_eq!(
      github_webhook_repository_name("push", &payload),
      Some("owner/project")
    );
  }

  #[test]
  fn unmatched_app_webhook_repository_is_ignored_with_success() {
    let (status, Json(response)) = ignored_unmatched_repository_response();

    assert_eq!(status, StatusCode::OK);
    assert!(response.accepted);
    assert!(response.message.contains("Ignored GitHub App webhook"));
  }

  #[test]
  fn github_repo_identity_matches_project_urls() {
    assert_eq!(
      github_repo_identity("https://github.com/Owner/Repo.git").as_deref(),
      Some("owner/repo")
    );
    assert_eq!(
      github_repo_identity("git@github.com:Owner/Repo.git").as_deref(),
      Some("owner/repo")
    );
    assert_eq!(github_repo_identity("https://gitlab.com/owner/repo"), None);
    assert_eq!(
      github_repo_identity("https://github.com/owner/repo/issues"),
      None
    );
  }
}
