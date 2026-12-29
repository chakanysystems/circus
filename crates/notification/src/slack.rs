//! Slack delivery is driven by settled evaluations, not build callbacks.

use circus_common::{
  PgPool,
  error::Result as CiResult,
  models::{BuildStatus, Evaluation, EvaluationStatus, NotificationType},
  repo::{self, evaluations::BuildContext},
};
use circus_config::NotificationsConfig;
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};
use url::Url;
use uuid::Uuid;

use crate::{NotificationChannel, Origin, channel::SlackChannel, enqueue};

/// Queue or deliver the top-level results of one settled evaluation.
///
/// # Errors
/// Returns an error if loading project settings or queuing the summary fails.
pub async fn dispatch_slack_summary(
  pool: &PgPool,
  context: &BuildContext,
  eval: &Evaluation,
  jobs: Vec<(String, BuildStatus)>,
  config: &NotificationsConfig,
  key: Option<&str>,
) -> CiResult<()> {
  let rows =
    repo::notification_configs::list_for_project(pool, context.project_id)
      .await?;
  let stored = rows
    .iter()
    .find(|row| row.notification_type == NotificationType::Slack)
    .map(|row| &row.config);
  let Some((channel, origin)) = resolve(stored, config, key) else {
    return Ok(());
  };
  let context = SlackEvaluation {
    id:      eval.id,
    project: &context.project_name,
    jobset:  &context.jobset_name,
    commit:  &eval.commit_hash,
    status:  eval.status.clone(),
  };
  let Some(summary) = Summary::new(
    &context,
    jobs,
    config.public_url.as_ref(),
    channel.on_failure_only,
  ) else {
    return Ok(());
  };
  if config.enable_retry_queue && key.is_some() {
    enqueue(
      pool,
      &NotificationChannel::Slack(channel),
      origin,
      &summary,
      config.max_retry_attempts,
      key,
    )
    .await?;
  } else if let Err(error) = summary.deliver(&channel, origin).await {
    error!(evaluation_id = %eval.id, %error, "Slack summary delivery failed");
  }
  Ok(())
}

struct SlackEvaluation<'a> {
  id:      Uuid,
  project: &'a str,
  jobset:  &'a str,
  commit:  &'a str,
  status:  EvaluationStatus,
}

fn resolve(
  stored: Option<&serde_json::Value>,
  config: &NotificationsConfig,
  key: Option<&str>,
) -> Option<(SlackChannel, Origin)> {
  if let Some(stored) = stored {
    match NotificationChannel::from_stored(
      NotificationType::Slack,
      stored,
      key,
      Origin::Project,
    ) {
      Ok(NotificationChannel::Slack(channel)) => {
        return Some((channel, Origin::Project));
      },
      Ok(_) => return None,
      Err(error) => {
        warn!(%error, "Invalid project Slack config");
      },
    }
  }
  let slack = config.slack.as_ref()?;
  Some((
    SlackChannel {
      webhook_url: slack.webhook_url.clone(),
      on_failure_only: slack.on_failure_only,
      ..Default::default()
    },
    Origin::Instance,
  ))
}

// Store the rendered snapshot so a retry never mixes in later build attempts.
#[derive(Serialize, Deserialize)]
pub(super) struct Summary {
  evaluation_id: Uuid,
  text:          String,
}

impl Summary {
  fn new(
    eval: &SlackEvaluation<'_>,
    mut jobs: Vec<(String, BuildStatus)>,
    public_url: Option<&Url>,
    on_failure_only: bool,
  ) -> Option<Self> {
    let total = jobs.len();
    let passed = jobs.iter().filter(|(_, s)| s.is_success()).count();
    let success = eval.status == EvaluationStatus::Completed && passed == total;
    if total == 0 || (on_failure_only && success) {
      return None;
    }
    let outcome = match eval.status {
      EvaluationStatus::Completed if success => "success",
      EvaluationStatus::Completed => "failure",
      _ => eval.status.as_db_str(),
    };
    let id = eval.id;
    let link = match public_url {
      Some(url) => {
        let base = url.as_str().trim_end_matches('/');
        format!("<{base}/evaluation/{id}|Evaluation {id}>")
      },
      None => format!("Evaluation {id}"),
    };
    let mut text = format!(
      "*{} / {}* | *{outcome}* | {passed}/{total} succeeded\n{link} | `{}`",
      escape(eval.project),
      escape(eval.jobset),
      escape(eval.commit)
    );
    // Fit large jobsets in one message, keeping failures at the top.
    jobs.sort_unstable_by(|(a, left), (b, right)| {
      left
        .is_success()
        .cmp(&right.is_success())
        .then_with(|| a.cmp(b))
    });
    for (index, (name, status)) in jobs.iter().enumerate() {
      let line = format!("\n• {}: {}", escape(name), status.as_db_str());
      if text.len() + line.len() > 3900 {
        text.push_str(&format!("\n… and {} more jobs", total - index));
        break;
      }
      text.push_str(&line);
    }
    Some(Self {
      evaluation_id: id,
      text,
    })
  }

  pub(super) async fn deliver(
    &self,
    channel: &SlackChannel,
    origin: Origin,
  ) -> Result<(), String> {
    let body = serde_json::json!({"text": self.text, "unfurl_links": false});
    channel.post(&body, origin).await?;
    info!(evaluation_id = %self.evaluation_id, "Slack summary sent");
    Ok(())
  }
}

fn escape(value: &str) -> String {
  value
    .replace('&', "&amp;")
    .replace('<', "&lt;")
    .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{TaskEvent, TaskPayload};

  fn evaluation() -> SlackEvaluation<'static> {
    SlackEvaluation {
      id:      Uuid::nil(),
      project: "demo",
      jobset:  "main",
      commit:  "abc123",
      status:  EvaluationStatus::Completed,
    }
  }

  #[test]
  fn one_success_summary_unless_failure_only() {
    let jobs = vec![
      ("linux".into(), BuildStatus::Succeeded),
      ("darwin".into(), BuildStatus::Succeeded),
    ];
    let eval = evaluation();
    assert!(Summary::new(&eval, Vec::new(), None, false).is_none());
    assert!(Summary::new(&eval, jobs.clone(), None, true).is_none());
    let message = Summary::new(&eval, jobs, None, false).expect("summary");
    assert!(message.text.contains("2/2"));
    assert!(message.text.contains("linux"));
    assert!(message.text.contains("darwin"));
  }

  #[test]
  fn mixed_summary_survives_queue_round_trip() -> Result<(), &'static str> {
    let eval = evaluation();
    let base = Url::parse("https://ci.example.org/sub/").expect("public URL");
    let jobs = vec![
      ("ok".into(), BuildStatus::Succeeded),
      ("<bad>".into(), BuildStatus::CachedFailure),
    ];
    let event = Summary::new(&eval, jobs, Some(&base), true).expect("failure");
    let value = serde_json::to_value(TaskPayload {
      channel: serde_json::Value::Null,
      origin: Origin::Project,
      event,
    })
    .expect("serialize");
    let task = TaskPayload::<TaskEvent>::deserialize(&value).expect("task");
    let TaskEvent::Slack(summary) = task.event else {
      return Err("expected an evaluation summary");
    };
    assert_eq!(summary.evaluation_id, eval.id);
    assert!(summary.text.contains("1/2"));
    assert!(summary.text.contains("&lt;bad&gt;: cached_failure"));
    assert!(
      summary
        .text
        .contains(&format!("/sub/evaluation/{}", eval.id))
    );
    Ok(())
  }

  #[test]
  fn large_summary_keeps_failures_and_counts_omitted_jobs() {
    let mut jobs = vec![("ok".repeat(40), BuildStatus::Succeeded); 500];
    jobs.push(("broken".into(), BuildStatus::Failed));
    let message =
      Summary::new(&evaluation(), jobs, None, false).expect("summary");
    assert!(message.text.len() <= 4000);
    assert!(message.text.contains("broken"));
    assert!(message.text.contains("500/501"));
    assert!(message.text.contains("more jobs"));
  }
}
