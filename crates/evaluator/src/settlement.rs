//! One owner for each evaluation, even when several runners finish together.

use std::{collections::HashMap, time::Duration};

use circus_common::{
  CiError,
  PgPool,
  models::{ActiveJobset, BuildStatus, Evaluation, EvaluationStatus},
  repo::{self, evaluations::BuildContext},
};
use circus_config::NotificationsConfig;
use jiff::Timestamp;
use tokio::sync::{Notify, mpsc};
use tracing::warn;

pub(crate) struct Attempt {
  context: BuildContext,
  started: Timestamp,
}

impl Attempt {
  pub(crate) fn new(eval: &Evaluation, jobset: &ActiveJobset) -> Self {
    Self {
      context: BuildContext {
        evaluation_id: eval.id,
        project_id:    jobset.project_id,
        project_name:  jobset.project_name.clone(),
        jobset_id:     jobset.id,
        jobset_name:   jobset.name.clone(),
      },
      started: eval.evaluation_time,
    }
  }
}

pub(crate) async fn run(
  pool: &PgPool,
  config: &NotificationsConfig,
  key: Option<&str>,
  mut discovered: mpsc::UnboundedReceiver<Attempt>,
  builds_changed: &Notify,
) {
  let mut pending = HashMap::new();
  let mut checks = HashMap::new();
  let mut retry = false;
  loop {
    let retrying = tokio::select! {
      next = discovered.recv() => {
        let Some(attempt) = next else { return };
        // Builds may have finished while discovery was still streaming.
        let id = attempt.context.evaluation_id;
        pending.remove(&id);
        checks.insert(id, attempt);
        false
      },
      () = builds_changed.notified(), if !pending.is_empty() => {
        // NOTIFY carries no evaluation ID. Coalesce bursts of build updates.
        tokio::time::sleep(Duration::from_millis(250)).await;
        std::mem::swap(&mut checks, &mut pending);
        retry = false;
        false
      },
      // Retry a failed read once in case this was the last notification.
      () = tokio::time::sleep(Duration::from_secs(5)), if retry => {
        std::mem::swap(&mut checks, &mut pending);
        retry = false;
        true
      },
    };
    for (id, attempt) in checks.drain() {
      match check(pool, &attempt, config, key).await {
        Ok(true) | Err(CiError::NotFound(_)) => continue,
        Ok(false) => {},
        Err(error) => {
          warn!(%id, %error, "Failed to check evaluation completion");
          retry |= !retrying
            && matches!(error, CiError::Database(_) | CiError::Pool(_));
        },
      }
      pending.insert(id, attempt);
    }
  }
}

/// Return true when the attempt can be retired from the pending set.
async fn check(
  pool: &PgPool,
  attempt: &Attempt,
  config: &NotificationsConfig,
  key: Option<&str>,
) -> circus_common::Result<bool> {
  let id = attempt.context.evaluation_id;
  if repo::builds::has_active_for_evaluation(pool, id).await? {
    return Ok(false);
  }
  let builds = repo::builds::list_for_evaluation(pool, id).await?;
  // A build could have restarted between the two queries.
  if builds
    .iter()
    .any(|build| build.is_dependency() && !build.status.is_finished())
  {
    return Ok(false);
  }
  let jobs = builds
    .into_iter()
    .filter(|build| !build.is_dependency())
    .map(|build| (build.job_name, build.status))
    .collect::<Vec<_>>();
  let eval = repo::evaluations::get(pool, id).await?;
  // Restarts reuse the evaluation ID with a new evaluation_time.
  if eval.evaluation_time != attempt.started || jobs.is_empty() {
    return Ok(true);
  }
  if !settled(&eval.status, &jobs) {
    return Ok(false);
  }
  on_evaluation_settled(pool, &attempt.context, &eval, jobs, config, key).await;
  Ok(true)
}

fn settled(status: &EvaluationStatus, jobs: &[(String, BuildStatus)]) -> bool {
  !jobs.is_empty()
    && !matches!(
      status,
      EvaluationStatus::Pending | EvaluationStatus::Running
    )
    && jobs.iter().all(|(_, status)| status.is_finished())
}

async fn on_evaluation_settled(
  pool: &PgPool,
  context: &BuildContext,
  eval: &Evaluation,
  jobs: Vec<(String, BuildStatus)>,
  config: &NotificationsConfig,
  key: Option<&str>,
) {
  if let Err(error) =
    repo::channels::auto_promote_if_complete(pool, eval.jobset_id, eval.id)
      .await
  {
    warn!(eval_id = %eval.id, %error, "Failed to auto-promote channels");
  }
  if let Err(error) = circus_notification::dispatch_slack_summary(
    pool, context, eval, jobs, config, key,
  )
  .await
  {
    warn!(eval_id = %eval.id, %error, "Failed to prepare Slack summary");
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn settlement_waits_for_discovery_and_jobs_but_not_success() {
    assert!(!settled(&EvaluationStatus::Completed, &[]));
    let mut jobs = vec![("a".into(), BuildStatus::Succeeded)];
    assert!(!settled(&EvaluationStatus::Running, &jobs));
    jobs.push(("b".into(), BuildStatus::Pending));
    assert!(!settled(&EvaluationStatus::Completed, &jobs));
    jobs[1].1 = BuildStatus::Running;
    assert!(!settled(&EvaluationStatus::Completed, &jobs));
    jobs[1].1 = BuildStatus::Failed;
    assert!(settled(&EvaluationStatus::Completed, &jobs));
    jobs[1].1 = BuildStatus::Cancelled;
    assert!(settled(&EvaluationStatus::Cancelled, &jobs));
    jobs[1].1 = BuildStatus::Timeout;
    assert!(settled(&EvaluationStatus::TimedOut, &jobs));
  }
}
