//! What the janitor is going to do.

use std::collections::{BTreeMap, BTreeSet};

use janitor_types::api::runner::ActiveRunResponse;
use serde::Deserialize;
use url::Url;

#[derive(Debug, Deserialize)]
struct Candidate {
    codebase: String,
    /// The version to package.
    context: Option<String>,
    queue_position: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub version: Option<String>,
    /// Position in the queue, starting at 1. None if it was done already.
    pub position: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct Plans {
    /// By codebase.
    pub plans: BTreeMap<String, Plan>,
    /// Codebases that a worker is busy with.
    pub active: BTreeSet<String>,
}

/// Fetch the plans from the janitor's runner.
pub async fn plans(client: &reqwest::Client, runner_url: &Url) -> reqwest::Result<Plans> {
    let base = runner_url.as_str().trim_end_matches('/');
    let get = |path: &str| client.get(format!("{base}/{path}")).send();
    let (candidates, active) = tokio::try_join!(get("candidates"), get("active-runs"))?;
    let candidates: Vec<Candidate> = candidates.error_for_status()?.json().await?;
    let active: Vec<ActiveRunResponse> = active.error_for_status()?.json().await?;
    let plans = candidates.into_iter().map(|candidate| {
        let plan = Plan {
            version: candidate.context,
            position: candidate.queue_position,
        };
        (candidate.codebase, plan)
    });
    Ok(Plans {
        plans: plans.collect(),
        active: active
            .into_iter()
            .map(|run| run.codebase.to_string())
            .collect(),
    })
}
