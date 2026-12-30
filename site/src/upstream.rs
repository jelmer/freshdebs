//! The upstream projects that packages are made from.

use std::collections::BTreeMap;

pub use freshdebs_common::registry::{Project, Registry};
use serde::Deserialize;
use url::Url;

#[derive(Debug, Deserialize)]
struct Codebase {
    name: String,
    web_url: Option<Url>,
}

/// Upstream projects by the name of the janitor's codebase for them.
pub type Projects = BTreeMap<String, Project>;

/// Fetch the projects from the janitor's runner.
pub async fn projects(client: &reqwest::Client, runner_url: &Url) -> reqwest::Result<Projects> {
    let url = format!("{}/codebases", runner_url.as_str().trim_end_matches('/'));
    let codebases: Vec<Codebase> = client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    Ok(codebases
        .into_iter()
        .filter_map(|codebase| Some((codebase.name, Project::from_url(codebase.web_url?)?)))
        .collect())
}
