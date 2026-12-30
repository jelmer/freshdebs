//! Fetching something for each of many projects.

use super::Project;
use crate::{retry::retry, Error, HTTP};
use futures::{stream, StreamExt, TryStreamExt};
use reqwest::StatusCode;
use serde::de::DeserializeOwned;
use std::future::Future;

const CONCURRENCY: usize = 5;

/// Fetch something for each project, in the same order. Those that are gone, for
/// which `fetch` returns None, are left out.
pub async fn fetch_all<M, E, F, Fut>(
    registry: &str,
    projects: Vec<Project>,
    fetch: F,
) -> Result<Vec<(Project, M)>, Error>
where
    E: Into<Error>,
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<Option<M>, E>>,
{
    let fetch = &fetch;
    let projects: Vec<_> = stream::iter(projects)
        .map(|project| async move {
            let what = format!("{} on {registry}", project.name);
            let try_fetch = || async { fetch(project.name.clone()).await.map_err(Into::into) };
            let found = retry(&what, try_fetch).await?;
            if found.is_none() {
                log::warn!("{} is no longer on {registry}", project.name);
            }
            Ok::<_, Error>(found.map(|found| (project, found)))
        })
        .buffered(CONCURRENCY)
        .try_collect()
        .await?;
    Ok(projects.into_iter().flatten().collect())
}

/// Fill in the latest versions of projects; None for those without one that can be
/// packaged.
pub async fn with_versions<F, Fut>(
    registry: &str,
    projects: Vec<Project>,
    latest: F,
) -> Result<Vec<Project>, Error>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<Option<String>, Error>>,
{
    let latest = &latest;
    let fetch = |name| async move { latest(name).await.map(Some) };
    let found = fetch_all(registry, projects, fetch).await?;
    Ok(found
        .into_iter()
        .map(|(project, version)| Project { version, ..project })
        .collect())
}

/// Fetch something; None if there is nothing at this URL.
pub async fn get(url: &str) -> Result<Option<reqwest::Response>, Error> {
    let response = HTTP.get(url).send().await?;
    if matches!(response.status(), StatusCode::NOT_FOUND | StatusCode::GONE) {
        return Ok(None);
    }
    Ok(Some(response.error_for_status()?))
}

/// Fetch JSON; None if there is nothing at this URL.
pub async fn json<T: DeserializeOwned>(url: &str) -> Result<Option<T>, Error> {
    match get(url).await? {
        Some(response) => Ok(Some(response.json().await?)),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_fetch_all() {
        let project = |name: &str| Project {
            name: name.to_string(),
            ..Default::default()
        };
        let fetch = |name: String| async move {
            match name.as_str() {
                "gone" => Ok(None),
                "broken" => Err(Error::parse("version", "broken")),
                _ => Ok(Some(name.to_uppercase())),
            }
        };
        let projects = ["a", "gone", "b"].map(project);
        assert_eq!(
            vec![
                (project("a"), "A".to_string()),
                (project("b"), "B".to_string()),
            ],
            fetch_all("Example", projects.into(), fetch).await.unwrap()
        );
        let projects = ["a", "broken", "b"].map(project);
        let result = fetch_all("Example", projects.into(), fetch).await;
        assert_eq!(
            "unable to parse version: broken",
            result.unwrap_err().to_string()
        );
    }
}
