//! Project metadata from upstream-ontologist.

use super::{fetch, Project};
use crate::{repository, Error};
use std::future::Future;
use upstream_ontologist::{HTTPJSONError, ProviderError, UpstreamMetadata};

/// Fetch the metadata of projects, in the same order. Those that are gone are
/// left out.
pub async fn fetch_all<M, F, Fut>(
    registry: &str,
    projects: Vec<Project>,
    fetch: F,
) -> Result<Vec<(Project, M)>, Error>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<M, ProviderError>>,
{
    let fetch = &fetch;
    fetch::fetch_all(registry, projects, |name| async move {
        match fetch(name).await {
            Err(e) if is_not_found(&e) => Ok(None),
            result => result.map(Some),
        }
    })
    .await
}

fn is_not_found(error: &ProviderError) -> bool {
    matches!(error, ProviderError::HttpJsonError(e)
             if matches!(**e, HTTPJSONError::Error { status: 404, .. }))
}

/// The repository that a project claims to have.
pub fn find_repository(metadata: &UpstreamMetadata) -> Option<String> {
    // Many projects only give their repository as the homepage.
    let urls: Vec<&str> = [metadata.repository(), metadata.homepage()]
        .into_iter()
        .flatten()
        .filter(|url| !url.is_empty())
        .collect();
    urls.iter()
        .find(|url| repository::normalize(url).is_ok())
        .or(urls.first())
        .map(|url| url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use upstream_ontologist::{UpstreamDatum, UpstreamDatumWithMetadata};

    fn metadata(data: Vec<UpstreamDatum>) -> UpstreamMetadata {
        let mut ret = UpstreamMetadata::default();
        for datum in data {
            ret.insert(UpstreamDatumWithMetadata {
                datum,
                certainty: None,
                origin: None,
            });
        }
        ret
    }

    #[test]
    fn test_find_repository() {
        let repo = || "https://github.com/example/foo".to_string();
        let site = || "https://foo.example/".to_string();
        let find = |data| find_repository(&metadata(data));
        assert_eq!(None, find(vec![]));
        assert_eq!(None, find(vec![UpstreamDatum::Homepage(String::new())]));
        assert_eq!(Some(site()), find(vec![UpstreamDatum::Homepage(site())]));
        assert_eq!(
            Some(repo()),
            find(vec![
                UpstreamDatum::Homepage(site()),
                UpstreamDatum::Repository(repo())
            ])
        );
        assert_eq!(
            Some(repo()),
            find(vec![
                UpstreamDatum::Homepage(repo()),
                UpstreamDatum::Repository(site())
            ])
        );
    }
}
