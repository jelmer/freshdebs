//! JavaScript packages on npm.

use super::{common, fetch, is_in_debian, own_package, stable_version, Project, Registry};
use crate::{
    debian::{Archive, Package},
    repository, Error,
};
use debianize::names::npm_package_name;
use janitor_types::identifiers::CodebaseName;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{de::DeserializeOwned, Deserialize};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

/// Keywords of the packages to start from when looking for the most popular ones.
const KEYWORDS: &[&str] = &[
    "ast",
    "babel",
    "cli",
    "css",
    "eslint",
    "http",
    "javascript",
    "json",
    "node",
    "parser",
    "react",
    "stream",
    "typescript",
    "util",
    "webpack",
];

/// Number of packages to look up the dependencies of before looking at which ones
/// are the most popular again.
const BATCH_SIZE: usize = 100;

/// Most packages to ask for the downloads of in one request.
const MAX_BULK: usize = 128;

pub struct Npm;

/// The latest release of a package.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Release {
    version: String,
    deprecated: Option<Deprecated>,
    repository: Option<Repository>,
    #[serde(default)]
    dependencies: HashMap<String, String>,
    #[serde(default)]
    optional_dependencies: HashMap<String, String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Repository {
    Url(String),
    Object { url: Option<String> },
}

/// Usually the reason, but some packages have a boolean.
#[derive(Deserialize)]
#[serde(untagged)]
enum Deprecated {
    Flag(bool),
    Reason(String),
}

impl Release {
    fn is_deprecated(&self) -> bool {
        match &self.deprecated {
            None => false,
            Some(Deprecated::Flag(deprecated)) => *deprecated,
            Some(Deprecated::Reason(reason)) => !reason.is_empty(),
        }
    }

    fn repository(&self) -> Option<&str> {
        match self.repository.as_ref()? {
            Repository::Url(url) => Some(url),
            Repository::Object { url } => url.as_deref(),
        }
    }

    /// Names of the packages that this one needs.
    fn dependencies(&self) -> impl Iterator<Item = &str> {
        let dependencies = self.dependencies.iter().chain(&self.optional_dependencies);
        dependencies.map(|(name, version)| {
            // Dependencies can have another name than the package, which is then
            // in the version, like npm:@babel/core@7.
            let alias = version.strip_prefix("npm:");
            alias.map_or(name.as_str(), |alias| match alias.rfind('@') {
                None | Some(0) => alias,
                Some(end) => &alias[..end],
            })
        })
    }
}

/// Results of a search, which has no more than 250 of them.
#[derive(Deserialize)]
struct SearchResults {
    objects: Vec<SearchResult>,
}

#[derive(Deserialize)]
struct SearchResult {
    package: PackageName,
    downloads: Option<WeeklyDownloads>,
    dependents: Option<Dependents>,
}

#[derive(Deserialize)]
struct PackageName {
    name: String,
}

#[derive(Deserialize)]
struct WeeklyDownloads {
    weekly: i64,
}

/// Only a number if it is 0.
#[derive(Deserialize)]
#[serde(untagged)]
enum Dependents {
    Number(u64),
    Text(String),
}

/// Downloads of one of the packages that we asked for.
#[derive(Deserialize)]
struct Downloads {
    downloads: i64,
}

fn encode(name: &str) -> String {
    utf8_percent_encode(name, NON_ALPHANUMERIC).to_string()
}

/// Fetch JSON, waiting for as long as npm wants us to send fewer requests.
async fn patient_json<T: DeserializeOwned>(url: &str) -> Result<Option<T>, Error> {
    for attempt in 1..=10 {
        match fetch::json(url).await {
            Err(Error::Http(e)) if e.status() == Some(reqwest::StatusCode::TOO_MANY_REQUESTS) => {
                tokio::time::sleep(Duration::from_secs(5 * attempt)).await;
            }
            result => return result,
        }
    }
    Err(Error::RateLimited("npm".to_string()))
}

async fn search(text: &str, size: u32) -> Result<Vec<SearchResult>, Error> {
    let text = encode(text);
    let url = format!(
        "https://registry.npmjs.org/-/v1/search?text={text}&size={size}\
         &popularity=1.0&quality=0.0&maintenance=0.0"
    );
    let results: Option<SearchResults> = patient_json(&url).await?;
    Ok(results.map_or_else(Vec::new, |results| results.objects))
}

/// Find a package by its exact name.
async fn find(name: &str) -> Result<Option<SearchResult>, Error> {
    let results = search(name, 5).await?;
    Ok(results.into_iter().find(|r| r.package.name == name))
}

/// Look up the weekly downloads of packages; 0 for those that don't exist.
async fn count_downloads(names: BTreeSet<String>) -> Result<HashMap<String, i64>, Error> {
    let (scoped, plain): (Vec<String>, Vec<String>) =
        names.into_iter().partition(|name| name.starts_with('@'));
    let mut ret = HashMap::new();
    for names in plain.chunks(MAX_BULK - 1) {
        let encoded: Vec<String> = names.iter().map(|name| encode(name)).collect();
        // The response has another format if there is only one name.
        let url = format!(
            "https://api.npmjs.org/downloads/point/last-week/{},npm",
            encoded.join(",")
        );
        let counts: Option<HashMap<String, Option<Downloads>>> = patient_json(&url).await?;
        let mut counts = counts.unwrap_or_default();
        ret.extend(names.iter().map(|name| {
            let count = counts.remove(name).flatten();
            (name.clone(), count.map_or(0, |count| count.downloads))
        }));
    }
    // These can't be looked up together, and npm limits how often we can ask.
    for name in scoped {
        let downloads = find(&name).await?.and_then(|r| r.downloads);
        ret.insert(name, downloads.map_or(0, |downloads| downloads.weekly));
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(ret)
}

/// Names of the packages with the most downloads, most popular first.
fn most_popular(downloads: &HashMap<String, i64>, limit: usize) -> Vec<&String> {
    let mut names: Vec<_> = downloads.iter().collect();
    names.sort_by_key(|(name, count)| (Reverse(**count), *name));
    let names = names.into_iter().map(|(name, _)| name);
    names.take(limit).collect()
}

async fn latest_release(name: &str) -> Result<Option<Release>, Error> {
    let url = format!("https://registry.npmjs.org/{}/latest", encode(name));
    patient_json(&url).await
}

async fn latest_version(name: &str) -> Result<Option<String>, Error> {
    let release = latest_release(name).await?;
    let release = release.filter(|release| !release.is_deprecated());
    Ok(release.and_then(|release| stable_version(&release.version)))
}

fn is_from_same_repository(archive: &Archive, source: &str, release: &Release) -> bool {
    let repository = release
        .repository()
        .and_then(|url| repository::normalize(url).ok());
    repository.is_some_and(|url| archive.is_upstream(&url, source))
}

impl Registry for Npm {
    const REGISTRY: common::Registry = common::Registry::Npm;

    fn codebase(&self, project: &str) -> Result<CodebaseName, Error> {
        CodebaseName::new(npm_package_name(project))
            .map_err(|e| Error::parse("npm package name", e))
    }

    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error> {
        let name = npm_package_name(project);
        let short_name = name.trim_start_matches("node-");
        Ok(own_package(archive, &name, &[&name, short_name]))
    }

    fn is_provided(&self, archive: &Archive, project: &str) -> bool {
        is_in_debian(archive, &npm_package_name(project))
    }

    /// There is no list of these. Popular packages are mostly dependencies of other
    /// ones though, so follow the dependencies of the most popular ones known so far
    /// until that doesn't find any that are more popular.
    async fn popular(&self, limit: u32) -> Result<Vec<Project>, Error> {
        let mut downloads = HashMap::new();
        for keyword in KEYWORDS {
            for result in search(&format!("keywords:{keyword}"), 250).await? {
                let count = result.downloads.map_or(0, |downloads| downloads.weekly);
                downloads.insert(result.package.name, count);
            }
        }

        let limit = limit as usize;
        // None for those that are gone.
        let mut releases: HashMap<String, Option<Release>> = HashMap::new();
        loop {
            let names: Vec<Project> = most_popular(&downloads, limit)
                .into_iter()
                .filter(|name| !releases.contains_key(*name))
                .take(BATCH_SIZE)
                .map(|name| Project {
                    name: name.clone(),
                    ..Default::default()
                })
                .collect();
            if names.is_empty() {
                break;
            }
            releases.extend(names.iter().map(|project| (project.name.clone(), None)));
            let fetch = |name: String| async move { latest_release(&name).await };
            let found = fetch::fetch_all("npm", names, fetch).await?;
            let new: BTreeSet<String> = found
                .iter()
                .flat_map(|(_, release)| release.dependencies())
                .filter(|name| !downloads.contains_key(*name))
                .map(str::to_string)
                .collect();
            log::debug!("{} releases, {} new packages", releases.len(), new.len());
            downloads.extend(count_downloads(new).await?);
            releases.extend(
                found
                    .into_iter()
                    .map(|(p, release)| (p.name, Some(release))),
            );
        }

        let popular = most_popular(&downloads, limit).into_iter().zip(1..);
        Ok(popular
            .filter_map(|(name, rank)| {
                let release = releases.remove(name)??;
                (!release.is_deprecated()).then(|| Project {
                    name: name.clone(),
                    rank,
                    downloads: downloads[name],
                    repository: release.repository().map(str::to_string),
                    ..Default::default()
                })
            })
            .collect())
    }

    async fn reverse_dependencies(&self, project: &Project) -> Result<Option<u64>, Error> {
        let found = find(&project.name).await?;
        found
            .and_then(|result| result.dependents)
            .map(|dependents| match dependents {
                Dependents::Number(count) => Ok(count),
                Dependents::Text(count) => count
                    .parse()
                    .map_err(|e| Error::parse("number of dependents", e)),
            })
            .transpose()
    }

    /// The names of the packages don't say whether the project had a scope, or whether
    /// something else has the name on npm. So look for those from the same repository.
    async fn names_in_debian(&self, archive: &Archive) -> Result<Vec<String>, Error> {
        let names = archive.sources().filter_map(|s| s.strip_prefix("node-"));
        let projects = names.map(|name| Project {
            name: name.to_string(),
            ..Default::default()
        });
        let release = |name: String| async move { latest_release(&name).await };
        let releases = fetch::fetch_all("npm", projects.collect(), release).await?;
        Ok(releases
            .into_iter()
            .filter(|(project, release)| {
                is_from_same_repository(archive, &format!("node-{}", project.name), release)
            })
            .map(|(project, _)| project.name)
            .collect())
    }

    async fn latest(&self, projects: Vec<Project>) -> Result<Vec<Project>, Error> {
        let latest = |name: String| async move { latest_version(&name).await };
        fetch::with_versions("npm", projects, latest).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debian::tests::package;

    #[test]
    fn test_is_from_same_repository() {
        let homepage = Some("https://github.com/example/foo".to_string());
        let archive = Archive::new([Package {
            homepage,
            ..package("node-foo", "1.0-1", "node-foo")
        }]);
        let check = |repository: serde_json::Value| {
            let release = serde_json::json!({"version": "2.0.0", "repository": repository});
            let release = serde_json::from_value(release).unwrap();
            is_from_same_repository(&archive, "node-foo", &release)
        };
        assert!(check("git+https://github.com/example/foo.git".into()));
        assert!(!check("https://github.com/other/foo".into()));
        assert!(!check(serde_json::Value::Null));
    }

    #[test]
    fn test_debian_package() {
        let mut archive = Archive::new([
            package("node-debug", "4.4.3+~4.1.13-1", "node-debug"),
            package("uglify-js", "3.19-1", "node-uglify-js"),
            package("node-proxy-agents", "0~2026-1", "node-agent-base"),
        ]);
        archive.set_provided(["node-types-debug".to_string()]);
        let npm = Npm;
        let source = |name| {
            npm.debian_package(&archive, name)
                .unwrap()
                .map(|p| p.source.as_str())
        };
        assert_eq!(Some("node-debug"), source("debug"));
        assert_eq!(Some("uglify-js"), source("uglify-js"));
        assert_eq!(None, source("agent-base"));
        assert!(npm.is_provided(&archive, "agent-base"));
        assert_eq!(None, source("@types/debug"));
        assert!(npm.is_provided(&archive, "@types/debug"));
        assert!(!npm.is_provided(&archive, "semver"));
    }

    #[test]
    fn test_release() {
        let release: Release = serde_json::from_str(
            r#"{"version": "1.0.0",
                "repository": {"type": "git", "url": "git+https://github.com/example/foo.git"},
                "dependencies": {"debug": "^4", "core": "npm:@babel/core@7", "old": "npm:ms"},
                "optionalDependencies": {"fsevents": "~2"},
                "devDependencies": {"mocha": "*"}}"#,
        )
        .unwrap();
        let mut dependencies: Vec<&str> = release.dependencies().collect();
        dependencies.sort();
        assert_eq!(vec!["@babel/core", "debug", "fsevents", "ms"], dependencies);
        assert_eq!(
            Some("git+https://github.com/example/foo.git"),
            release.repository()
        );
    }

    #[test]
    fn test_most_popular() {
        let downloads = [("semver", 5), ("ms", 9), ("debug", 9), ("foo", 0)];
        let downloads = downloads.map(|(name, count)| (name.to_string(), count));
        assert_eq!(
            vec!["debug", "ms", "semver"],
            most_popular(&HashMap::from(downloads), 3)
        );
    }

    #[test]
    fn test_is_deprecated() {
        let is_deprecated = |release| {
            let release: Release = serde_json::from_str(release).unwrap();
            release.is_deprecated()
        };
        assert!(!is_deprecated(r#"{"version": "1.0.0"}"#));
        assert!(!is_deprecated(
            r#"{"version": "1.0.0", "deprecated": false}"#
        ));
        assert!(!is_deprecated(r#"{"version": "1.0.0", "deprecated": ""}"#));
        assert!(is_deprecated(
            r#"{"version": "1.0.0", "deprecated": "Use foo"}"#
        ));
    }
}
