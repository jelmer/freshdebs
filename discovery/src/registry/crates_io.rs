//! Crates on crates.io.

use super::{common, fetch, Project, Registry};
use crate::{
    debian::{Archive, Package},
    retry::{retry, with_timeout},
    Error, USER_AGENT,
};
use crates_io_api::{AsyncClient, Crate, CratesQuery, Sort};
use debianize::names::upstream_package_to_debian_source_name;
use futures::{StreamExt, TryStreamExt};
use janitor_types::identifiers::CodebaseName;
use serde::Deserialize;
use std::collections::HashSet;
use std::time::Duration;

/// The crawler policy of crates.io allows one request per second.
const RATE_LIMIT: Duration = Duration::from_secs(1);

pub struct CratesIo {
    client: AsyncClient,
}

impl CratesIo {
    pub fn new() -> Result<Self, Error> {
        let client =
            AsyncClient::new(USER_AGENT, RATE_LIMIT).map_err(|e| Error::parse("user agent", e))?;
        Ok(Self { client })
    }
}

fn source_name(name: &str) -> Result<String, Error> {
    upstream_package_to_debian_source_name("rust", name)
        .ok_or_else(|| Error::parse("crate name", name))
}

/// A version of a crate in the index that cargo uses.
#[derive(Deserialize)]
struct IndexEntry {
    vers: semver::Version,
    yanked: bool,
}

/// URL of a crate in the index, which has no rate limit.
fn index_url(name: &str) -> String {
    let name = name.to_lowercase();
    let directory = match name.len() {
        1 | 2 => name.len().to_string(),
        3 => format!("3/{}", &name[..1]),
        _ => format!("{}/{}", &name[..2], &name[2..4]),
    };
    format!("https://index.crates.io/{directory}/{name}")
}

/// The newest version that is stable and wasn't yanked, from the lines in the index.
fn newest_version(index: &str) -> Result<Option<String>, Error> {
    let entries = index
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<IndexEntry>, _>>()
        .map_err(|e| Error::parse("crate index", e))?;
    let versions = entries.into_iter().filter(|entry| !entry.yanked);
    Ok(versions
        .map(|entry| entry.vers)
        .filter(|version| version.pre.is_empty())
        .max()
        .map(|version| version.to_string()))
}

async fn latest_version(name: &str) -> Result<Option<String>, Error> {
    match fetch::get(&index_url(name)).await? {
        Some(response) => newest_version(&response.text().await?),
        None => Ok(None),
    }
}

impl Registry for CratesIo {
    const REGISTRY: common::Registry = common::Registry::CratesIo;
    const LIMIT: u32 = 5000;

    fn codebase(&self, project: &str) -> Result<CodebaseName, Error> {
        CodebaseName::new(source_name(project)?).map_err(|e| Error::parse("crate name", e))
    }

    fn debianize_options(&self, _archive: &Archive, project: &str) -> Vec<String> {
        ["--debcargo", "--crate-name", project]
            .map(str::to_string)
            .into()
    }

    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error> {
        let source = source_name(project)?;
        Ok(archive
            .newest_source(&source)
            .or_else(|| archive.source_of(&format!("lib{source}-dev"))))
    }

    async fn reverse_dependencies(&self, project: &Project) -> Result<Option<u64>, Error> {
        let count = self.client.crate_reverse_dependency_count(&project.name);
        let count = with_timeout("crates.io", count);
        Ok(Some(count.await?))
    }

    async fn popular(&self, limit: u32) -> Result<Vec<Project>, Error> {
        let query = CratesQuery::builder()
            .sort(Sort::RecentDownloads)
            .page_size(100)
            .build();
        let mut stream = self.client.crates_stream(query).take(limit as usize);
        let mut crates = Vec::new();
        while let Some(krate) = with_timeout("crates.io", stream.try_next()).await? {
            crates.push(krate);
        }
        Ok(projects(crates))
    }

    async fn latest(&self, projects: Vec<Project>) -> Result<Vec<Project>, Error> {
        let latest = |name: String| async move { latest_version(&name).await };
        let mut projects = fetch::with_versions("crates.io", projects, latest).await?;
        // The ranking has these already, but not for extra projects.
        for project in projects.iter_mut().filter(|p| p.repository.is_none()) {
            let get = || with_timeout("crates.io", self.client.get_crate(&project.name));
            let krate = retry(&project.name, get).await?;
            project.repository = krate.crate_data.repository;
        }
        Ok(projects)
    }
}

fn projects(crates: Vec<Crate>) -> Vec<Project> {
    // The ranking can shift between pages, so a crate can be in there twice.
    let mut seen = HashSet::new();
    crates
        .into_iter()
        .filter(|krate| seen.insert(krate.name.clone()))
        .zip(1..)
        .map(|(krate, rank)| Project {
            name: krate.name,
            rank,
            downloads: krate.recent_downloads.unwrap_or(0) as i64,
            repository: krate.repository,
            ..Default::default()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debian::tests::package;

    fn krate(name: &str) -> Crate {
        serde_json::from_value(serde_json::json!({
            "id": name,
            "name": name,
            "downloads": 20,
            "recent_downloads": 10,
            "max_version": "2.0.0-rc1",
            "max_stable_version": "1.0.0",
            "repository": "https://github.com/example/foo",
            "links": {"owner_team": "", "owner_user": "", "owners": "",
                      "reverse_dependencies": "", "version_downloads": ""},
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }))
        .unwrap()
    }

    #[test]
    fn test_projects() {
        let project = |name: &str, rank| Project {
            name: name.to_string(),
            rank,
            downloads: 10,
            repository: Some("https://github.com/example/foo".to_string()),
            ..Default::default()
        };
        assert_eq!(
            vec![project("a", 1), project("b", 2)],
            projects(vec![krate("a"), krate("a"), krate("b")])
        );
    }

    #[test]
    fn test_index_url() {
        let expected = ["1/a", "2/ab", "3/a/abc", "se/rd/serde_json"];
        assert_eq!(
            expected.map(|path| format!("https://index.crates.io/{path}")),
            ["a", "ab", "abc", "Serde_json"].map(index_url)
        );
    }

    #[test]
    fn test_newest_version() {
        let entry = |version: &str, yanked: bool| {
            serde_json::json!({"name": "foo", "vers": version, "yanked": yanked}).to_string()
        };
        let index = [
            entry("1.0.10+spec-1.1.0", false),
            entry("1.0.9", false),
            entry("1.1.0", true),
            entry("2.0.0-rc1", false),
        ];
        assert_eq!(
            Some("1.0.10+spec-1.1.0".to_string()),
            newest_version(&index.join("\n")).unwrap()
        );
        assert_eq!(None, newest_version(&index[3]).unwrap());
        assert!(newest_version("<html>").is_err());
    }

    #[test]
    fn test_codebase() {
        assert_eq!(
            "rust-foo-bar",
            CratesIo::new()
                .unwrap()
                .codebase("Foo_bar")
                .unwrap()
                .as_str()
        );
    }

    #[test]
    fn test_debian_package() {
        let archive = Archive::new([
            package("rust-ripgrep", "14.1-1", "ripgrep"),
            package("rust-foo-bar-0.4", "0.4.1-1", "librust-foo-bar-0.4-dev"),
            package(
                "rust-workspace",
                "1.0-1",
                "librust-one-dev, librust-two-dev",
            ),
        ]);
        let registry = CratesIo::new().unwrap();
        let source = |name| {
            let package = registry.debian_package(&archive, name).unwrap();
            package.map(|p| p.source.as_str())
        };
        assert_eq!(Some("rust-ripgrep"), source("ripgrep"));
        assert_eq!(Some("rust-foo-bar-0.4"), source("foo_bar"));
        assert_eq!(Some("rust-workspace"), source("two"));
        assert_eq!(None, source("foo"));
    }
}
