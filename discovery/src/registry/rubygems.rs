//! Ruby gems on RubyGems.

use super::{common, fetch, is_in_debian, newest_stable, own_package, Project, Registry};
use crate::{
    debian::{Archive, Package},
    Error, HTTP,
};
use debianize::names::ruby_package_name;
use janitor_types::identifiers::CodebaseName;
use serde::{de::IgnoredAny, Deserialize};
use std::collections::{HashMap, HashSet};

/// The versions of all gems, which saves a request for each of them.
const VERSIONS_URL: &str = "https://index.rubygems.org/versions";

/// Gems that were downloaded often enough to be popular, most popular first.
const SEARCH_URL: &str = "https://rubygems.org/api/v1/search.json?query=downloads:%3E100000";

pub struct RubyGems;

/// A gem in the search results.
#[derive(Clone, Deserialize)]
struct Gem {
    name: String,
    downloads: i64,
    source_code_uri: Option<String>,
    homepage_uri: Option<String>,
}

impl Gem {
    /// Many gems only have the repository as homepage.
    fn repository(self) -> Option<String> {
        let mut urls = self.source_code_uri.into_iter().chain(self.homepage_uri);
        urls.find(|url| crate::repository::normalize(url).is_ok())
    }
}

fn projects(mut gems: Vec<Gem>, limit: u32) -> Vec<Project> {
    gems.sort_by(|a, b| b.downloads.cmp(&a.downloads).then(a.name.cmp(&b.name)));
    // A gem can move to the next page between requests.
    let mut seen = HashSet::new();
    gems.retain(|gem| seen.insert(gem.name.clone()));
    gems.into_iter()
        .take(limit as usize)
        .zip(1..)
        .map(|(gem, rank)| Project {
            name: gem.name.clone(),
            rank,
            downloads: gem.downloads,
            repository: gem.repository(),
            ..Default::default()
        })
        .collect()
}

/// Parse the list of versions of all gems, which has a line for each time that
/// something changed. Versions that were removed start with a hyphen.
fn parse_versions(index: &str) -> Result<HashMap<&str, Vec<&str>>, Error> {
    let (_, lines) = index
        .split_once("\n---\n")
        .ok_or_else(|| Error::parse("gem versions", "no separator"))?;
    let mut ret: HashMap<&str, Vec<&str>> = HashMap::new();
    for line in lines.lines() {
        let mut fields = line.split(' ');
        let (Some(name), Some(versions)) = (fields.next(), fields.next()) else {
            return Err(Error::parse("gem versions", line));
        };
        ret.entry(name).or_default().extend(versions.split(','));
    }
    Ok(ret)
}

/// The newest version that wasn't removed. This doesn't include those for a
/// single platform, which have its name after the version.
fn latest_version(versions: &[&str]) -> Result<Option<String>, Error> {
    let removed: HashSet<&str> = versions
        .iter()
        .filter_map(|v| v.strip_prefix('-'))
        .collect();
    let versions = versions.iter().copied();
    newest_stable(versions.filter(|version| !removed.contains(version)))
}

impl Registry for RubyGems {
    const REGISTRY: common::Registry = common::Registry::RubyGems;

    fn codebase(&self, project: &str) -> Result<CodebaseName, Error> {
        CodebaseName::new(ruby_package_name(project))
            .map_err(|e| Error::parse("gem package name", e))
    }

    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error> {
        let name = ruby_package_name(project);
        // Some packages repeat the ruby- that is in the name of the gem.
        let full_name = format!("ruby-{name}");
        // Programs are packaged under their own name.
        let short_name = name.trim_start_matches("ruby-");
        let mut package = own_package(archive, &name, &[&name]);
        if project.starts_with("ruby-") {
            package = own_package(archive, &full_name, &[&full_name]).or(package);
        }
        Ok(package.or_else(|| {
            archive
                .source_of(short_name)
                .filter(|package| package.source == short_name)
        }))
    }

    fn is_provided(&self, archive: &Archive, project: &str) -> bool {
        is_in_debian(archive, &ruby_package_name(project))
    }

    async fn popular(&self, limit: u32) -> Result<Vec<Project>, Error> {
        let mut gems: Vec<Gem> = Vec::new();
        for page in 1.. {
            let url = format!("{SEARCH_URL}&page={page}");
            let response = HTTP.get(url).send().await?.error_for_status()?;
            let found: Vec<Gem> = response.json().await?;
            if found.is_empty() {
                break;
            }
            gems.extend(found);
            if gems.len() >= limit as usize {
                break;
            }
        }
        Ok(projects(gems, limit))
    }

    async fn reverse_dependencies(&self, project: &Project) -> Result<Option<u64>, Error> {
        let name = &project.name;
        let url = format!("https://rubygems.org/api/v1/gems/{name}/reverse_dependencies.json");
        let gems: Option<Vec<IgnoredAny>> = fetch::json(&url).await?;
        Ok(gems.map(|gems| gems.len() as u64))
    }

    async fn latest(&self, projects: Vec<Project>) -> Result<Vec<Project>, Error> {
        let response = HTTP.get(VERSIONS_URL).send().await?;
        let index = response.error_for_status()?.text().await?;
        let versions = &parse_versions(&index)?;
        let latest = |project: Project| {
            let versions = versions.get(project.name.as_str());
            let version = versions.map_or(Ok(None), |versions| latest_version(versions))?;
            Ok(Project { version, ..project })
        };
        projects.into_iter().map(latest).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debian::tests::package;

    #[test]
    fn test_debian_package() {
        let archive = Archive::new([
            package("ruby-rack", "3.2.9-1", "ruby-rack"),
            package("rake", "13.4.2-1", "rake"),
            package("ruby-progressbar", "1.13.0-1", "ruby-progressbar"),
            package("ruby-ruby-openai", "8.3.0-1", "ruby-ruby-openai"),
            package("json", "1-1", "libjson"),
            package("rails", "2:8.0-1", "ruby-active-model, rails"),
        ]);
        let gems = RubyGems;
        let source = |name| {
            gems.debian_package(&archive, name)
                .unwrap()
                .map(|p| p.source.as_str())
        };
        assert_eq!(Some("ruby-rack"), source("rack"));
        assert_eq!(Some("rake"), source("rake"));
        assert_eq!(Some("ruby-progressbar"), source("ruby-progressbar"));
        assert_eq!(Some("ruby-ruby-openai"), source("ruby-openai"));
        assert_eq!(None, source("json"));
        assert_eq!(None, source("active_model"));
        assert!(gems.is_provided(&archive, "active_model"));
        assert_eq!(
            "ruby-active-model",
            gems.codebase("active_model").unwrap().as_str()
        );
    }

    #[test]
    fn test_projects() {
        let gem = |name: &str, downloads, source: Option<&str>, homepage: &str| Gem {
            name: name.to_string(),
            downloads,
            source_code_uri: source.map(str::to_string),
            homepage_uri: Some(homepage.to_string()),
        };
        let rack = "https://github.com/rack/rack";
        let rake = gem("rake", 5, None, "https://github.com/ruby/rake");
        let gems = vec![
            gem("rack", 7, Some(rack), "https://rack.github.io/"),
            rake.clone(),
            rake,
            gem("json", 6, None, "https://ruby.github.io/json"),
            gem("other", 4, None, ""),
        ];
        let project = |name: &str, rank, downloads, repository: Option<&str>| Project {
            name: name.to_string(),
            rank,
            downloads,
            repository: repository.map(str::to_string),
            ..Default::default()
        };
        assert_eq!(
            vec![
                project("rack", 1, 7, Some(rack)),
                project("json", 2, 6, None),
                project("rake", 3, 5, Some("https://github.com/ruby/rake")),
            ],
            projects(gems, 3)
        );
    }

    #[test]
    fn test_latest_version() {
        let index = "created_at: 2026-12-01T00:00:04Z\n---\n\
            foo 1.9.0,1.10.0,1.10.0-java 0123\nbar 1.0 0123\n\
            foo 2.0.0.rc1 0123\nfoo 1.11.0 0123\nfoo -1.11.0 0123\nbar -1.0 0123\n";
        let versions = parse_versions(index).unwrap();
        let latest = |name| latest_version(&versions[name]).unwrap();
        assert_eq!(Some("1.10.0".to_string()), latest("foo"));
        assert_eq!(None, latest("bar"));
        assert!(parse_versions("foo 1.0 0123\n").is_err());
        assert!(parse_versions("---\n---\nfoo\n").is_err());
    }
}
