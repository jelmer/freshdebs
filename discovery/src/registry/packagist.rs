//! PHP packages on Packagist.

use super::{common, fetch, is_in_debian, newest_stable, own_package, Project, Registry};
use crate::{
    debian::{Archive, Package},
    Error, HTTP,
};
use debianize::names::php_package_name;
use janitor_types::identifiers::CodebaseName;
use serde::{de::IgnoredAny, Deserialize};
use std::collections::HashMap;

/// Most packages to ask for in one request.
const PAGE_SIZE: u32 = 100;

pub struct Packagist;

/// A page of the list with the most popular packages.
#[derive(Deserialize)]
struct Page {
    packages: Vec<PopularPackage>,
}

#[derive(Deserialize)]
struct PopularPackage {
    name: String,
    downloads: i64,
}

#[derive(Deserialize)]
struct Response {
    package: Details,
}

#[derive(Deserialize)]
struct Details {
    repository: String,
    dependents: u64,
    versions: HashMap<String, IgnoredAny>,
    /// The package to use instead, or true.
    abandoned: Option<IgnoredAny>,
}

impl Details {
    fn latest_version(&self) -> Result<Option<String>, Error> {
        if self.abandoned.is_some() {
            return Ok(None);
        }
        newest_stable(self.versions.keys().map(String::as_str))
    }
}

async fn details(name: &str) -> Result<Option<Details>, Error> {
    let url = format!("https://packagist.org/packages/{name}.json");
    let response: Option<Response> = fetch::json(&url).await?;
    Ok(response.map(|response| response.package))
}

/// Fetch the names and downloads of the most popular packages.
async fn popular(limit: u32) -> Result<Vec<PopularPackage>, Error> {
    let mut ret = Vec::new();
    for page in 1..=limit.div_ceil(PAGE_SIZE) {
        let url =
            format!("https://packagist.org/explore/popular.json?per_page={PAGE_SIZE}&page={page}");
        let response = HTTP.get(url).send().await?.error_for_status()?;
        let page: Page = response.json().await?;
        if page.packages.is_empty() {
            break;
        }
        ret.extend(page.packages);
    }
    ret.truncate(limit as usize);
    Ok(ret)
}

impl Registry for Packagist {
    const REGISTRY: common::Registry = common::Registry::Packagist;

    fn codebase(&self, project: &str) -> Result<CodebaseName, Error> {
        CodebaseName::new(php_package_name(project))
            .map_err(|e| Error::parse("Packagist package name", e))
    }

    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error> {
        let name = php_package_name(project);
        let short_name = name.trim_start_matches("php-");
        Ok(own_package(archive, &name, &[&name]).or_else(|| {
            archive
                .source_of(short_name)
                .filter(|package| package.source == short_name)
        }))
    }

    fn is_provided(&self, archive: &Archive, project: &str) -> bool {
        is_in_debian(archive, &php_package_name(project))
    }

    async fn popular(&self, limit: u32) -> Result<Vec<Project>, Error> {
        let packages = popular(limit).await?.into_iter().zip(1..);
        Ok(packages
            .map(|(package, rank)| Project {
                name: package.name,
                rank,
                downloads: package.downloads,
                ..Default::default()
            })
            .collect())
    }

    async fn latest(&self, projects: Vec<Project>) -> Result<Vec<Project>, Error> {
        let fetch = |name: String| async move { details(&name).await };
        fetch::fetch_all("Packagist", projects, fetch)
            .await?
            .into_iter()
            .map(|(project, details)| {
                Ok(Project {
                    version: details.latest_version()?,
                    reverse_dependencies: Some(details.dependents),
                    repository: Some(details.repository).filter(|url| !url.is_empty()),
                    ..project
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debian::tests::package;

    #[test]
    fn test_debian_package() {
        let archive = Archive::new([
            package("php-psr-log", "3.0.2-2", "php-psr-log"),
            package("php-monolog", "3.14.0-1", "php-monolog"),
            package("composer", "2.11.4-2", "composer"),
            package("symfony", "7.4.27+dfsg-1", "php-symfony-console"),
        ]);
        let packagist = Packagist;
        let source = |name| {
            let package = packagist.debian_package(&archive, name).unwrap();
            package.map(|p| p.source.as_str())
        };
        assert_eq!(Some("php-psr-log"), source("psr/log"));
        assert_eq!(Some("php-monolog"), source("monolog/monolog"));
        assert_eq!(Some("composer"), source("composer/composer"));
        assert_eq!(None, source("symfony/console"));
        assert!(packagist.is_provided(&archive, "symfony/console"));
    }

    #[test]
    fn test_latest_version() {
        let latest = |abandoned: serde_json::Value| {
            let response: Response = serde_json::from_value(serde_json::json!({
                "package": {
                    "repository": "https://github.com/php-fig/log",
                    "dependents": 3,
                    "versions": {"dev-master": {}, "3.0.2": {}, "v3.0.10": {}, "4.0.0-RC1": {}},
                    "abandoned": abandoned,
                },
            }))
            .unwrap();
            response.package.latest_version().unwrap()
        };
        assert_eq!(Some("3.0.10".to_string()), latest(serde_json::Value::Null));
        assert_eq!(None, latest("symfony/mailer".into()));
        assert_eq!(None, latest(true.into()));
    }
}
