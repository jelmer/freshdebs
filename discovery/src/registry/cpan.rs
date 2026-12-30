//! Perl distributions on CPAN.

use super::{
    common, fetch,
    metadata::{fetch_all, find_repository},
    Project, Registry,
};
use crate::{
    debian::{Archive, Package},
    Error,
};
use debianize::names::perl_package_name;
use janitor_types::identifiers::CodebaseName;
use serde::Deserialize;
use std::collections::HashSet;
use tokio::process::Command;
use upstream_ontologist::{
    providers::perl::{load_cpan_data, CpanRelease},
    UpstreamMetadata,
};

/// Prints the names of the modules that come with perl.
const LIST_CORE_MODULES: &str = r#"print "$_\n" for Module::CoreList->find_modules(qr/./, $])"#;

/// Elasticsearch behind MetaCPAN, which can sort distributions by how many others
/// depend on them, directly or indirectly.
const SEARCH_URL: &str = "https://fastapi.metacpan.org/v1/distribution/_search\
    ?sort=river.total:desc&_source=name,river";

#[derive(Deserialize)]
struct SearchResults {
    hits: Hits,
}

#[derive(Deserialize)]
struct Hits {
    hits: Vec<Hit>,
}

#[derive(Deserialize)]
struct Hit {
    #[serde(rename = "_source")]
    distribution: Distribution,
}

#[derive(Deserialize)]
struct Distribution {
    name: String,
    river: Option<River>,
}

#[derive(Deserialize)]
struct River {
    /// Number of distributions that depend on it directly.
    immediate: u64,
}

impl SearchResults {
    fn into_projects(self) -> Vec<Project> {
        let distributions = self.hits.hits.into_iter().map(|hit| hit.distribution);
        distributions
            .zip(1..)
            .map(|(distribution, rank)| Project {
                name: distribution.name,
                rank,
                reverse_dependencies: distribution.river.map(|river| river.immediate),
                ..Default::default()
            })
            .collect()
    }
}

pub struct Cpan {
    core_modules: HashSet<String>,
}

impl Cpan {
    /// Load the list of modules that come with the installed version of perl.
    pub async fn load() -> Result<Self, Error> {
        let output = Command::new("perl")
            .args(["-MModule::CoreList", "-e", LIST_CORE_MODULES])
            .output()
            .await?;
        if !output.status.success() {
            let message = String::from_utf8_lossy(&output.stderr);
            return Err(Error::parse("list of core modules", message));
        }
        Ok(Self::new(String::from_utf8_lossy(&output.stdout).lines()))
    }

    fn new<'a>(core_modules: impl Iterator<Item = &'a str>) -> Self {
        Self {
            core_modules: core_modules.map(str::to_string).collect(),
        }
    }

    fn with_release(&self, project: Project, release: CpanRelease) -> Project {
        let named_after = project.name.replace('-', "::");
        let bundled = [Some(&named_after), release.main_module.as_ref()]
            .into_iter()
            .flatten()
            .any(|module| self.core_modules.contains(module));
        let metadata = UpstreamMetadata::from(release);
        Project {
            version: metadata.version().and_then(stable_version),
            repository: find_repository(&metadata),
            bundled,
            ..project
        }
    }
}

/// Development releases have an underscore in the version.
fn stable_version(version: &str) -> Option<String> {
    let version = version.strip_prefix('v').unwrap_or(version);
    (!version.contains(['_', '-'])).then(|| version.to_string())
}

impl Registry for Cpan {
    const REGISTRY: common::Registry = common::Registry::Cpan;

    fn codebase(&self, project: &str) -> Result<CodebaseName, Error> {
        CodebaseName::new(perl_package_name(project))
            .map_err(|e| Error::parse("CPAN distribution name", e))
    }

    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error> {
        // TODO(jelmer): This misses packages with another name and homepage, such
        // as perltidy. Look for the package that has the main module instead.
        let homepage = ["release", "dist"].iter().find_map(|kind| {
            archive.with_homepage(&format!("https://metacpan.org/{kind}/{project}"))
        });
        if homepage.is_some() {
            return Ok(homepage);
        }
        // Some already have a name like that upstream, such as libwww-perl.
        Ok([perl_package_name(project), project.to_lowercase()]
            .iter()
            .filter(|name| name.starts_with("lib") && name.ends_with("-perl"))
            .find_map(|name| archive.source_of(name)))
    }

    /// There are no download statistics, so go by what depends on them.
    async fn popular(&self, limit: u32) -> Result<Vec<Project>, Error> {
        let url = format!("{SEARCH_URL}&size={limit}");
        let results: Option<SearchResults> = fetch::json(&url).await?;
        Ok(results.map_or_else(Vec::new, SearchResults::into_projects))
    }

    async fn latest(&self, projects: Vec<Project>) -> Result<Vec<Project>, Error> {
        let fetch = |name: String| async move { load_cpan_data(&name).await };
        let releases = fetch_all("CPAN", projects, fetch).await?;
        Ok(releases
            .into_iter()
            .map(|(project, release)| self.with_release(project, release))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debian::tests::package;

    #[test]
    fn test_into_projects() {
        let results: SearchResults = serde_json::from_value(serde_json::json!({
            "hits": {
                "total": 2,
                "hits": [
                    {"_source": {"name": "Moose", "river": {"immediate": 3, "total": 4}}},
                    {"_source": {"name": "Foo-Bar"}},
                ],
            },
        }))
        .unwrap();
        let project = |name: &str, rank, reverse_dependencies| Project {
            name: name.to_string(),
            rank,
            reverse_dependencies,
            ..Default::default()
        };
        assert_eq!(
            vec![project("Moose", 1, Some(3)), project("Foo-Bar", 2, None)],
            results.into_projects()
        );
    }

    #[test]
    fn test_stable_version() {
        assert_eq!(Some("0.32".to_string()), stable_version("0.32"));
        assert_eq!(Some("1.2.3".to_string()), stable_version("v1.2.3"));
        assert_eq!(None, stable_version("1.02_03"));
        assert_eq!(None, stable_version("1.02-TRIAL"));
    }

    #[test]
    fn test_debian_package() {
        let archive = Archive::new([
            package("libtry-tiny-perl", "0.32-1", "libtry-tiny-perl"),
            package("libwww-perl", "6.78-1", "libwww-perl"),
            package("json", "1.0-1", "json"),
            Package {
                homepage: Some("https://metacpan.org/release/Template-Toolkit".to_string()),
                ..package("libtemplate-perl", "3.106-1", "libtemplate-perl")
            },
        ]);
        let cpan = Cpan::new([].into_iter());
        let source = |name| {
            let package = cpan.debian_package(&archive, name).unwrap();
            package.map(|p| p.source.as_str())
        };
        assert_eq!(Some("libtry-tiny-perl"), source("Try-Tiny"));
        assert_eq!(Some("libwww-perl"), source("libwww-perl"));
        assert_eq!(Some("libtemplate-perl"), source("Template-Toolkit"));
        assert_eq!(None, source("JSON"));
    }

    #[test]
    fn test_codebase() {
        let cpan = Cpan::new([].into_iter());
        assert_eq!(
            "libfoo-bar-perl",
            cpan.codebase("Foo-Bar").unwrap().as_str()
        );
    }

    #[test]
    fn test_with_release() {
        let cpan = Cpan::new(["Pod::Man"].into_iter());
        let project = |distribution: &str, main_module: &str| {
            let release = serde_json::json!({
                "distribution": distribution,
                "name": format!("{distribution}-v6.1.0"),
                "main_module": main_module,
                "download_url": "https://cpan.metacpan.org/foo.tar.gz",
                "resources": {"repository": {"url": "https://github.com/example/foo.git"}},
            });
            let project = Project {
                name: distribution.to_string(),
                rank: 3,
                ..Default::default()
            };
            cpan.with_release(project, serde_json::from_value(release).unwrap())
        };
        assert_eq!(
            Project {
                name: "Foo-Bar".to_string(),
                rank: 3,
                version: Some("6.1.0".to_string()),
                repository: Some("https://github.com/example/foo.git".to_string()),
                ..Default::default()
            },
            project("Foo-Bar", "Foo::Bar")
        );
        assert!(project("podlators", "Pod::Man").bundled);
        assert!(project("Pod-Man", "Pod::Man::Other").bundled);
    }

    #[tokio::test]
    async fn test_core_modules() {
        let cpan = Cpan::load().await.unwrap();
        assert!(cpan.core_modules.contains("ExtUtils::MakeMaker"));
        assert!(!cpan.core_modules.contains("Moo"));
    }
}
