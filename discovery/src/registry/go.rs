//! Go modules.

use super::{common, fetch, is_in_debian, own_package, stable_version, Project, Registry};
use crate::{
    debian::{Archive, Package},
    Error, HTTP,
};
use debianize::names::{go_base_name, go_module_root};
use gomod_parser::GoMod;
use janitor_types::identifiers::CodebaseName;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

/// The import paths of the Go packages in Debian. They aren't in UDD.
const IMPORT_PATHS_URL: &str =
    "https://api.ftp-master.debian.org/binary/by_metadata/Go-Import-Path";

/// The most popular projects that are written in Go. GitHub has no more than 1000
/// search results.
const STARRED_URL: &str = "https://api.github.com/search/repositories\
    ?q=language:go+archived:false&sort=stars&order=desc&per_page=100";
const STARRED_PAGES: u32 = 10;

/// Hosts where a repository is always `<host>/<owner>/<repository>`.
const FORGES: &[&str] = &["bitbucket.org", "codeberg.org", "github.com"];

#[derive(Default)]
pub struct Go {
    /// Source packages in any Debian release for each import path.
    import_paths: OnceLock<HashMap<String, BTreeSet<String>>>,
}

/// A binary package with the import paths of the modules in it.
#[derive(Deserialize)]
struct ImportPaths {
    source: String,
    #[serde(rename = "metadata_value")]
    paths: String,
}

impl ImportPaths {
    /// Fetch those of all packages in Debian.
    async fn load() -> Result<Vec<Self>, Error> {
        let response = HTTP.get(IMPORT_PATHS_URL).send().await?;
        let packages: Vec<Self> = response.error_for_status()?.json().await?;
        // Otherwise everything would look like it is missing from Debian.
        if packages.is_empty() {
            return Err(Error::parse("import paths", "no Go packages in Debian"));
        }
        Ok(packages)
    }

    fn paths(&self) -> impl Iterator<Item = &str> {
        let paths = self.paths.split([',', ' ', '\n']);
        paths.filter(|path| !path.is_empty())
    }
}

fn sources_by_import_path(packages: Vec<ImportPaths>) -> HashMap<String, BTreeSet<String>> {
    let mut ret: HashMap<String, BTreeSet<String>> = HashMap::new();
    for package in packages {
        for path in package.paths() {
            let sources = ret.entry(path.to_lowercase()).or_default();
            sources.insert(package.source.clone());
        }
    }
    ret
}

impl Go {
    /// The newest package that has a module. Paths on forges are case insensitive.
    fn with_import_path<'a>(&self, archive: &'a Archive, path: &str) -> Option<&'a Package> {
        let sources = self.import_paths.get()?.get(&path.to_lowercase())?;
        sources
            .iter()
            .filter_map(|source| archive.source(source))
            .max_by(|a, b| a.version.cmp(&b.version))
    }
}

/// Part of an import path in the form that names of packages have.
fn debian_name(part: &str) -> String {
    part.to_lowercase().replace('_', "-")
}

/// Name that the source package has in Debian.
fn source_name(module: &str) -> String {
    format!("golang-{}", go_base_name(go_module_root(module)))
}

/// Name of the package with the library.
fn library_name(module: &str) -> String {
    format!("{}-dev", source_name(module))
}

/// Whether a module is in a subdirectory of the repository of another one, and
/// has its own versions.
fn is_nested(module: &str) -> bool {
    let mut parts = go_module_root(module).split('/');
    parts.next().is_some_and(|host| FORGES.contains(&host)) && parts.count() > 2
}

/// Path of a module on the proxy, where uppercase letters have an exclamation mark
/// before them.
fn escape(module: &str) -> String {
    let escape = |c: char| {
        let mark = c.is_ascii_uppercase().then_some('!');
        mark.into_iter().chain([c.to_ascii_lowercase()])
    };
    module.chars().flat_map(escape).collect()
}

/// What the proxy says about a version of a module.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ModuleVersion {
    version: String,
    /// When it was committed, in RFC 3339 format.
    time: Option<String>,
    origin: Option<Origin>,
}

/// Where the proxy got a module from.
#[derive(Deserialize)]
struct Origin {
    #[serde(rename = "URL")]
    url: Option<String>,
    /// Directory of the module in the repository, unless it is at the top.
    #[serde(rename = "Subdir")]
    subdirectory: Option<String>,
}

/// Fill in what the proxy says about a project.
fn with_version(project: Project, latest: &ModuleVersion) -> Project {
    Project {
        version: stable_version(&latest.version),
        released: latest
            .time
            .as_deref()
            .and_then(|time| time.get(..10))
            .map(|date| date.replace('-', "")),
        repository: latest.origin.as_ref().and_then(|origin| origin.url.clone()),
        ..project
    }
}

async fn latest_version(module: &str) -> Result<Option<ModuleVersion>, Error> {
    let url = format!("https://proxy.golang.org/{}/@latest", escape(module));
    fetch::json(&url).await
}

/// A page of search results.
#[derive(Deserialize)]
struct SearchResults {
    items: Vec<Repository>,
}

#[derive(Deserialize)]
struct Repository {
    full_name: String,
}

/// Names of the most popular repositories with Go projects.
async fn starred() -> Result<Vec<String>, Error> {
    let mut ret = Vec::new();
    for page in 1..=STARRED_PAGES {
        let url = format!("{STARRED_URL}&page={page}");
        let response = HTTP.get(url).send().await?.error_for_status()?;
        let results: SearchResults = response.json().await?;
        ret.extend(results.items.into_iter().map(|item| item.full_name));
    }
    Ok(ret)
}

/// Modules that a project uses itself, so not those that its dependencies need.
fn requirements(go_mod: &str) -> Result<HashSet<String>, Error> {
    let go_mod: GoMod = go_mod.parse().map_err(|e| Error::parse("go.mod", e))?;
    let direct = go_mod.require.into_iter().filter(|r| !r.indirect);
    Ok(direct.map(|r| r.module.module_path).collect())
}

/// The modules in the go.mod of a repository; none if it doesn't have one at the top.
async fn fetch_requirements(repository: &str) -> Result<HashSet<String>, Error> {
    let url = format!("https://raw.githubusercontent.com/{repository}/HEAD/go.mod");
    match fetch::get(&url).await? {
        Some(response) => requirements(&response.text().await?),
        None => Ok(HashSet::new()),
    }
}

/// Rank modules by the number of projects that use them.
fn rank(requirements: impl IntoIterator<Item = HashSet<String>>, limit: u32) -> Vec<Project> {
    let mut counts: HashMap<String, u64> = HashMap::new();
    for module in requirements.into_iter().flatten() {
        *counts.entry(module).or_insert(0) += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by(|(a, m), (b, n)| n.cmp(m).then(a.cmp(b)));
    counts
        .into_iter()
        .take(limit as usize)
        .zip(1..)
        .map(|((name, count), rank)| Project {
            name,
            rank,
            reverse_dependencies: Some(count),
            ..Default::default()
        })
        .collect()
}

/// The major version in the name of a module.
fn major_version(module: &str) -> u32 {
    let suffix = &module[go_module_root(module).len()..];
    suffix.trim_start_matches("/v").parse().unwrap_or(1)
}

/// Path of the module at the top of a repository, given one in a subdirectory.
fn top_module<'a>(module: &'a str, subdirectory: &str) -> Option<&'a str> {
    // The directory can have the major version too.
    [module, go_module_root(module)]
        .into_iter()
        .find_map(|path| path.strip_suffix(subdirectory)?.strip_suffix('/'))
}

/// Modules that could be at the top of the repositories of others, and aren't
/// among the projects themselves. A single package has all modules in a repository.
fn missing_top_modules(projects: &[(Project, Option<Origin>)]) -> Vec<Project> {
    let known: HashSet<&str> = projects.iter().map(|(p, _)| p.name.as_str()).collect();
    let mut ret: BTreeMap<String, Project> = BTreeMap::new();
    for (project, origin) in projects {
        let subdirectory = origin.as_ref().and_then(|o| o.subdirectory.as_deref());
        let Some(top) = subdirectory.and_then(|d| top_module(&project.name, d)) else {
            continue;
        };
        let major = major_version(&project.name);
        // The one at the top doesn't need to have the same major version.
        let names = [
            Some(top.to_string()),
            (major > 1).then(|| format!("{top}/v{major}")),
        ];
        for name in names.into_iter().flatten() {
            if known.contains(name.as_str()) {
                continue;
            }
            let entry = ret.entry(name.clone()).or_insert_with(|| Project {
                name,
                rank: project.rank,
                ..Default::default()
            });
            entry.rank = entry.rank.min(project.rank);
            entry.reverse_dependencies =
                entry.reverse_dependencies.max(project.reverse_dependencies);
        }
    }
    ret.into_values().collect()
}

/// Find the projects that are in the package of another one from their repository.
fn mark_covered(projects: &mut [Project], nested: &HashSet<String>) {
    let repository = |project: &Project| {
        let url = project.repository.as_deref()?;
        Some(url.strip_prefix("https://")?.to_lowercase())
    };
    let module = |project: &Project| go_module_root(&project.name).to_lowercase();
    let modules: HashSet<String> = projects.iter().map(module).collect();
    for project in projects {
        // Others at the top are for older versions, like those on gopkg.in.
        let is_alias = repository(project)
            .is_some_and(|path| path != module(project) && modules.contains(&path));
        project.covered = is_alias || nested.contains(&project.name) || is_nested(&project.name);
    }
}

/// Only keep the latest major version of each module, in the place of the most
/// popular one. Each of them is a separate module, but they are all made from the
/// same repository.
fn latest_major_versions(projects: Vec<Project>) -> Vec<Project> {
    let mut positions = HashMap::new();
    let mut ret: Vec<Project> = Vec::new();
    for project in projects {
        let root = go_module_root(&project.name).to_string();
        let position = *positions.entry(root).or_insert(ret.len());
        match ret.get_mut(position) {
            None => ret.push(project),
            Some(other)
                if project.version.is_some()
                    && major_version(&project.name) > major_version(&other.name) =>
            {
                let rank = other.rank;
                *other = Project { rank, ..project };
            }
            Some(_) => {}
        }
    }
    ret
}

impl Registry for Go {
    const REGISTRY: common::Registry = common::Registry::Go;
    const MAJOR_VERSIONS_ARE_PROJECTS: bool = true;

    fn codebase(&self, project: &str) -> Result<CodebaseName, Error> {
        CodebaseName::new(source_name(project)).map_err(|e| Error::parse("Go module name", e))
    }

    fn debianize_options(&self, archive: &Archive, project: &str) -> Vec<String> {
        // Repositories can also have e.g. the Java version.
        let mut options = vec!["--buildsystem".to_string(), "golang".to_string()];
        // A program can have the name of something else in Debian.
        let mut parts = go_module_root(project).rsplit('/').map(debian_name);
        if let (Some(name), Some(owner)) = (parts.next(), parts.next()) {
            if is_in_debian(archive, &name) {
                options.extend(["--program-package".to_string(), format!("{owner}-{name}")]);
            }
        }
        options
    }

    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error> {
        let source = source_name(project);
        if is_nested(project) {
            return Ok(own_package(archive, &library_name(project), &[&source]));
        }
        let by_name = archive.source_of(&library_name(project));
        let root = go_module_root(project);
        // Debian can have a package for each major version.
        let package = if root == project {
            // Programs can have the module too, so prefer the one with its name.
            by_name.or_else(|| self.with_import_path(archive, project))
        } else {
            self.with_import_path(archive, project)
                .or_else(|| self.with_import_path(archive, root))
                .or(by_name)
        };
        Ok(package.or_else(|| archive.source(&source)))
    }

    fn is_provided(&self, archive: &Archive, project: &str) -> bool {
        is_in_debian(archive, &library_name(project))
    }

    /// Nobody counts downloads, so this goes by what popular projects use.
    async fn popular(&self, limit: u32) -> Result<Vec<Project>, Error> {
        let repositories = starred().await?;
        let projects = repositories.into_iter().map(|name| Project {
            name,
            ..Default::default()
        });
        let fetch = |name: String| async move { fetch_requirements(&name).await.map(Some) };
        let requirements = fetch::fetch_all("GitHub", projects.collect(), fetch).await?;
        Ok(rank(requirements.into_iter().map(|(_, r)| r), limit))
    }

    async fn names_in_debian(&self, _archive: &Archive) -> Result<Vec<String>, Error> {
        let packages = ImportPaths::load().await?;
        let paths: BTreeSet<&str> = packages.iter().flat_map(ImportPaths::paths).collect();
        Ok(paths.into_iter().map(str::to_string).collect())
    }

    async fn latest(&self, projects: Vec<Project>) -> Result<Vec<Project>, Error> {
        let packages = ImportPaths::load().await?;
        self.import_paths
            .get_or_init(|| sources_by_import_path(packages));

        let latest = |module: String| async move { latest_version(&module).await };
        let projects = fetch::fetch_all("the Go proxy", projects, latest).await?;
        let mut projects: Vec<_> = projects
            .into_iter()
            .map(|(project, latest)| (with_version(project, &latest), latest.origin))
            .collect();
        let missing = missing_top_modules(&projects);
        let missing = fetch::fetch_all("the Go proxy", missing, latest).await?;
        projects.extend(
            missing
                .into_iter()
                .map(|(project, latest)| (with_version(project, &latest), latest.origin)),
        );
        let nested = projects
            .iter()
            .filter(|(_, origin)| origin.as_ref().is_some_and(|o| o.subdirectory.is_some()))
            .map(|(project, _)| project.name.clone())
            .collect();
        let projects = projects.into_iter().map(|(project, _)| project).collect();
        let mut projects = latest_major_versions(projects);
        mark_covered(&mut projects, &nested);
        Ok(projects)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debian::tests::package;

    #[test]
    fn test_rank() {
        let kubernetes = "module k8s.io/kubernetes\n\ngo 1.26\n\nrequire (\n\
            \tgithub.com/spf13/cobra v1.10.2\n\tgolang.org/x/net v0.50.0\n)\n\n\
            require github.com/spf13/pflag v1.0.10 // indirect\n";
        let hugo = "module github.com/gohugoio/hugo\n\n\
            require github.com/spf13/cobra v1.9.1\n\
            require github.com/spf13/afero v1.15.0\n";
        let requirements = [kubernetes, hugo].map(|text| requirements(text).unwrap());
        let project = |name: &str, rank, count| Project {
            name: name.to_string(),
            rank,
            reverse_dependencies: Some(count),
            ..Default::default()
        };
        assert_eq!(
            vec![
                project("github.com/spf13/cobra", 1, 2),
                project("github.com/spf13/afero", 2, 1),
            ],
            rank(requirements, 2)
        );
    }

    #[test]
    fn test_debianize_options() {
        let archive = Archive::new([package("fabric", "3.2.3-2", "fabric")]);
        let options = |project| Go::default().debianize_options(&archive, project);
        assert_eq!(
            vec!["--buildsystem", "golang", "--program-package", "foo-fabric"],
            options("github.com/Foo/fabric/v2")
        );
        assert_eq!(
            vec!["--buildsystem", "golang"],
            options("github.com/ollama/ollama")
        );
    }

    #[test]
    fn test_debian_package() {
        let archive = Archive::new([
            package(
                "golang-testify",
                "1.11.1-1",
                "golang-github-stretchr-testify-dev",
            ),
            package("golang-go.uber-zap", "1.27.0-1", "golang-uber-zap-dev"),
            package(
                "consul",
                "1.8.7-1",
                "consul, golang-github-hashicorp-consul-api-dev",
            ),
        ]);
        let go = Go::default();
        let source = |name| {
            let package = go.debian_package(&archive, name).unwrap();
            package.map(|p| p.source.as_str())
        };
        assert_eq!(
            Some("golang-testify"),
            source("github.com/stretchr/testify")
        );
        assert_eq!(
            Some("golang-testify"),
            source("github.com/stretchr/testify/v2")
        );
        assert_eq!(Some("golang-go.uber-zap"), source("go.uber.org/zap"));
        assert_eq!(None, source("github.com/hashicorp/consul/api"));
        assert!(go.is_provided(&archive, "github.com/hashicorp/consul/api"));
        assert_eq!(
            "golang-github-go-chi-chi",
            go.codebase("github.com/go-chi/chi/v5").unwrap().as_str()
        );
    }

    #[test]
    fn test_import_paths() {
        let archive = Archive::new([
            package("golang-go.uber-mock", "0.5.0-1", "golang-go.uber-mock-dev"),
            package(
                "influxdb",
                "1.6.7-1",
                "influxdb, golang-github-influxdb-influxdb-dev",
            ),
            package(
                "golang-golang-x-tools",
                "0.4.0-1",
                "golang-golang-x-tools-dev",
            ),
            package("gopls", "0.24.0-1", "gopls"),
            package(
                "golang-lru",
                "0.5.4-1",
                "golang-github-hashicorp-golang-lru-dev",
            ),
            package(
                "golang-lru-v2",
                "2.0.7-1",
                "golang-github-hashicorp-golang-lru-v2-dev",
            ),
        ]);
        let packages = [
            ("golang-go.uber-mock", "go.uber.org/mock"),
            (
                "influxdb",
                "github.com/influxdb/influxdb, github.com/influxdata/influxdb",
            ),
            ("removed", "github.com/example/removed"),
            ("golang-golang-x-tools", "golang.org/x/tools"),
            ("gopls", "golang.org/x/tools"),
            ("golang-lru", "github.com/hashicorp/golang-lru"),
            ("golang-lru-v2", "github.com/hashicorp/golang-lru/v2"),
        ];
        let packages = packages.map(|(source, paths)| ImportPaths {
            source: source.to_string(),
            paths: paths.to_string(),
        });
        let go = Go::default();
        go.import_paths
            .get_or_init(|| sources_by_import_path(packages.into()));
        let source = |name| {
            let package = go.debian_package(&archive, name).unwrap();
            package.map(|p| p.source.as_str())
        };
        assert_eq!(Some("golang-go.uber-mock"), source("go.uber.org/mock"));
        assert_eq!(
            Some("influxdb"),
            source("github.com/InfluxData/influxdb/v2")
        );
        assert_eq!(None, source("github.com/example/removed"));
        assert_eq!(Some("golang-golang-x-tools"), source("golang.org/x/tools"));
        assert_eq!(
            Some("golang-lru"),
            source("github.com/hashicorp/golang-lru")
        );
        assert_eq!(
            Some("golang-lru-v2"),
            source("github.com/hashicorp/golang-lru/v2")
        );
    }

    #[test]
    fn test_escape() {
        assert_eq!(
            "github.com/!burnt!sushi/toml",
            escape("github.com/BurntSushi/toml")
        );
    }

    #[test]
    fn test_is_nested() {
        assert!(is_nested("github.com/aws/aws-sdk-go-v2/service/s3"));
        assert!(!is_nested("github.com/go-chi/chi/v5"));
        assert!(!is_nested("go.etcd.io/etcd/client/v3"));
    }

    #[test]
    fn test_top_module() {
        assert_eq!(
            Some("go.etcd.io/etcd"),
            top_module("go.etcd.io/etcd/api/v3", "api")
        );
        assert_eq!(
            Some("go.etcd.io/etcd"),
            top_module("go.etcd.io/etcd/client/v3", "client/v3")
        );
        assert_eq!(None, top_module("example.com/foo", "go"));
    }

    #[test]
    fn test_missing_top_modules() {
        let project = |name: &str, rank, subdirectory: Option<&str>| {
            let project = Project {
                name: name.to_string(),
                rank,
                reverse_dependencies: Some(100 - u64::from(rank)),
                ..Default::default()
            };
            let origin = Origin {
                url: None,
                subdirectory: subdirectory.map(str::to_string),
            };
            (project, Some(origin))
        };
        let missing = missing_top_modules(&[
            project("example.com/foo/api/v3", 1, Some("api")),
            project("example.com/foo/pkg/v3", 2, Some("pkg")),
            project("example.com/foo", 3, None),
            project("example.com/bar/baz", 4, Some("baz")),
        ]);
        let missing: Vec<_> = missing
            .iter()
            .map(|p| (p.name.as_str(), p.rank, p.reverse_dependencies))
            .collect();
        assert_eq!(
            vec![
                ("example.com/bar", 4, Some(96)),
                ("example.com/foo/v3", 1, Some(99))
            ],
            missing
        );
    }

    #[test]
    fn test_mark_covered() {
        let project = |name: &str, repository: &str| Project {
            name: name.to_string(),
            repository: Some(repository.to_string()),
            ..Default::default()
        };
        let mut projects = [
            project(
                "github.com/Example/foo/v2",
                "https://github.com/example/foo",
            ),
            project("gopkg.in/foo.v1", "https://github.com/example/foo"),
            project("example.com/bar", "https://github.com/example/bar"),
            project("example.com/bar/api", "https://github.com/example/bar"),
            project("github.com/example/baz/x", "https://github.com/example/baz"),
        ];
        mark_covered(
            &mut projects,
            &HashSet::from(["example.com/bar/api".to_string()]),
        );
        assert_eq!(
            vec![false, true, false, true, true],
            projects.iter().map(|p| p.covered).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_latest_major_versions() {
        let project = |name: &str, rank, version: Option<&str>| Project {
            name: name.to_string(),
            rank,
            version: version.map(str::to_string),
            ..Default::default()
        };
        assert_eq!(
            vec![
                project("example.com/foo/v5", 1, Some("5.1.0")),
                project("example.com/bar", 2, Some("1.0.0")),
            ],
            latest_major_versions(vec![
                project("example.com/foo", 1, Some("1.5.5")),
                project("example.com/bar", 2, Some("1.0.0")),
                project("example.com/foo/v5", 3, Some("5.1.0")),
                project("example.com/foo/v4", 4, Some("4.1.2")),
                project("example.com/bar/v2", 5, None),
            ])
        );
    }
}
