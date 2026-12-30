//! Projects that aren't on a registry or that aren't popular there. These are source
//! packages in Debian, and the git repositories of projects that are listed by hand.
//! For the latter, the name is the URL without the scheme.

use super::{common, fetch::fetch_all, from_index, newest_stable, Project, Registry};
use crate::{
    debian::{Archive, Package},
    extra, packaging, repository, Error,
};
use debversion::{upstream::upstream_release, Version};
use janitor_types::identifiers::CodebaseName;
use std::collections::{BTreeMap, BTreeSet};

/// What the watch file of a package says.
#[derive(Debug, Clone, sqlx::FromRow)]
struct Watch {
    source: String,
    /// Newest version upstream, as it would be in Debian.
    upstream_version: String,
    is_outdated: bool,
    /// Number of computers that report having it, if any do.
    installations: Option<i64>,
}

/// A package without a working watch file.
#[derive(Debug, Clone, sqlx::FromRow)]
struct Unwatched {
    source: String,
    version: Version,
    url: String,
    installations: Option<i64>,
}

pub struct Other {
    watches: BTreeMap<String, Watch>,
    /// Packages without a working watch file, of which we know the upstream repository.
    unwatched: BTreeMap<String, Unwatched>,
}

/// The version, unless it is a pre-release. Snapshots are fine, since those are
/// only for packages that follow the repository already.
fn stable_version(version: &str) -> Option<String> {
    let is_prerelease = version.split_once('~').is_some_and(|(_, suffix)| {
        let kind = suffix.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        [
            "a", "alpha", "b", "beta", "c", "dev", "pre", "preview", "rc",
        ]
        .contains(&kind.to_lowercase().as_str())
    });
    // Some watch files are wrong and give e.g. the name of a tag. This also ends up in
    // the command that the worker runs.
    let is_version = version.starts_with(|c: char| c.is_ascii_digit())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-' | '~'));
    (is_version && !is_prerelease).then(|| version.to_string())
}

fn is_repository(project: &str) -> bool {
    project.contains('/')
}

fn source_name(project: &str) -> String {
    match project.rsplit_once('/') {
        Some((_, name)) => name.to_lowercase().replace('_', "-"),
        None => project.to_string(),
    }
}

/// The names of the tags in the output of "git ls-remote".
fn tag_names(refs: &str) -> impl Iterator<Item = &str> {
    refs.lines()
        .filter_map(|line| line.split_once("\trefs/tags/").map(|(_, tag)| tag))
}

/// The newest stable release, by the tags in the output of "git ls-remote".
fn latest_version(refs: &str) -> Result<Option<String>, Error> {
    newest_stable(tag_names(refs))
}

/// The same, for a package. Only tags that look like the one for the packaged version
/// count, since the others can be for something else in the same repository, or from
/// before upstream changed how it numbers releases.
fn newer_version(refs: &str, packaged: &Version) -> Result<Option<String>, Error> {
    let packaged = upstream_release(&packaged.upstream_version);
    let prefixes: BTreeSet<&str> = tag_names(refs)
        .filter_map(|tag| tag.strip_suffix(packaged))
        .filter(|prefix| !prefix.ends_with(|c: char| c.is_ascii_digit() || c == '.'))
        .collect();
    let versions = prefixes
        .iter()
        .flat_map(|&prefix| tag_names(refs).filter_map(move |tag| tag.strip_prefix(prefix)))
        .filter(|version| {
            version.starts_with(|c: char| c.is_ascii_digit())
                && is_date(version) == is_date(packaged)
        });
    newest_stable(versions)
}

/// Whether a version starts with a date, like 20001016.
fn is_date(version: &str) -> bool {
    version.chars().take_while(char::is_ascii_digit).count() >= 8
}

impl Other {
    /// Load the results of checking the watch files from UDD.
    pub async fn load() -> Result<Self, Error> {
        let udd = udd::connect_public_mirror().await?;
        let watches: Vec<Watch> = sqlx::query_as(
            "SELECT source, upstream_version, status = 'newer package available' AS is_outdated, \
             insts::bigint AS installations \
             FROM upstream LEFT JOIN popcon_src USING (source) \
             WHERE release = 'sid' AND component = 'main' \
             AND status IN ('newer package available', 'up to date') \
             AND upstream_version IS NOT NULL",
        )
        .fetch_all(&udd)
        .await?;
        let unwatched: Vec<Unwatched> = sqlx::query_as(
            "SELECT DISTINCT source, version, coalesce(value, homepage) AS url, \
             insts::bigint AS installations \
             FROM sources JOIN upstream USING (source, version, release) \
             LEFT JOIN upstream_metadata USING (source) LEFT JOIN popcon_src USING (source) \
             WHERE sources.distribution = 'debian' AND release = 'sid' \
             AND sources.component = 'main' AND coalesce(key, 'Repository') = 'Repository' \
             AND (status IS NULL OR status NOT IN ('newer package available', 'up to date')) \
             AND coalesce(value, homepage) IS NOT NULL",
        )
        .fetch_all(&udd)
        .await?;
        udd.close().await;
        Ok(Self::new(watches, unwatched))
    }

    /// Where to look for releases of a project, unless its watch file does that.
    fn repository(&self, project: &str) -> Option<String> {
        if is_repository(project) {
            return Some(Self::REGISTRY.project_url(project));
        }
        Some(self.unwatched.get(project)?.url.clone())
    }

    fn new(
        watches: impl IntoIterator<Item = Watch>,
        unwatched: impl IntoIterator<Item = Unwatched>,
    ) -> Self {
        let watches = watches.into_iter();
        Self {
            watches: watches.map(|w| (w.source.clone(), w)).collect(),
            unwatched: unwatched
                .into_iter()
                .filter_map(|package| {
                    let url = repository::normalize(&package.url).ok()?.to_string();
                    Some((package.source.clone(), Unwatched { url, ..package }))
                })
                .collect(),
        }
    }
}

impl Registry for Other {
    const REGISTRY: common::Registry = common::Registry::Other;

    /// Being in Debian is enough.
    const LIMIT: u32 = u32::MAX;

    const PREFERS_OTHERS: bool = true;

    fn codebase(&self, project: &str) -> Result<CodebaseName, Error> {
        CodebaseName::new(source_name(project)).map_err(|e| Error::parse("source package", e))
    }

    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error> {
        Ok(archive.source(&source_name(project)))
    }

    /// The projects listed by hand, and then all packages that are out of date or that
    /// may be, by the number of installations.
    async fn popular(&self, limit: u32) -> Result<Vec<Project>, Error> {
        let mut projects = Vec::new();
        extra::add(Self::REGISTRY, &mut projects)?;
        let outdated = self.watches.values().filter(|watch| watch.is_outdated);
        let outdated = outdated.map(|watch| (&watch.source, watch.installations));
        let unwatched = self.unwatched.values();
        let unwatched = unwatched.map(|package| (&package.source, package.installations));
        let mut packages: Vec<_> = outdated.chain(unwatched).collect();
        packages.sort_by_key(|(_, installations)| std::cmp::Reverse(*installations));
        let ranks = projects.len() as u32 + 1..;
        projects.extend(
            packages
                .into_iter()
                .zip(ranks)
                .map(|((source, installations), rank)| Project {
                    name: source.clone(),
                    rank,
                    downloads: installations.unwrap_or(0),
                    ..Default::default()
                }),
        );
        projects.truncate(limit as usize);
        Ok(projects)
    }

    async fn latest(&self, projects: Vec<Project>) -> Result<Vec<Project>, Error> {
        let (with_repository, packages): (Vec<_>, Vec<_>) = projects
            .into_iter()
            .partition(|project| self.repository(&project.name).is_some());
        let latest = |name: String| async move {
            let url = self.repository(&name).unwrap_or_default();
            match packaging::remote_tags(&url).await? {
                Some(refs) => match self.unwatched.get(&name) {
                    Some(package) => newer_version(&refs, &package.version).map(Some),
                    None => latest_version(&refs).map(Some),
                },
                None => Ok(None),
            }
        };
        let found = fetch_all("git", with_repository, latest).await?;
        let mut projects: Vec<_> = found
            .into_iter()
            .map(|(project, version)| Project {
                version,
                repository: self.repository(&project.name),
                ..project
            })
            .collect();
        projects.extend(from_index("the list of watch files", packages, |name| {
            let watch = self.watches.get(name)?;
            Some((stable_version(&watch.upstream_version), None))
        }));
        Ok(projects)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_newer_version() {
        let newer = |tags: &[&str], packaged: &str| {
            let refs: String = tags
                .iter()
                .map(|t| format!("abc\trefs/tags/{t}\n"))
                .collect();
            newer_version(&refs, &packaged.parse().unwrap()).unwrap()
        };
        let version = |version: &str| Some(version.to_string());
        assert_eq!(
            version("1.1"),
            newer(&["v1.0", "v1.1", "v1.2-rc1"], "1.0-1")
        );
        assert_eq!(version("1.1"), newer(&["foo-1.0", "foo-1.1"], "1:1.0+ds-1"));
        assert_eq!(
            version("4.21"),
            newer(&["4.20", "4.21", "20001016"], "4.20-1")
        );
        assert_eq!(
            version("0.18"),
            newer(&["113.33", "v0.17", "v0.18"], "0.17-2")
        );
        // From a repository with several projects.
        assert_eq!(None, newer(&["v6.1", "v6.2"], "5.3-1"));
        assert_eq!(None, newer(&["v11.0", "v12.0"], "1.0-1"));
    }

    #[test]
    fn test_stable_version() {
        for version in ["1.0", "0.0~git20200911.65d8968", "2.0+ds", "1.0-2"] {
            assert_eq!(Some(version.to_string()), stable_version(version));
        }
        for version in [
            "1.4.0~rc1",
            "2.0~beta",
            "2.0~b3",
            "1.0;reboot",
            "refs/tags/v1.1",
            "",
        ] {
            assert_eq!(None, stable_version(version), "{version}");
        }
    }

    #[test]
    fn test_latest_version() {
        let refs = "1234\trefs/tags/13.4\n\
                    1234\trefs/tags/13.5\n\
                    1234\trefs/tags/14.0-beta1\n\
                    1234\trefs/tags/shared-20.0.1\n";
        assert_eq!(Some("13.5".to_string()), latest_version(refs).unwrap());
        assert_eq!(None, latest_version("").unwrap());
    }

    #[test]
    fn test_codebase() {
        let codebase = |name| Other::new([], []).codebase(name).unwrap().to_string();
        assert_eq!("inventree", codebase("github.com/inventree/InvenTree"));
        assert_eq!("ocl-icd", codebase("ocl-icd"));
    }

    #[tokio::test]
    async fn test_popular_and_latest() {
        let watch = |source: &str, is_outdated, installations| Watch {
            source: source.to_string(),
            upstream_version: "2.0".to_string(),
            is_outdated,
            installations,
        };
        let unwatched = |source: &str, url: &str| Unwatched {
            source: source.to_string(),
            version: "1.0-1".parse().unwrap(),
            url: url.to_string(),
            installations: Some(50),
        };
        let watches = [
            watch("unused", true, None),
            watch("current", false, Some(300)),
            watch("rare", true, Some(2)),
            watch("common", true, Some(200)),
        ];
        let unwatched = [
            unwatched("broken", "https://github.com/example/broken"),
            unwatched("elsewhere", "https://example.com/"),
        ];
        let other = Other::new(watches, unwatched);
        let projects = other.popular(100).await.unwrap();
        let names = |projects: &[Project]| -> Vec<String> {
            projects
                .iter()
                .map(|project| project.name.clone())
                .collect()
        };
        let is_listed = |project: &Project| is_repository(&project.name);
        let (listed, projects): (Vec<_>, Vec<_>) = projects.into_iter().partition(is_listed);
        assert_eq!(["common", "broken", "rare", "unused"], *names(&projects));
        assert_eq!(1, listed[0].rank);
        assert_eq!(listed.len() as u32 + 1, projects[0].rank);
        assert_eq!(
            Some("https://github.com/example/broken"),
            other.repository("broken").as_deref()
        );
        let projects = projects.into_iter().filter(|p| p.name != "broken");
        let latest = other.latest(projects.collect()).await.unwrap();
        assert_eq!(Some("2.0"), latest[0].version.as_deref());
    }
}
