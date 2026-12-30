//! What to do with each project.

use crate::{
    debian::{Branch, Package},
    registry::Project,
    repository,
    value::Action,
    Error,
};
use std::collections::{HashMap, HashSet};
use url::Url;

/// Why there is nothing to do for a project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// Debian has the latest version.
    UpToDate,
    /// It comes with the language or in another package, and Debian has no
    /// separate package for it.
    Bundled,
    /// The package in Debian isn't maintained in git, or the repository is gone.
    NoPackagingBranch,
    NoStableVersion,
    /// Debian has no package, and debianize can't create it.
    UnsupportedLanguage,
    NoRepository,
    UnsupportedRepository,
    SharedRepository,
    /// Another project, which is more popular or on another registry, is in the same
    /// source package in Debian.
    SharedSource,
    Malicious,
    /// No other distribution has a package either.
    NotInDistributions,
    /// It is only on the list because Debian had a package.
    NotPopular,
}

impl SkipReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            SkipReason::UpToDate => "up-to-date",
            SkipReason::Bundled => "bundled",
            SkipReason::NoPackagingBranch => "no-packaging-branch",
            SkipReason::UnsupportedLanguage => "unsupported-language",
            SkipReason::NoStableVersion => "no-stable-version",
            SkipReason::NoRepository => "no-repository",
            SkipReason::UnsupportedRepository => "unsupported-repository",
            SkipReason::SharedRepository => "shared-repository",
            SkipReason::SharedSource => "shared-source",
            SkipReason::Malicious => "malicious",
            SkipReason::NotInDistributions => "not-in-distributions",
            SkipReason::NotPopular => "not-popular",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Create a package from the upstream repository.
    Debianize {
        repository: Url,
        version: String,
    },
    /// Update the package that is in Debian, starting from its packaging.
    NewUpstream {
        source: String,
        branch: Branch,
        in_debian: String,
        version: String,
    },
    Skip(SkipReason),
}

impl Plan {
    /// The upstream version to package and how.
    pub fn target(&self) -> Result<(Action, &str), SkipReason> {
        match self {
            Plan::Debianize { version, .. } => Ok((Action::Debianize, version)),
            Plan::NewUpstream { version, .. } => Ok((Action::NewUpstream, version)),
            Plan::Skip(reason) => Err(*reason),
        }
    }

    /// The janitor's campaign for this.
    pub fn campaign(&self) -> Option<&'static str> {
        match self {
            Plan::Debianize { .. } => Some("debianize"),
            Plan::NewUpstream { .. } => Some("fresh-releases"),
            Plan::Skip(_) => None,
        }
    }

    pub fn in_debian(&self) -> Option<&str> {
        match self {
            Plan::NewUpstream { in_debian, .. } => Some(in_debian),
            _ => None,
        }
    }
}

/// A project with what to do for it.
#[derive(Debug)]
pub struct Planned<'a> {
    pub project: Project,
    /// The package in Debian, if there is one.
    pub debian: Option<&'a Package>,
    pub plan: Plan,
}

/// Number of projects that live in each repository and need a package of their own.
pub fn count_repositories<'a>(
    projects: impl IntoIterator<Item = &'a Project>,
) -> HashMap<Url, usize> {
    let mut counts = HashMap::new();
    let projects = projects.into_iter().filter(|project| !project.covered);
    let urls = projects.filter_map(|p| p.repository.as_deref());
    // Why the others can't be used is reported when making a plan for them.
    for url in urls.filter_map(|url| repository::normalize(url).ok()) {
        *counts.entry(url).or_insert(0) += 1;
    }
    counts
}

/// Decide what to do with a project.
pub fn plan(
    project: &Project,
    debian: Option<&Package>,
    repositories: &HashMap<Url, usize>,
) -> Result<Plan, Error> {
    let Some(version) = project.version.clone() else {
        return Ok(Plan::Skip(SkipReason::NoStableVersion));
    };
    if let Some(package) = debian {
        // The version of a snapshot can be lower than that of an older release.
        let released = project.released.as_deref();
        let is_newer_snapshot = released.is_some_and(|date| package.is_snapshot_after(date));
        if is_newer_snapshot || !package.is_older_than(&version)? {
            return Ok(Plan::Skip(SkipReason::UpToDate));
        }
        return Ok(match package.branch()? {
            Some(branch) => Plan::NewUpstream {
                source: package.source.clone(),
                branch,
                in_debian: package.upstream_version().to_string(),
                version,
            },
            None => Plan::Skip(SkipReason::NoPackagingBranch),
        });
    }
    if project.bundled || project.covered {
        return Ok(Plan::Skip(SkipReason::Bundled));
    }
    let Some(repository) = project.repository.as_deref() else {
        return Ok(Plan::Skip(SkipReason::NoRepository));
    };
    // TODO(jelmer): Support repositories with more than one project. debianize
    // takes a repository, so it can't be told which of them to package.
    let is_shared = |url| repositories.get(&url).is_some_and(|n| *n > 1);
    if repository::normalize(repository).is_ok_and(is_shared) {
        return Ok(Plan::Skip(SkipReason::SharedRepository));
    }
    // This keeps uppercase letters, since they matter in the import paths of Go.
    Ok(match repository::clone_url(repository) {
        Ok(repository) => Plan::Debianize {
            repository,
            version,
        },
        Err(reason) => Plan::Skip(reason),
    })
}

/// Only keep the first update for each source package, since there can only be
/// one candidate for it.
pub fn skip_shared_sources(projects: &mut [Planned]) {
    let mut seen = HashSet::new();
    for planned in projects {
        if let Plan::NewUpstream { source, .. } = &planned.plan {
            if !seen.insert(source.clone()) {
                planned.plan = Plan::Skip(SkipReason::SharedSource);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debian::tests::package;

    fn project(repository: Option<&str>) -> Project {
        Project {
            name: "foo".to_string(),
            rank: 1,
            version: Some("1.0".to_string()),
            repository: repository.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn test_debianize() {
        let project = project(Some("https://github.com/Example/foo.git"));
        let repositories = count_repositories([&project]);
        assert_eq!(
            Plan::Debianize {
                repository: "https://github.com/Example/foo".parse().unwrap(),
                version: "1.0".to_string()
            },
            plan(&project, None, &repositories).unwrap()
        );
    }

    #[test]
    fn test_in_debian() {
        // The packaging says where upstream is, so it isn't needed here.
        let project = project(None);
        let plan = |package: &Package| plan(&project, Some(package), &HashMap::new()).unwrap();
        assert_eq!(
            Plan::NewUpstream {
                source: "python-foo".to_string(),
                branch: Branch {
                    url: "https://salsa.debian.org/debian/python-foo.git".to_string(),
                    subpath: None
                },
                in_debian: "0.9".to_string(),
                version: "1.0".to_string(),
            },
            plan(&package("python-foo", "0.9+dfsg-1", ""))
        );
        assert_eq!(
            Plan::Skip(SkipReason::UpToDate),
            plan(&package("python-foo", "1.0-1", ""))
        );
        assert_eq!(
            Plan::Skip(SkipReason::NoPackagingBranch),
            plan(&Package {
                vcs_url: None,
                ..package("python-foo", "0.9-1", "")
            })
        );
    }

    #[test]
    fn test_skip() {
        let plan = |project: &Project| plan(project, None, &HashMap::new()).unwrap();
        assert_eq!(Plan::Skip(SkipReason::NoRepository), plan(&project(None)));
        assert_eq!(
            Plan::Skip(SkipReason::NoStableVersion),
            plan(&Project {
                version: None,
                ..project(None)
            })
        );
    }

    #[test]
    fn test_shared_repository() {
        let projects = [
            project(Some("https://github.com/example/foo")),
            project(Some("https://github.com/Example/foo/")),
        ];
        assert_eq!(
            Plan::Skip(SkipReason::SharedRepository),
            plan(&projects[0], None, &count_repositories(&projects)).unwrap()
        );
    }

    #[test]
    fn test_skip_shared_sources() {
        let update = |source: &str| {
            let package = package(source, "0.9-1", "");
            let project = project(None);
            let plan = plan(&project, Some(&package), &HashMap::new()).unwrap();
            Planned {
                project,
                debian: None,
                plan,
            }
        };
        let mut plans = [update("foo"), update("foo"), update("bar")];
        skip_shared_sources(&mut plans);
        assert_eq!(
            [
                update("foo").plan,
                Plan::Skip(SkipReason::SharedSource),
                update("bar").plan
            ],
            plans.map(|planned| planned.plan)
        );
    }
}
