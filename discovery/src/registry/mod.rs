//! Package registries. Everything specific to one of them is in its module.

pub mod bioconductor;
pub mod cpan;
pub mod cran;
pub mod crates_io;
mod fetch;
pub mod go;
pub mod hackage;
mod metadata;
pub mod npm;
pub mod octave;
pub mod other;
pub mod packagist;
pub mod pypi;
pub mod rubygems;

pub use bioconductor::Bioconductor;
pub use cpan::Cpan;
pub use cran::Cran;
pub use crates_io::CratesIo;
pub use go::Go;
pub use hackage::Hackage;
pub use npm::Npm;
pub use octave::Octave;
pub use other::Other;
pub use packagist::Packagist;
pub use pypi::PyPI;
pub use rubygems::RubyGems;

use crate::{
    debian::{Archive, Package},
    Error,
};
use debversion::Version;
use freshdebs_common::registry as common;
use janitor_types::identifiers::CodebaseName;
use std::future::Future;
use std::str::FromStr;

/// A project on a package registry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Project {
    pub name: String,
    /// Position by popularity, starting at 1.
    pub rank: u32,
    /// Downloads in whatever period the registry counts; 0 if it doesn't.
    pub downloads: i64,
    /// Latest stable version, if there is one.
    pub version: Option<String>,
    /// Repository URL as claimed by the project.
    pub repository: Option<String>,
    /// Whether it comes with the language or in another package.
    pub bundled: bool,
    /// Whether the package for another project from the same repository has it too.
    pub covered: bool,
    /// When the latest version was released, as YYYYMMDD, if known.
    pub released: Option<String>,
    /// Number of projects that depend on it, if known.
    pub reverse_dependencies: Option<u64>,
}

pub trait Registry {
    const REGISTRY: common::Registry;

    /// Number of projects to consider for packaging.
    const LIMIT: u32 = 1000;

    /// Whether debianize can create packages for its projects.
    const CAN_DEBIANIZE: bool = true;

    /// Whether other major versions are other projects. Packages are then updated
    /// to the version of the project, rather than to the newest one upstream.
    const MAJOR_VERSIONS_ARE_PROJECTS: bool = false;

    /// Whether to leave packages in Debian to the other registries, if one of them
    /// has the project.
    const PREFERS_OTHERS: bool = false;

    /// Name of the janitor codebase for a project that isn't in Debian.
    fn codebase(&self, project: &str) -> Result<CodebaseName, Error>;

    /// Extra options for debianize to create a package for a project.
    fn debianize_options(&self, _archive: &Archive, _project: &str) -> Vec<String> {
        Vec::new()
    }

    /// The package in Debian for a project, if there is one.
    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error>;

    /// Whether another package in Debian comes with a copy of a project, and
    /// provides its name.
    fn is_provided(&self, _archive: &Archive, _project: &str) -> bool {
        false
    }

    /// Fetch the most popular projects, without what changes with each release.
    fn popular(&self, limit: u32) -> impl Future<Output = Result<Vec<Project>, Error>>;

    /// Names of projects that Debian has packages for, besides those that Repology
    /// knows by their name on the registry.
    fn names_in_debian(
        &self,
        _archive: &Archive,
    ) -> impl Future<Output = Result<Vec<String>, Error>> {
        std::future::ready(Ok(Vec::new()))
    }

    /// Look up the latest versions of projects. Leaves out those that are gone.
    fn latest(&self, projects: Vec<Project>) -> impl Future<Output = Result<Vec<Project>, Error>>;

    /// Number of projects that depend on a project; None if the registry
    /// doesn't say.
    fn reverse_dependencies(
        &self,
        project: &Project,
    ) -> impl Future<Output = Result<Option<u64>, Error>> {
        std::future::ready(Ok(project.reverse_dependencies))
    }
}

/// The version without the v that some projects have in their tags, unless it is
/// a pre-release. Go adds +incompatible to major versions that aren't in the name
/// of the module.
fn stable_version(version: &str) -> Option<String> {
    let version = version.strip_prefix('v').unwrap_or(version);
    let version = version.strip_suffix("+incompatible").unwrap_or(version);
    let is_stable = version.starts_with(|c: char| c.is_ascii_digit())
        && version.chars().all(|c| c.is_ascii_digit() || c == '.');
    is_stable.then(|| version.to_string())
}

/// Fill in the versions and repositories of projects from the index of a registry.
fn from_index(
    registry: &str,
    projects: Vec<Project>,
    find: impl Fn(&str) -> Option<(Option<String>, Option<String>)>,
) -> Vec<Project> {
    let mut ret = Vec::new();
    for project in projects {
        let Some((version, repository)) = find(&project.name) else {
            log::warn!("{} is no longer on {registry}", project.name);
            continue;
        };
        ret.push(Project {
            version,
            repository,
            ..project
        });
    }
    ret
}

/// The newest of the versions, leaving out pre-releases.
fn newest_stable<'a>(versions: impl IntoIterator<Item = &'a str>) -> Result<Option<String>, Error> {
    let versions = versions.into_iter().filter_map(stable_version);
    let versions = versions
        .map(|version| Ok((Version::from_str(&version)?, version)))
        .collect::<Result<Vec<_>, debversion::ParseError>>()
        .map_err(|e| Error::parse("version", e))?;
    let newest = versions.into_iter().max_by(|(a, _), (b, _)| a.cmp(b));
    Ok(newest.map(|(_, version)| version))
}

/// The source package that is named after a project, given the name of the binary
/// package.
///
/// Other source packages hold several projects, so that their version says
/// nothing about this one.
fn own_package<'a>(archive: &'a Archive, binary: &str, sources: &[&str]) -> Option<&'a Package> {
    let candidates = sources.iter().filter_map(|source| archive.source(source));
    archive
        .source_of(binary)
        .filter(|package| sources.contains(&package.source.as_str()))
        .or_else(|| candidates.into_iter().next())
}

/// Whether Debian has a binary package with this name, or one that provides it.
fn is_in_debian(archive: &Archive, binary: &str) -> bool {
    archive.is_provided(binary) || archive.source_of(binary).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stable_version() {
        assert_eq!(Some("8.2.2".to_string()), stable_version("v8.2.2"));
        assert_eq!(
            Some("28.5.2".to_string()),
            stable_version("v28.5.2+incompatible")
        );
        assert_eq!(None, stable_version("v0.0.0-20180830031419-95f893ade6f2"));
        assert_eq!(None, stable_version("8.1.2-rc.1"));
        assert_eq!(None, stable_version("8.0.0.rc1"));
        assert_eq!(None, stable_version("dev-main"));
        assert_eq!(None, stable_version(""));
    }

    #[test]
    fn test_newest_stable() {
        let newest = |versions: &[&str]| newest_stable(versions.iter().copied()).unwrap();
        assert_eq!(
            Some("3.10.0".to_string()),
            newest(&["dev-main", "v4.0.0-beta1", "3.9.0", "v3.10.0", "2.0"])
        );
        assert_eq!(None, newest(&["dev-main"]));
    }
}
