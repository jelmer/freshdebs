//! Python projects on PyPI.

use super::{
    common,
    metadata::{fetch_all, find_repository},
    Project, Registry,
};
use crate::{
    debian::{Archive, Package},
    Error, HTTP,
};
use debianize::{
    names::{python_binary_package_name, python_source_package_name},
    pydist::PyDist,
};
use janitor_types::identifiers::CodebaseName;
use pep440_rs::Version;
use pep508_rs::PackageName;
use serde::Deserialize;
use std::path::Path;
use std::str::FromStr;
use upstream_ontologist::providers::python::remote_pypi_metadata;

/// PyPI has no API for this, so use the monthly dump of its download statistics.
const TOP_PACKAGES: &str = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json";

pub struct PyPI {
    pydist: PyDist,
}

#[derive(Deserialize)]
struct Top {
    rows: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    project: String,
    download_count: i64,
}

fn package_name(name: &str) -> Result<PackageName, Error> {
    PackageName::from_str(name).map_err(|e| Error::parse("PyPI project name", e))
}

impl PyPI {
    /// Load the mapping from projects to packages that dh-python ships.
    pub fn load(pydist: &Path) -> Result<Self, Error> {
        Ok(Self {
            pydist: PyDist::load(pydist)?,
        })
    }
}

impl Registry for PyPI {
    const REGISTRY: common::Registry = common::Registry::PyPI;
    const LIMIT: u32 = 5000;

    fn codebase(&self, project: &str) -> Result<CodebaseName, Error> {
        let name = package_name(project)?;
        CodebaseName::new(python_source_package_name(name.as_ref()))
            .map_err(|e| Error::parse("PyPI project name", e))
    }

    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error> {
        let name = package_name(project)?;
        let mapped = self.pydist.package(name.as_ref());
        Ok(mapped
            .and_then(|package| archive.source_of(package))
            .or_else(|| archive.source_of(&python_binary_package_name(name.as_ref())))
            .or_else(|| archive.source(&python_source_package_name(name.as_ref()))))
    }

    // TODO(jelmer): PyPI has no API for the reverse dependencies. They could come
    // from the requires_dist of the most popular projects, or from deps.dev.
    async fn popular(&self, limit: u32) -> Result<Vec<Project>, Error> {
        let response = HTTP.get(TOP_PACKAGES).send().await?.error_for_status()?;
        let top: Top = response.json().await?;
        let rows = top.rows.into_iter().take(limit as usize).zip(1..);
        Ok(rows
            .map(|(row, rank)| Project {
                name: row.project,
                rank,
                downloads: row.download_count,
                ..Default::default()
            })
            .collect())
    }

    async fn latest(&self, projects: Vec<Project>) -> Result<Vec<Project>, Error> {
        let fetch = |project: String| async move { remote_pypi_metadata(&project).await };
        fetch_all("PyPI", projects, fetch)
            .await?
            .into_iter()
            .map(|(project, metadata)| {
                let version = metadata.version();
                Ok(Project {
                    version: version.and_then(|v| stable_version(&project.name, v)),
                    repository: find_repository(&metadata),
                    ..project
                })
            })
            .collect()
    }
}

/// The version of a project, unless it is a pre-release.
///
/// PyPI only gives a pre-release as the latest version if there is nothing else. Some old
/// releases have something that isn't a version at all.
fn stable_version(project: &str, version: &str) -> Option<String> {
    let parsed = Version::from_str(version)
        .inspect_err(|e| log::warn!("{project}: ignoring version {version:?}: {e}"))
        .ok()?;
    (!parsed.any_prerelease()).then(|| version.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debian::tests::package;

    #[test]
    fn test_stable_version() {
        let stable = |version| stable_version("foo", version);
        assert_eq!(Some("1.2.post1".to_string()), stable("1.2.post1"));
        for version in ["1.0a1", "1.0rc1", "1.0.dev3", "unknown", "Version 3"] {
            assert_eq!(None, stable(version));
        }
    }

    #[test]
    fn test_codebase() {
        let pypi = PyPI {
            pydist: PyDist::default(),
        };
        let codebase = |name| pypi.codebase(name).unwrap().into_string();
        assert_eq!("python-foo-bar", codebase("Foo._bar"));
        assert_eq!("python-magic", codebase("python-magic"));
    }

    #[test]
    fn test_debian_package() {
        let archive = Archive::new([
            package("pyyaml", "6.0.3-1", "python3-yaml"),
            package("python-dateutil", "2.9.0-1", "python3-dateutil"),
        ]);
        let pypi = PyPI {
            pydist: "pyyaml python3-yaml\ngone python3-gone\n".parse().unwrap(),
        };
        let source = |name| {
            let package = pypi.debian_package(&archive, name).unwrap();
            package.map(|p| p.source.as_str())
        };
        assert_eq!(Some("pyyaml"), source("PyYAML"));
        assert_eq!(Some("python-dateutil"), source("python-dateutil"));
        assert_eq!(None, source("foo"));
        // In the mapping, but no longer in the archive.
        assert_eq!(None, source("gone"));
    }
}
