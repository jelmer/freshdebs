//! Packages for GNU Octave.

use super::{common, from_index, Project, Registry};
use crate::{
    debian::{Archive, Package},
    Error,
};
use debianize::names::octave_package_name;
use janitor_types::identifiers::CodebaseName;
use std::collections::{BTreeMap, HashMap};
use upstream_ontologist::providers::octave::{load_octave_index, OctavePackage};

pub struct Octave {
    packages: BTreeMap<String, OctavePackage>,
    /// Number of packages that depend on each package.
    reverse_dependencies: HashMap<String, u64>,
}

impl Octave {
    /// Load the package index.
    pub async fn load() -> Result<Self, Error> {
        Ok(Self::new(load_octave_index().await?))
    }

    fn new(packages: BTreeMap<String, OctavePackage>) -> Self {
        let mut reverse_dependencies = HashMap::new();
        let releases = packages.values().filter_map(|p| p.latest_release());
        for dependency in releases.flat_map(|release| release.dependencies()) {
            *reverse_dependencies
                .entry(dependency.to_string())
                .or_insert(0) += 1;
        }
        Self {
            packages,
            reverse_dependencies,
        }
    }

    fn count(&self, project: &str) -> u64 {
        self.reverse_dependencies.get(project).copied().unwrap_or(0)
    }
}

impl Registry for Octave {
    const REGISTRY: common::Registry = common::Registry::Octave;

    fn codebase(&self, project: &str) -> Result<CodebaseName, Error> {
        CodebaseName::new(octave_package_name(project))
            .map_err(|e| Error::parse("Octave package name", e))
    }

    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error> {
        Ok(archive.source_of(&octave_package_name(project)))
    }

    /// Nobody counts downloads, so the most popular are those that others need.
    async fn popular(&self, limit: u32) -> Result<Vec<Project>, Error> {
        let mut packages: Vec<_> = self.packages.iter().collect();
        packages.sort_by_key(|(name, _)| (std::cmp::Reverse(self.count(name)), *name));
        let packages = packages.into_iter().take(limit as usize).zip(1..);
        Ok(packages
            .map(|((name, _), rank)| Project {
                name: name.clone(),
                rank,
                reverse_dependencies: Some(self.count(name)),
                ..Default::default()
            })
            .collect())
    }

    async fn latest(&self, projects: Vec<Project>) -> Result<Vec<Project>, Error> {
        Ok(from_index("the Octave index", projects, |name| {
            let package = self.packages.get(name)?;
            let version = package.latest_release().map(|release| release.id.clone());
            Some((version, package.repository().map(str::to_string)))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_popular_and_latest() {
        let packages = serde_json::json!({
            "apa": {"links": [], "versions": [{"id": "dev"}]},
            "statistics": {
                "links": [
                    {"label": "news", "url": null},
                    {"label": "repository", "url": "https://github.com/gnu-octave/statistics/"},
                ],
                "versions": [
                    {"id": "dev", "depends": ["other"]},
                    {"id": "2.1.5", "depends": ["octave (>= 11.1.0)", "datatypes (>= 1.5.0)"]},
                    {"id": "2.1.4", "depends": ["octave", "io"]},
                ],
            },
            "datatypes": {"links": [], "versions": [{"id": "1.5.0", "depends": ["octave"]}]},
        });
        let octave = Octave::new(serde_json::from_value(packages).unwrap());
        let project = |name: &str, rank, reverse_dependencies, version: Option<&str>| Project {
            name: name.to_string(),
            rank,
            version: version.map(str::to_string),
            reverse_dependencies: Some(reverse_dependencies),
            ..Default::default()
        };
        let ranked = octave.popular(10).await.unwrap();
        assert_eq!(
            vec![
                project("datatypes", 1, 1, None),
                project("apa", 2, 0, None),
                project("statistics", 3, 0, None),
            ],
            ranked
        );
        assert_eq!(1, octave.popular(1).await.unwrap().len());
        assert_eq!(
            vec![
                project("datatypes", 1, 1, Some("1.5.0")),
                project("apa", 2, 0, None),
                Project {
                    repository: Some("https://github.com/gnu-octave/statistics/".to_string()),
                    ..project("statistics", 3, 0, Some("2.1.5"))
                },
            ],
            octave.latest(ranked).await.unwrap()
        );
        assert_eq!(
            "octave-foo-bar",
            octave.codebase("foo_Bar").unwrap().as_str()
        );
    }
}
