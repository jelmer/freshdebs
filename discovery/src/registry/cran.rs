//! R packages on CRAN.

use super::{common, from_index, Project, Registry};
use crate::{
    debian::{Archive, Package},
    Error,
};
use debianize::names::r_package_name;
use janitor_types::identifiers::CodebaseName;
use std::cmp::Reverse;
use std::collections::HashMap;
use upstream_ontologist::providers::cran::{load_cran_index, CranPackage};

pub struct Cran {
    packages: Vec<CranPackage>,
    /// Number of packages that depend on each package.
    reverse_dependencies: HashMap<String, u64>,
}

/// Whether a package is free software that works on Linux.
fn is_suitable(package: &CranPackage) -> bool {
    package.license_is_foss != Some(false)
        && package.license_restricts_use != Some(true)
        && package.os_type.as_deref() != Some("windows")
}

impl Cran {
    /// Load the package index.
    pub async fn load() -> Result<Self, Error> {
        Ok(Self::new(load_cran_index().await?))
    }

    fn new(packages: Vec<CranPackage>) -> Self {
        let mut reverse_dependencies = HashMap::new();
        for dependency in packages.iter().flat_map(|package| &package.dependencies) {
            *reverse_dependencies.entry(dependency.clone()).or_insert(0) += 1;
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

impl Registry for Cran {
    const REGISTRY: common::Registry = common::Registry::Cran;

    fn codebase(&self, project: &str) -> Result<CodebaseName, Error> {
        CodebaseName::new(r_package_name(Some("CRAN"), project))
            .map_err(|e| Error::parse("CRAN package name", e))
    }

    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error> {
        Ok(archive.source_of(&r_package_name(Some("CRAN"), project)))
    }

    /// CRAN doesn't count downloads, so the most popular are those that others need.
    async fn popular(&self, limit: u32) -> Result<Vec<Project>, Error> {
        let mut packages: Vec<_> = self.packages.iter().filter(|p| is_suitable(p)).collect();
        packages.sort_by_key(|package| (Reverse(self.count(&package.name)), &package.name));
        let packages = packages.into_iter().take(limit as usize).zip(1..);
        Ok(packages
            .map(|(package, rank)| Project {
                name: package.name.clone(),
                rank,
                reverse_dependencies: Some(self.count(&package.name)),
                ..Default::default()
            })
            .collect())
    }

    async fn latest(&self, projects: Vec<Project>) -> Result<Vec<Project>, Error> {
        let packages: HashMap<&str, &CranPackage> =
            self.packages.iter().map(|p| (p.name.as_str(), p)).collect();
        Ok(from_index("CRAN", projects, |name| {
            let version = packages.get(name)?.version.clone();
            // This has what was released.
            let repository = format!("https://github.com/cran/{name}");
            Some((Some(version), Some(repository)))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use upstream_ontologist::providers::cran::parse_cran_index;

    const INDEX: &str = "Package: bar\nVersion: 1.0\nImports: Foo\n\n\
        Package: Foo\nVersion: 1.2-3\nDepends: R (>= 4.1), nonfree\n\n\
        Package: baz\nVersion: 2.0\nImports: Foo (>= 1.0), bar, nonfree\n\n\
        Package: nonfree\nVersion: 1.0\nLicense_is_FOSS: no\n\n\
        Package: restricted\nVersion: 1.0\nLicense_restricts_use: yes\n\n\
        Package: win\nVersion: 1.0\nOS_type: windows\n";

    #[tokio::test]
    async fn test_popular_and_latest() {
        let cran = Cran::new(parse_cran_index(INDEX).unwrap());
        let project = |name: &str, rank, reverse_dependencies| Project {
            name: name.to_string(),
            rank,
            reverse_dependencies: Some(reverse_dependencies),
            ..Default::default()
        };
        let mut projects = cran.popular(2).await.unwrap();
        assert_eq!(vec![project("Foo", 1, 2), project("bar", 2, 1)], projects);

        projects.push(project("gone", 3, 0));
        let latest = |project: Project, version: &str| Project {
            version: Some(version.to_string()),
            repository: Some(format!("https://github.com/cran/{}", project.name)),
            ..project
        };
        assert_eq!(
            vec![
                latest(project("Foo", 1, 2), "1.2-3"),
                latest(project("bar", 2, 1), "1.0")
            ],
            cran.latest(projects).await.unwrap()
        );
        assert_eq!("r-cran-foo", cran.codebase("Foo").unwrap().as_str());
    }
}
