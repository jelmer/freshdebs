//! R packages in the current release of Bioconductor.

use super::{common, from_index, Project, Registry};
use crate::{
    debian::{Archive, Package},
    Error,
};
use debianize::names::r_package_name;
use janitor_types::identifiers::CodebaseName;
use std::collections::HashMap;
use upstream_ontologist::providers::bioconductor::{
    load_bioconductor_download_scores, load_bioconductor_index, BioconductorPackage,
};

pub struct Bioconductor(HashMap<String, BioconductorPackage>);

impl Bioconductor {
    /// Load the package index.
    pub async fn load() -> Result<Self, Error> {
        Ok(Self::new(load_bioconductor_index().await?))
    }

    fn new(index: Vec<BioconductorPackage>) -> Self {
        Self(index.into_iter().map(|p| (p.name.clone(), p)).collect())
    }

    /// The most popular packages, given the average number of distinct IP addresses
    /// that download each package monthly.
    fn rank(&self, scores: &HashMap<String, u64>, limit: u32) -> Vec<Project> {
        let score = |name: &str| scores.get(name).copied().unwrap_or(0) as i64;
        let mut packages: Vec<_> = self.0.values().collect();
        packages.sort_by_key(|package| (-score(&package.name), &package.name));
        packages
            .into_iter()
            .take(limit as usize)
            .zip(1..)
            .map(|(package, rank)| Project {
                name: package.name.clone(),
                rank,
                downloads: score(&package.name),
                reverse_dependencies: Some(package.reverse_dependencies.len() as u64),
                ..Default::default()
            })
            .collect()
    }
}

fn package_name(project: &str) -> String {
    r_package_name(Some("Bioconductor"), project)
}

impl Registry for Bioconductor {
    const REGISTRY: common::Registry = common::Registry::Bioconductor;

    fn codebase(&self, project: &str) -> Result<CodebaseName, Error> {
        CodebaseName::new(package_name(project))
            .map_err(|e| Error::parse("Bioconductor package name", e))
    }

    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error> {
        Ok(archive.source_of(&package_name(project)))
    }

    async fn popular(&self, limit: u32) -> Result<Vec<Project>, Error> {
        Ok(self.rank(&load_bioconductor_download_scores().await?, limit))
    }

    async fn latest(&self, projects: Vec<Project>) -> Result<Vec<Project>, Error> {
        Ok(from_index("Bioconductor", projects, |name| {
            let package = self.0.get(name)?;
            let repository = package.release_branch_url();
            let version = repository.as_ref().and_then(|_| package.version.clone());
            Some((version, repository))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use upstream_ontologist::providers::bioconductor::parse_bioconductor_index;

    const INDEX: &str = "Package: Foo\nVersion: 1.2.0\n\
        git_url: https://git.bioconductor.org/packages/Foo\n\
        git_branch: RELEASE_3_24\ndependsOnMe: a, b,\n        c\nimportsMe: d\n\n\
        Package: Bar\nVersion: 1.3.1\n\
        git_url: https://git.bioconductor.org/packages/Bar\ngit_branch: devel\n";

    #[tokio::test]
    async fn test_rank_and_latest() {
        let registry = Bioconductor::new(parse_bioconductor_index(INDEX).unwrap());
        let scores = [("Bar", 10), ("Foo", 20), ("Gone", 30)];
        let scores = scores.map(|(name, score)| (name.to_string(), score)).into();
        let project = |name: &str, rank, downloads, reverse_dependencies| Project {
            name: name.to_string(),
            rank,
            downloads,
            reverse_dependencies: Some(reverse_dependencies),
            ..Default::default()
        };
        let foo = project("Foo", 1, 20, 4);
        let bar = project("Bar", 2, 10, 0);
        let ranked = registry.rank(&scores, 5);
        assert_eq!(vec![foo.clone(), bar.clone()], ranked);
        assert_eq!(1, registry.rank(&scores, 1).len());
        let repository = "https://git.bioconductor.org/packages/Foo,branch=RELEASE_3_24";
        assert_eq!(
            vec![
                Project {
                    version: Some("1.2.0".to_string()),
                    repository: Some(repository.to_string()),
                    ..foo
                },
                bar,
            ],
            registry.latest(ranked).await.unwrap()
        );
        assert_eq!("r-bioc-foo", registry.codebase("Foo").unwrap().as_str());
    }
}
