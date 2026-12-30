//! Haskell packages on Hackage.

use super::{
    common, is_in_debian,
    metadata::{fetch_all, find_repository},
    own_package, Project, Registry,
};
use crate::{
    debian::{Archive, Package},
    Error, HTTP,
};
use debianize::names::{haskell_library_package_name, haskell_source_package_name};
use janitor_types::identifiers::CodebaseName;
use select::{document::Document, predicate::Name};
use std::collections::HashMap;
use upstream_ontologist::providers::haskell::{
    load_hackage_downloads, load_hackage_versions, remote_hackage_data,
};

pub struct Hackage;

/// Load the number of packages that directly depend on each package. Those without
/// any are left out.
async fn load_reverse_dependencies() -> Result<HashMap<String, u64>, Error> {
    // TODO(jelmer): Use JSON once Hackage supports that for this page.
    let response = HTTP
        .get("https://hackage.haskell.org/packages/reverse")
        .send()
        .await?;
    parse_reverse_dependencies(&response.error_for_status()?.text().await?)
}

fn parse_reverse_dependencies(page: &str) -> Result<HashMap<String, u64>, Error> {
    let invalid = |reason: &str| Error::parse("Hackage reverse dependencies", reason);
    let document = Document::from(page);
    let packages = document
        .find(Name("tr"))
        // The first row has the names of the columns.
        .filter(|row| row.find(Name("td")).next().is_some())
        .map(|row| {
            let cells: Vec<String> = row.find(Name("td")).map(|cell| cell.text()).collect();
            let [name, _total, direct] = cells.as_slice() else {
                return Err(invalid(&row.text()));
            };
            // This has a link after the number.
            let direct = direct.split_whitespace().next();
            let direct = direct.and_then(|direct| direct.parse().ok());
            let direct = direct.ok_or_else(|| invalid(&row.text()))?;
            Ok((name.trim().to_string(), direct))
        })
        .collect::<Result<HashMap<_, _>, _>>()?;
    if packages.is_empty() {
        return Err(invalid("no packages"));
    }
    Ok(packages)
}

impl Registry for Hackage {
    const REGISTRY: common::Registry = common::Registry::Hackage;
    // TODO(jelmer): debianize has no support for Haskell yet.
    const CAN_DEBIANIZE: bool = false;

    fn codebase(&self, project: &str) -> Result<CodebaseName, Error> {
        CodebaseName::new(haskell_source_package_name(project))
            .map_err(|e| Error::parse("Hackage package name", e))
    }

    fn debian_package<'a>(
        &self,
        archive: &'a Archive,
        project: &str,
    ) -> Result<Option<&'a Package>, Error> {
        let source = haskell_source_package_name(project);
        let short_name = project.to_lowercase();
        Ok(own_package(
            archive,
            &haskell_library_package_name(project),
            &[&source, &short_name],
        ))
    }

    fn is_provided(&self, archive: &Archive, project: &str) -> bool {
        is_in_debian(archive, &haskell_library_package_name(project))
    }

    async fn popular(&self, limit: u32) -> Result<Vec<Project>, Error> {
        let downloads = async { Ok(load_hackage_downloads().await?) };
        let (packages, reverse_dependencies) =
            futures::try_join!(downloads, load_reverse_dependencies())?;
        let packages = packages.into_iter().take(limit as usize).zip(1..);
        Ok(packages
            .map(|(package, rank)| Project {
                rank,
                downloads: package.downloads as i64,
                // Those without any are left out there.
                reverse_dependencies: reverse_dependencies.get(&package.name).copied().or(Some(0)),
                name: package.name,
                ..Default::default()
            })
            .collect())
    }

    async fn latest(&self, projects: Vec<Project>) -> Result<Vec<Project>, Error> {
        let fetch = |name: String| async move {
            futures::try_join!(load_hackage_versions(&name), remote_hackage_data(&name))
        };
        let packages = fetch_all("Hackage", projects, fetch).await?;
        Ok(packages
            .into_iter()
            .map(|(project, (versions, metadata))| Project {
                version: versions.into_iter().next(),
                repository: find_repository(&metadata),
                ..project
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debian::tests::package;

    #[test]
    fn test_parse_reverse_dependencies() {
        let page = "<table><tr><th>Package name</th><th>Total</th><th>Direct</th></tr>\
            <tr><td><a href=\"/package/aeson\">aeson</a></td>\
            <td>9298 (<a href=\"/package/aeson/reverse/verbose\">view</a>)</td>\
            <td>3094 (<a href=\"/package/aeson/reverse\">view</a>)</td></tr></table>";
        assert_eq!(
            HashMap::from([("aeson".to_string(), 3094)]),
            parse_reverse_dependencies(page).unwrap()
        );
        assert!(parse_reverse_dependencies("<p>Error</p>").is_err());
        assert!(parse_reverse_dependencies("<tr><td>aeson</td></tr>").is_err());
    }

    #[test]
    fn test_debian_package() {
        let archive = Archive::new([
            package("haskell-aeson", "2.2.5.1-1", "libghc-aeson-dev"),
            package("ghc", "9.10.3-1", "libghc-text-dev, ghc"),
            package("pandoc", "3.1-1", "pandoc"),
        ]);
        let hackage = Hackage;
        let source = |name| {
            let package = hackage.debian_package(&archive, name).unwrap();
            package.map(|p| p.source.as_str())
        };
        assert_eq!(Some("haskell-aeson"), source("aeson"));
        assert_eq!(Some("pandoc"), source("pandoc"));
        assert_eq!(None, source("text"));
        assert!(hackage.is_provided(&archive, "text"));
        assert_eq!(
            "haskell-quickcheck",
            hackage.codebase("QuickCheck").unwrap().as_str()
        );
    }
}
