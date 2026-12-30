//! What is in Debian already, according to the Ultimate Debian Database.

use crate::{repository, Error};
use debian_control::{lossy::Relations, vcs::Vcs};
use debversion::{upstream::upstream_release, Version};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use url::Url;

pub(crate) const BRANCH_NAME: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// A source package in Debian.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Package {
    pub source: String,
    pub version: Version,
    pub bin: Option<String>,
    pub homepage: Option<String>,
    pub vcs_type: Option<String>,
    pub vcs_url: Option<String>,
}

/// Where a package is maintained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branch {
    /// Branch URL in the form that Breezy uses.
    pub url: String,
    pub subpath: Option<String>,
}

impl Package {
    /// The upstream release that is in Debian.
    pub fn upstream_version(&self) -> &str {
        upstream_release(&self.version.upstream_version)
    }

    /// Whether an upstream version is newer than the one in Debian.
    pub fn is_older_than(&self, upstream: &str) -> Result<bool, Error> {
        let parse = |v| Version::from_str(v).map_err(|e| Error::parse("version", e));
        Ok(parse(upstream_release(upstream))? > parse(self.upstream_version())?)
    }

    /// Whether this is a snapshot from after a date, given as YYYYMMDD.
    pub fn is_snapshot_after(&self, date: &str) -> bool {
        let version = &self.version.upstream_version;
        let snapshot = ["~git", "+git"]
            .into_iter()
            .find_map(|marker| version.split_once(marker))
            .and_then(|(_, rest)| rest.get(..8))
            .filter(|digits| digits.chars().all(|c| c.is_ascii_digit()));
        snapshot.is_some_and(|snapshot| snapshot > date)
    }

    /// The packaging branch, if it is in git.
    pub fn branch(&self) -> Result<Option<Branch>, Error> {
        let (Some("Git"), Some(url)) = (self.vcs_type.as_deref(), &self.vcs_url) else {
            return Ok(None);
        };
        let vcs = Vcs::from_field("Git", url).map_err(|e| Error::parse("Vcs-Git", e))?;
        Ok(vcs.to_branch_url().map(|url| Branch {
            url,
            subpath: vcs.subpath().map(str::to_string),
        }))
    }
}

/// Packages in unstable.
#[derive(Debug, Default)]
pub struct Archive {
    sources: BTreeMap<String, Package>,
    /// Source package for each binary package.
    binaries: HashMap<String, String>,
    /// Source package for each homepage.
    homepages: HashMap<String, String>,
    /// Source packages for each upstream repository.
    repositories: HashMap<Url, BTreeSet<String>>,
    /// Names that are only provided by binary packages.
    provided: HashSet<String>,
    /// Source packages with a watch file that doesn't work.
    broken_watches: HashSet<String>,
    /// Vulnerabilities that are fixed in each source package.
    fixed: HashMap<String, HashSet<String>>,
    /// Those that it doesn't have a fix for.
    open: HashMap<String, HashSet<String>>,
}

impl Archive {
    /// Load all packages from UDD.
    pub async fn load(udd: &sqlx::PgPool) -> Result<Self, Error> {
        let packages: Vec<Package> = sqlx::query_as(
            "SELECT source, version, bin, homepage, vcs_type, vcs_url FROM sources \
             WHERE distribution = 'debian' AND release = 'sid' \
             AND extra_source_only IS NOT TRUE",
        )
        .fetch_all(udd)
        .await?;
        // Otherwise everything would look like it is missing from Debian.
        if packages.is_empty() {
            return Err(Error::parse("UDD", "no packages in sid"));
        }
        let broken_watches: Vec<String> = sqlx::query_scalar(
            "SELECT source FROM upstream WHERE release = 'sid' AND (status IS NULL \
             OR status NOT IN ('newer package available', 'up to date'))",
        )
        .fetch_all(udd)
        .await?;
        // Unimportant ones are e.g. in code that isn't used.
        let issues: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT source, issue, status = 'resolved' FROM security_issues_releases \
             WHERE release = 'sid' AND (status = 'resolved' \
             OR status = 'open' AND urgency IS DISTINCT FROM 'unimportant')",
        )
        .fetch_all(udd)
        .await?;
        let provides: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT provides FROM packages \
             WHERE distribution = 'debian' AND release = 'sid' \
             AND architecture IN ('all', 'amd64') AND provides IS NOT NULL",
        )
        .fetch_all(udd)
        .await?;
        let repositories: Vec<(String, String)> = sqlx::query_as(
            "SELECT source, value FROM upstream_metadata \
             WHERE key IN ('Repository', 'Repository-Browse')",
        )
        .fetch_all(udd)
        .await?;
        let mut ret = Self::new(packages);
        ret.broken_watches = broken_watches.into_iter().collect();
        for (source, url) in &repositories {
            // This has packages that are only in other releases too.
            if ret.sources.contains_key(source) {
                ret.add_repository(source, url);
            }
        }
        let provides = provides
            .iter()
            .map(|provides| provides.parse())
            .collect::<Result<Vec<Relations>, _>>()
            .map_err(|e| Error::parse("Provides", e))?;
        let provided = provides.iter().flat_map(Relations::provided);
        ret.set_provided(provided.map(|provided| provided.name));
        for (source, issue, is_fixed) in issues {
            let issues = if is_fixed {
                &mut ret.fixed
            } else {
                &mut ret.open
            };
            issues.entry(source).or_default().insert(issue);
        }
        Ok(ret)
    }

    pub(crate) fn set_provided(&mut self, names: impl IntoIterator<Item = String>) {
        self.provided = names.into_iter().collect();
    }

    /// Record where a source package is developed upstream, if that is on a
    /// forge that we know.
    fn add_repository(&mut self, source: &str, url: &str) {
        if let Ok(url) = repository::normalize(url) {
            let sources = self.repositories.entry(url).or_default();
            sources.insert(source.to_string());
        }
    }

    /// The newest source package made from an upstream repository, which has to
    /// be normalized.
    pub fn with_repository(&self, repository: &Url) -> Option<&Package> {
        self.repositories
            .get(repository)?
            .iter()
            .filter_map(|source| self.source(source))
            .max_by(|a, b| a.version.cmp(&b.version))
    }

    /// Whether a source package is made from an upstream repository, which has to be
    /// normalized.
    pub fn is_upstream(&self, repository: &Url, source: &str) -> bool {
        self.repositories
            .get(repository)
            .is_some_and(|sources| sources.contains(source))
    }

    /// Names of all source packages.
    pub fn sources(&self) -> impl Iterator<Item = &str> {
        self.sources.keys().map(String::as_str)
    }

    /// Whether some binary package provides this name.
    pub fn is_provided(&self, name: &str) -> bool {
        self.provided.contains(name)
    }

    /// Whether a source package has a watch file that doesn't find any newer versions.
    pub fn has_broken_watch(&self, source: &str) -> bool {
        self.broken_watches.contains(source)
    }

    #[cfg(test)]
    pub(crate) fn set_broken_watch(&mut self, source: &str) {
        self.broken_watches.insert(source.to_string());
    }

    /// Whether Debian's version of a source package has a fix for a vulnerability.
    pub fn is_fixed(&self, source: &str, issue: &str) -> bool {
        self.fixed
            .get(source)
            .is_some_and(|issues| issues.contains(issue))
    }

    /// Source packages that have vulnerabilities in Debian's version.
    pub fn with_open_issues(&self) -> Vec<&str> {
        self.open.keys().map(String::as_str).collect()
    }

    /// Vulnerabilities in Debian's version of a source package.
    pub fn open_issues(&self, source: &str) -> impl Iterator<Item = &str> {
        let issues = self.open.get(source).into_iter().flatten();
        issues.map(String::as_str)
    }

    pub fn new(packages: impl IntoIterator<Item = Package>) -> Self {
        let mut ret = Self::default();
        for package in packages {
            let is_older = |other: &Package| package.version <= other.version;
            if ret.sources.get(&package.source).is_some_and(is_older) {
                continue;
            }
            for binary in package.bin.iter().flat_map(|bin| bin.split(',')) {
                ret.binaries
                    .insert(binary.trim().to_string(), package.source.clone());
            }
            if let Some(homepage) = &package.homepage {
                ret.homepages
                    .insert(homepage.clone(), package.source.clone());
            }
            ret.sources.insert(package.source.clone(), package);
        }
        let homepages: Vec<_> = ret
            .sources
            .values()
            .filter_map(|package| Some((package.source.clone(), package.homepage.clone()?)))
            .collect();
        for (source, homepage) in homepages {
            ret.add_repository(&source, &homepage);
        }
        ret
    }

    pub fn source(&self, name: &str) -> Option<&Package> {
        self.sources.get(name)
    }

    /// The source package that builds a binary package.
    pub fn source_of(&self, binary: &str) -> Option<&Package> {
        self.source(self.binaries.get(binary)?)
    }

    /// The source package with this homepage.
    pub fn with_homepage(&self, homepage: &str) -> Option<&Package> {
        self.source(self.homepages.get(homepage)?)
    }

    /// The newest of the source packages with this name, or with this name and
    /// a version, such as rust-foo-0.4.
    pub fn newest_source(&self, name: &str) -> Option<&Package> {
        let prefix = format!("{name}-");
        let is_version = |s: &str| s.chars().all(|c| c.is_ascii_digit() || c == '.');
        self.sources
            .range(prefix.clone()..)
            .take_while(|(source, _)| source.starts_with(&prefix))
            .filter(|(source, _)| is_version(&source[prefix.len()..]))
            .map(|(_, package)| package)
            .chain(self.source(name))
            .max_by(|a, b| a.version.cmp(&b.version))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn package(source: &str, version: &str, bin: &str) -> Package {
        Package {
            source: source.to_string(),
            version: version.parse().unwrap(),
            bin: Some(bin.to_string()),
            homepage: None,
            vcs_type: Some("Git".to_string()),
            vcs_url: Some(format!("https://salsa.debian.org/debian/{source}.git")),
        }
    }

    #[test]
    fn test_archive() {
        let archive = Archive::new([
            package("foo", "1.0-1", "foo, libfoo-dev"),
            package("foo", "0.9-1", "libfoo-old-dev"),
            package("foo-0.8", "0.8-1", ""),
            package("foo-bar", "3.0-1", ""),
            package("baz-0.4", "0.4-1", ""),
            package("baz-0.10", "0.10-1", ""),
        ]);
        let version = |p: Option<&Package>| p.map(|p| p.version.to_string());
        assert_eq!(
            Some("1.0-1".to_string()),
            version(archive.source_of("libfoo-dev"))
        );
        assert_eq!(None, version(archive.source_of("libfoo-old-dev")));
        assert_eq!(
            Some("1.0-1".to_string()),
            version(archive.newest_source("foo"))
        );
        assert_eq!(
            Some("0.10-1".to_string()),
            version(archive.newest_source("baz"))
        );
        assert_eq!(None, version(archive.newest_source("fo")));
    }

    #[test]
    fn test_with_repository() {
        let homepage = |url: &str| Some(url.to_string());
        let mut archive = Archive::new([
            Package {
                homepage: homepage("https://github.com/Foo/Exporter/"),
                ..package("phpunit-exporter", "8.0-1", "")
            },
            Package {
                homepage: homepage("https://example.com/"),
                ..package("bar-1", "1.0-1", "")
            },
            package("bar-2", "2.0-1", ""),
        ]);
        archive.add_repository("bar-1", "https://github.com/foo/bar.git");
        archive.add_repository("bar-2", "https://github.com/foo/bar");
        let source = |url| {
            let package = archive.with_repository(&repository::normalize(url).unwrap());
            package.map(|p| p.source.as_str())
        };
        assert_eq!(
            Some("phpunit-exporter"),
            source("https://github.com/foo/exporter")
        );
        assert_eq!(Some("bar-2"), source("https://github.com/foo/bar"));
        assert_eq!(None, source("https://github.com/foo/baz"));
    }

    #[test]
    fn test_is_older_than() {
        for (debian, upstream, expected) in [
            ("1.0-1", "1.0", false),
            ("1.0-1", "1.1", true),
            ("2:1.0-1", "1.1", true),
            ("1.0+dfsg1-1", "1.0", false),
            ("1.0~dfsg-1", "1.0", false),
            ("1.0.dfsg-1", "1.0.1", true),
            ("1.0+ds-1", "1.0.1", true),
            ("1.0~rc1-1", "1.0", true),
            ("2.0+really1.9-1", "2.0", true),
            ("2.1+dfsg+really+2.0-1", "2.0", false),
            ("1.0-1", "1.0+spec-1.1.0", false),
        ] {
            assert_eq!(
                expected,
                package("foo", debian, "").is_older_than(upstream).unwrap(),
                "{debian} and {upstream}"
            );
        }
    }

    #[test]
    fn test_is_snapshot_after() {
        let is_after = |version| package("foo", version, "").is_snapshot_after("20230508");
        assert!(is_after("0.0~git20261101.27ecf3e+ds-2"));
        assert!(is_after("1.0+git20230509-1"));
        assert!(!is_after("0.0~git20230508.27ecf3e-1"));
        assert!(!is_after("20261101-1"));
        assert!(!is_after("0.0~gitabcdefgh-1"));
    }

    #[test]
    fn test_branch() {
        let branch = |vcs_type: &str, url: &str| {
            Package {
                vcs_type: Some(vcs_type.to_string()),
                vcs_url: Some(url.to_string()),
                ..package("foo", "1.0-1", "")
            }
            .branch()
            .unwrap()
        };
        let url = "https://salsa.debian.org/debian/foo.git";
        assert_eq!(
            Some(Branch {
                url: url.to_string(),
                subpath: None
            }),
            branch("Git", url)
        );
        assert_eq!(
            Some(Branch {
                url: format!("{url},branch=debian%2Flatest"),
                subpath: Some("src/foo".to_string())
            }),
            branch("Git", &format!("{url} -b debian/latest [src/foo]"))
        );
        assert_eq!(None, branch("Svn", "svn://example.com/foo"));
    }
}
