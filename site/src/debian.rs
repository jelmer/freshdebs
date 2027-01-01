//! What Debian has, according to the Ultimate Debian Database.

use std::collections::BTreeMap;

use debian_control::lossy::{Provided, Relations};
use debversion::Version;
use sqlx::PgExecutor;
use udd::SecurityIssueReleaseStatus;

use crate::archive::Package;

/// Versions of packages by package name and role of the release, such as
/// "unstable" or "stable".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Versions(BTreeMap<String, BTreeMap<String, Version>>);

impl Versions {
    pub fn get(&self, package: &str, role: &str) -> Option<&Version> {
        self.0.get(package)?.get(role)
    }

    /// Whether there is a version of this package for any role.
    pub fn contains(&self, package: &str) -> bool {
        self.0.contains_key(package)
    }

    /// Whether Debian unstable has caught up with one of our packages.
    pub fn supersedes(&self, package: &Package) -> bool {
        self.get(&package.name, "unstable")
            .is_some_and(|version| *version > package.version)
    }
}

impl FromIterator<(String, String, Version)> for Versions {
    fn from_iter<T: IntoIterator<Item = (String, String, Version)>>(rows: T) -> Self {
        let mut versions = Self::default();
        for (package, role, version) in rows {
            versions.0.entry(package).or_default().insert(role, version);
        }
        versions
    }
}

/// Look up the newest versions in Debian of packages, by role of the release.
///
/// The names can be those of source and of binary packages. If there are both with
/// the same name, this has the newest version of either.
pub async fn debian_versions(
    executor: impl PgExecutor<'_>,
    names: &[&str],
    roles: &[&str],
) -> Result<Versions, sqlx::Error> {
    let rows: Vec<(String, String, Version)> = sqlx::query_as(
        "WITH versions AS ( \
             SELECT package, version, distribution, release FROM packages_summary \
             WHERE package = ANY($1) \
             UNION ALL \
             SELECT source, version, distribution, release FROM sources \
             WHERE source = ANY($1) \
         ) \
         SELECT package, role, max(version) \
         FROM versions JOIN releases USING (release) \
         WHERE versions.distribution = 'debian' AND role = ANY($2) \
         GROUP BY package, role",
    )
    .bind(names)
    .bind(roles)
    .fetch_all(executor)
    .await?;
    Ok(Versions::from_iter(rows))
}

/// A package that provides another name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    pub package: String,
    pub version: Version,
    /// Role of the release that has it, such as "unstable".
    pub role: String,
    /// What it provides.
    pub provided: Provided,
}

/// Packages by the names that they provide.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Providers(BTreeMap<String, Vec<Provider>>);

impl Providers {
    pub fn get<'a>(&'a self, name: &str, role: &'a str) -> impl Iterator<Item = &'a Provider> {
        let providers = self.0.get(name).into_iter().flatten();
        providers.filter(move |provider| provider.role == role)
    }
}

impl FromIterator<Provider> for Providers {
    fn from_iter<T: IntoIterator<Item = Provider>>(iter: T) -> Self {
        let mut providers = Self::default();
        for provider in iter {
            let name = provider.provided.name.clone();
            providers.0.entry(name).or_default().push(provider);
        }
        providers
    }
}

/// Look up which packages in Debian provide these names, by role of the release.
///
/// This only considers packages for amd64 and those for all architectures.
pub async fn debian_providers(
    executor: impl PgExecutor<'_>,
    names: &[&str],
    roles: &[&str],
) -> Result<Providers, sqlx::Error> {
    let rows: Vec<(String, Version, String, String)> = sqlx::query_as(
        "SELECT DISTINCT package, version, role, provides \
         FROM packages JOIN releases USING (release) \
         WHERE packages.distribution = 'debian' AND architecture IN ('all', 'amd64') \
         AND role = ANY($2) \
         AND string_to_array( \
             regexp_replace(provides, '\\s*\\([^)]*\\)', '', 'g'), ', ') && $1 \
         ORDER BY package, version",
    )
    .bind(names)
    .bind(roles)
    .fetch_all(executor)
    .await?;
    let mut ret = Vec::new();
    for (package, version, role, provides) in rows {
        let provides: Relations = provides
            .parse()
            .map_err(|e: String| sqlx::Error::Decode(e.into()))?;
        let provided = provides.provided();
        ret.extend(
            provided
                .filter(|provided| names.contains(&provided.name.as_str()))
                .map(|provided| Provider {
                    package: package.clone(),
                    version: version.clone(),
                    role: role.clone(),
                    provided,
                }),
        );
    }
    Ok(Providers::from_iter(ret))
}

/// What the security tracker says about an issue in a source package.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct TrackedIssue {
    pub source: String,
    pub issue: String,
    pub description: Option<String>,
    pub status: Option<SecurityIssueReleaseStatus>,
    pub urgency: Option<String>,
    pub fixed_version: Option<Version>,
}

/// Look up the issues that the security tracker has for source packages in a
/// release, such as "sid".
pub async fn tracked_issues(
    executor: impl PgExecutor<'_>,
    sources: &[&str],
    release: &str,
) -> Result<Vec<TrackedIssue>, sqlx::Error> {
    sqlx::query_as(
        "SELECT source, issue, description, status, urgency, \
             fixed_version::debversion AS fixed_version \
         FROM security_issues_releases JOIN security_issues USING (source, issue) \
         WHERE source = ANY($1) AND release = $2 \
         ORDER BY source, issue",
    )
    .bind(sources)
    .bind(release)
    .fetch_all(executor)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_versions() {
        let version = |v: &str| v.parse::<Version>().unwrap();
        let versions = Versions::from_iter([
            ("foo".to_string(), "unstable".to_string(), version("1.2-1")),
            ("foo".to_string(), "stable".to_string(), version("1.0-1")),
        ]);
        assert_eq!(versions.get("foo", "unstable"), Some(&version("1.2-1")));
        assert_eq!(versions.get("foo", "stable"), Some(&version("1.0-1")));
        assert_eq!(versions.get("foo", "testing"), None);
        assert!(versions.contains("foo"));
        assert!(!versions.contains("bar"));
    }

    #[test]
    fn test_providers() {
        let provider = |package: &str, role: &str| Provider {
            package: package.to_string(),
            version: "1.0-1".parse().unwrap(),
            role: role.to_string(),
            provided: Provided {
                name: "mail-transport-agent".to_string(),
                version: None,
            },
        };
        let providers = Providers::from_iter([
            provider("exim4", "unstable"),
            provider("postfix", "unstable"),
            provider("postfix", "stable"),
        ]);
        let get = |name, role| providers.get(name, role).collect::<Vec<_>>();
        assert_eq!(
            get("mail-transport-agent", "unstable"),
            vec![
                &provider("exim4", "unstable"),
                &provider("postfix", "unstable")
            ]
        );
        assert_eq!(
            get("mail-transport-agent", "stable"),
            vec![&provider("postfix", "stable")]
        );
        assert!(get("exim4", "unstable").is_empty());
    }

    #[tokio::test]
    #[ignore = "needs network access"]
    async fn test_debian_versions() {
        let pool = udd::connect_public_mirror().await.unwrap();
        let names = ["dpkg", "python3-dulwich", "does-not-exist"];
        let versions = debian_versions(&pool, &names, &["unstable", "stable"])
            .await
            .unwrap();
        assert!(versions.get("dpkg", "unstable") >= versions.get("dpkg", "stable"));
        assert!(versions.get("dpkg", "stable").is_some());
        assert_eq!(versions.get("dpkg", "testing"), None);
        assert!(versions.get("python3-dulwich", "unstable").is_some());
        assert!(!versions.contains("does-not-exist"));
    }

    #[tokio::test]
    #[ignore = "needs network access"]
    async fn test_debian_providers() {
        let pool = udd::connect_public_mirror().await.unwrap();
        let names = ["mail-transport-agent", "does-not-exist"];
        let providers = debian_providers(&pool, &names, &["unstable"])
            .await
            .unwrap();
        let mut packages = providers.get("mail-transport-agent", "unstable");
        assert!(packages.any(|provider| provider.package == "postfix"));
        assert_eq!(providers.get("does-not-exist", "unstable").count(), 0);
    }

    #[tokio::test]
    #[ignore = "needs network access"]
    async fn test_tracked_issues() {
        let pool = udd::connect_public_mirror().await.unwrap();
        let issues = tracked_issues(&pool, &["dulwich"], "sid").await.unwrap();
        let issue = issues.iter().find(|i| i.issue == "CVE-2014-9706").unwrap();
        assert_eq!(issue.source, "dulwich");
        assert_eq!(issue.status, Some(SecurityIssueReleaseStatus::Resolved));
        assert!(issue.fixed_version.is_some());
    }
}
