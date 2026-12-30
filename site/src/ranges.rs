//! Converting the affected versions in OSV entries to those of packages.

use debversion::Version;
use osv::schema::{Affected, Ecosystem, Event, Range, RangeType};

/// Convert the version of a Python project into one that sorts the same way in
/// Debian. This leaves out the epoch.
///
/// Unlike dh-python, this also puts development releases before the release that
/// they lead up to. There are two exceptions to the order:
///
/// * post-releases keep the .postN that packages have, so 1.0.post1 comes after
///   1.0.1
/// * PEP 440 puts numbers in local versions after letters
fn pep440_version(version: &pep440_rs::Version) -> String {
    let release: Vec<String> = version.release().iter().map(u64::to_string).collect();
    let mut upstream_version = release.join(".");
    if let Some(pre) = version.pre() {
        upstream_version.push_str(&format!("~{pre}"));
    }
    if let Some(post) = version.post() {
        upstream_version.push_str(&format!(".post{post}"));
    }
    if let Some(dev) = version.dev() {
        // Development releases of a release come before its pre-releases.
        let separator = if version.is_pre() || version.is_post() {
            "~"
        } else {
            "~~"
        };
        upstream_version.push_str(&format!("{separator}dev{dev}"));
    }
    let local: Vec<String> = version.local().iter().map(|s| s.to_string()).collect();
    if !local.is_empty() {
        upstream_version.push_str(&format!("+{}", local.join(".")));
    }
    upstream_version
}

/// Convert a semantic version into one that sorts the same way in Debian.
///
/// This leaves out build metadata, since that doesn't count for the order.
fn semver_version(version: &semver::Version) -> String {
    let mut upstream_version = format!("{}.{}.{}", version.major, version.minor, version.patch);
    if !version.pre.is_empty() {
        // Debian would see the last hyphen as the start of the revision.
        upstream_version.push_str(&format!("~{}", version.pre.replace('-', ".")));
    }
    upstream_version
}

/// Convert a version of which we don't know the scheme.
fn other_version(version: &str) -> String {
    let Some(i) = version.find(|c: char| c.is_ascii_alphabetic()) else {
        return version.to_string();
    };
    let is_pre_release = ["a", "b", "rc", "dev", "pre"]
        .iter()
        .any(|name| version[i..].starts_with(name));
    let release = version[..i].trim_end_matches(['.', '-']);
    if is_pre_release && release.ends_with(|c: char| c.is_ascii_digit()) {
        format!("{release}~{}", &version[i..])
    } else {
        version.to_string()
    }
}

/// How to read the versions in an entry.
#[derive(Debug, Clone, Copy)]
enum Scheme {
    Pep440,
    Semver,
    Other,
}

impl Scheme {
    fn from_ecosystem(ecosystem: Option<&Ecosystem>) -> Self {
        match ecosystem {
            Some(Ecosystem::PyPI) => Scheme::Pep440,
            Some(Ecosystem::CratesIO | Ecosystem::Npm) => Scheme::Semver,
            _ => Scheme::Other,
        }
    }

    /// Convert an upstream version into one that sorts the same way in Debian.
    ///
    /// Not every version in OSV is valid for its ecosystem, so this treats
    /// others in the same way as those of unknown ecosystems.
    fn debian_version(self, version: &str, epoch: Option<u32>) -> Version {
        let converted = match self {
            Scheme::Pep440 => version.parse().ok().map(|v| pep440_version(&v)),
            Scheme::Semver => version.parse().ok().map(|v| semver_version(&v)),
            Scheme::Other => None,
        };
        let upstream_version = converted.unwrap_or_else(|| other_version(version));
        Version {
            // The one of the package replaces any that upstream has.
            epoch: epoch.filter(|epoch| *epoch > 0),
            // Without this, a hyphen would be the start of the revision.
            debian_revision: upstream_version.contains('-').then(|| "0".to_string()),
            upstream_version,
        }
    }

    /// Event for the last revision of an upstream version.
    fn last_affected(self, version: &str, epoch: Option<u32>) -> Event {
        let mut version = self.debian_version(version, epoch);
        // This sorts after all revisions, and before the next version.
        version.upstream_version.push_str(".~");
        Event::LastAffected(version.to_string())
    }

    fn event(self, event: &Event, epoch: Option<u32>) -> Event {
        let convert = |version: &str| self.debian_version(version, epoch).to_string();
        match event {
            // This stands for the very first version.
            Event::Introduced(version) if version == "0" => Event::Introduced(version.clone()),
            Event::Introduced(version) => Event::Introduced(convert(version)),
            Event::LastAffected(version) => self.last_affected(version, epoch),
            Event::Fixed(version) => Event::Fixed(convert(version)),
            Event::Limit(version) => Event::Limit(convert(version)),
            event => event.clone(),
        }
    }
}

fn ecosystem_range(events: Vec<Event>) -> Range {
    Range {
        range_type: RangeType::Ecosystem,
        repo: None,
        events,
    }
}

/// Get the ranges of Debian package versions that are affected, for a package with
/// the given epoch.
///
/// This uses the ranges of upstream versions, or else the list of versions. It is
/// empty if there are only Git commits, which say nothing about packages.
pub(crate) fn debian_ranges(upstream: &Affected, epoch: Option<u32>) -> Vec<Range> {
    let scheme = Scheme::from_ecosystem(upstream.package.as_ref().map(|p| &p.ecosystem));
    let ranges: Vec<Range> = upstream
        .ranges
        .iter()
        .flatten()
        .filter(|range| !matches!(range.range_type, RangeType::Git))
        .map(|range| {
            let scheme = match range.range_type {
                RangeType::Semver => Scheme::Semver,
                _ => scheme,
            };
            let events = range.events.iter().map(|event| scheme.event(event, epoch));
            ecosystem_range(events.collect())
        })
        .collect();
    let versions = upstream.versions.as_deref().unwrap_or_default();
    if !ranges.is_empty() || versions.is_empty() {
        return ranges;
    }
    let events = versions.iter().flat_map(|version| {
        [
            Event::Introduced(scheme.debian_version(version, epoch).to_string()),
            scheme.last_affected(version, epoch),
        ]
    });
    vec![ecosystem_range(events.collect())]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn convert(
        ecosystem: &str,
        ranges: serde_json::Value,
        versions: &[&str],
        epoch: Option<u32>,
    ) -> serde_json::Value {
        let affected: Affected = serde_json::from_value(json!({
            "package": {"name": "foo", "ecosystem": ecosystem},
            "ranges": ranges,
            "versions": versions,
        }))
        .unwrap();
        serde_json::to_value(debian_ranges(&affected, epoch)).unwrap()
    }

    fn assert_order(versions: &[&str], convert: impl Fn(&str) -> String) {
        for pair in versions.windows(2) {
            let version = |v: &str| convert(v).parse::<Version>().unwrap();
            assert!(version(pair[0]) < version(pair[1]), "{pair:?}");
        }
    }

    #[test]
    fn test_pep440_version() {
        let convert = |v: &str| pep440_version(&v.parse::<pep440_rs::Version>().unwrap());
        for (expected, version) in [
            ("1.2", "1.2"),
            ("1.2", "1!1.2"),
            ("2.0~rc1", "2.0rc1"),
            ("2.0~rc1", "2.0c1"),
            ("2.0~~dev3", "2.0.dev3"),
            ("2.0.post1", "2.0-1"),
            ("2.0.post1~dev2", "2.0.post1.dev2"),
            ("2.0+ubuntu.1", "2.0+ubuntu-1"),
        ] {
            assert_eq!(expected, convert(version));
        }
        // The example in PEP 440
        assert_order(
            &[
                "1.dev0",
                "1.0.dev456",
                "1.0a1",
                "1.0a2.dev456",
                "1.0a12.dev456",
                "1.0a12",
                "1.0b1.dev456",
                "1.0b2",
                "1.0b2.post345.dev456",
                "1.0b2.post345",
                "1.0rc1.dev456",
                "1.0rc1",
                "1.0",
                "1.0+abc.5",
                "1.0+abc.7",
                "1.0.post456.dev34",
                "1.0.post456",
                "1.1.dev1",
            ],
            convert,
        );
    }

    #[test]
    fn test_semver_version() {
        let convert = |v: &str| semver_version(&v.parse::<semver::Version>().unwrap());
        for (expected, version) in [
            ("1.2.3", "1.2.3"),
            ("1.2.3", "1.2.3+build-1"),
            ("0.0.0~0", "0.0.0-0"),
            ("1.2.3~alpha.beta.1", "1.2.3-alpha-beta.1"),
        ] {
            assert_eq!(expected, convert(version));
        }
        // The example in the specification
        assert_order(
            &[
                "1.0.0-alpha",
                "1.0.0-alpha.1",
                "1.0.0-alpha.beta",
                "1.0.0-beta",
                "1.0.0-beta.2",
                "1.0.0-beta.11",
                "1.0.0-rc.1",
                "1.0.0",
                "2.0.0",
            ],
            convert,
        );
    }

    #[test]
    fn test_other_version() {
        for (expected, version) in [
            ("1.2", "1.2"),
            ("1.0-5", "1.0-5"),
            ("1.2~rc1", "1.2-rc1"),
            ("1.2.0~beta1", "1.2.0.beta1"),
            ("1.2.0~pre", "1.2.0.pre"),
            ("1.2.patch1", "1.2.patch1"),
            ("v1.2", "v1.2"),
        ] {
            assert_eq!(expected, other_version(version));
        }
    }

    #[test]
    fn test_ranges() {
        let events = json!([{"introduced": "0"}, {"fixed": "1.2"},
                            {"introduced": "2.0rc1"}, {"last_affected": "2.0.post1"},
                            {"limit": "3.0"}]);
        let ranges = json!([
            {"type": "GIT", "repo": "https://example.com/foo", "events": [{"introduced": "0"}]},
            {"type": "ECOSYSTEM", "events": events},
        ]);
        assert_eq!(
            json!([{"type": "ECOSYSTEM", "events": [
                {"introduced": "0"}, {"fixed": "1:1.2"},
                {"introduced": "1:2.0~rc1"}, {"last_affected": "1:2.0.post1.~"},
                {"limit": "1:3.0"},
            ]}]),
            convert("PyPI", ranges, &["1.0"], Some(1))
        );
    }

    #[test]
    fn test_semver() {
        let ranges = |range_type| json!([{"type": range_type, "events": [{"introduced": "1.0.0-0"}, {"fixed": "1.2.0-x-y"}]}]);
        let expected = json!([{"type": "ECOSYSTEM", "events": [
            {"introduced": "1.0.0~0"}, {"fixed": "1.2.0~x.y"},
        ]}]);
        assert_eq!(expected, convert("npm", ranges("ECOSYSTEM"), &[], Some(0)));
        assert_eq!(expected, convert("Go", ranges("SEMVER"), &[], None));
    }

    #[test]
    fn test_versions() {
        let git = json!([{"type": "GIT", "events": [{"introduced": "0"}]}]);
        assert_eq!(
            json!([{"type": "ECOSYSTEM", "events": [
                {"introduced": "1.0"}, {"last_affected": "1.0.~"},
                {"introduced": "1.2~rc1"}, {"last_affected": "1.2~rc1.~"},
            ]}]),
            convert("PyPI", git.clone(), &["1.0", "1.2rc1"], None)
        );
        assert_eq!(json!([]), convert("PyPI", git, &[], None));
    }

    #[test]
    fn test_other_versions() {
        assert_eq!(
            json!([{"type": "ECOSYSTEM", "events": [
                {"introduced": "1.0-5-0"}, {"last_affected": "1.0-5.~-0"},
            ]}]),
            convert("CRAN", json!([]), &["1.0-5"], None)
        );
        // Not valid in PEP 440
        assert_eq!(
            json!([{"type": "ECOSYSTEM", "events": [
                {"introduced": "1.0foo"}, {"last_affected": "1.0foo.~"},
            ]}]),
            convert("PyPI", json!([]), &["1.0foo"], None)
        );
    }

    #[test]
    fn test_order() {
        let version = |v: &str| v.parse::<Version>().unwrap();
        for (last_affected, affected, unaffected) in [
            (
                "2.1.~",
                ["2.1-1~fresh1", "2.1-7", "2.1+dfsg-1"],
                ["2.1.0-1", "2.1.1-1~fresh1", "2.2-1"],
            ),
            (
                "1.0-5.~-0",
                ["1.0-4-1", "1.0-5-1~fresh1", "1.0-5-7"],
                ["1.0-5.1-1", "1.0-6-1~fresh1", "1.1-1"],
            ),
        ] {
            for affected in affected {
                assert!(version(affected) < version(last_affected), "{affected}");
            }
            for unaffected in unaffected {
                assert!(version(unaffected) > version(last_affected), "{unaffected}");
            }
        }
    }
}
