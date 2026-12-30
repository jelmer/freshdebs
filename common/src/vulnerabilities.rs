//! Handling of entries from OSV.

use debversion::upstream::upstream_release;
use osv::schema::Vulnerability;
use std::collections::HashSet;

/// Prefix of the identifiers for malicious packages.
const MALICIOUS: &str = "MAL-";

/// Whether this is about a malicious package, rather than a vulnerability.
pub fn is_malicious(vulnerability: &Vulnerability) -> bool {
    vulnerability.id.starts_with(MALICIOUS)
}

/// All the identifiers that a vulnerability has.
pub fn identifiers(vulnerability: &Vulnerability) -> impl Iterator<Item = &str> {
    vulnerability
        .aliases
        .iter()
        .flatten()
        .chain([&vulnerability.id])
        .map(String::as_str)
}

/// The upstream release of a version in Debian, in the form that OSV has it.
pub fn osv_version(upstream_version: &str) -> String {
    upstream_release(upstream_version).replace('~', "-")
}

/// The entries for each vulnerability, without those that are about malicious packages
/// or that were withdrawn.
pub fn known<'a>(
    vulnerabilities: impl IntoIterator<Item = &'a Vulnerability>,
) -> Vec<Vec<&'a Vulnerability>> {
    let vulnerabilities = vulnerabilities.into_iter();
    group(vulnerabilities.filter(|v| !is_malicious(v) && v.withdrawn.is_none()))
}

/// Whether an update fixes the vulnerability with these identifiers.
///
/// `remaining` has the identifiers of those in the new version. `is_patched` says
/// whether the old package has a fix for a vulnerability of the upstream version that
/// it is based on.
pub fn is_fixed<'a>(
    ids: impl IntoIterator<Item = &'a str>,
    remaining: &HashSet<&str>,
    is_patched: impl Fn(&str) -> bool,
) -> bool {
    !ids.into_iter()
        .any(|id| remaining.contains(id) || is_patched(id))
}

/// Group the entries that are about the same vulnerability, since several
/// databases can have one for it.
fn group<'a>(
    vulnerabilities: impl IntoIterator<Item = &'a Vulnerability>,
) -> Vec<Vec<&'a Vulnerability>> {
    let mut groups: Vec<Vec<&Vulnerability>> = Vec::new();
    for vulnerability in vulnerabilities {
        let is_same = |group: &Vec<&Vulnerability>| {
            group
                .iter()
                .flat_map(|v| identifiers(v))
                .any(|known| identifiers(vulnerability).any(|id| id == known))
        };
        // An entry can link others that had nothing in common until now.
        let (same, other): (Vec<_>, Vec<_>) = groups.into_iter().partition(is_same);
        groups = other;
        groups.push(same.into_iter().flatten().chain([vulnerability]).collect());
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vulnerability(id: &str, aliases: &[&str]) -> Vulnerability {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "aliases": aliases,
            "modified": "2026-01-01T00:00:00Z",
            "affected": [],
        }))
        .unwrap()
    }

    #[test]
    fn test_is_malicious() {
        assert!(is_malicious(&vulnerability("MAL-1", &[])));
        assert!(!is_malicious(&vulnerability("GHSA-1", &["MAL-1"])));
    }

    #[test]
    fn test_identifiers() {
        let vulnerability = vulnerability("GHSA-1", &["CVE-1", "PYSEC-1"]);
        let ids: Vec<&str> = identifiers(&vulnerability).collect();
        assert_eq!(vec!["CVE-1", "PYSEC-1", "GHSA-1"], ids);
    }

    #[test]
    fn test_osv_version() {
        for (expected, input) in [
            ("1.2", "1.2"),
            ("1.2", "1.2+dfsg"),
            ("1.2", "1.2~dfsg"),
            ("1.1", "1.2+really1.1"),
            ("1.1", "1.2+dfsg+really+1.1"),
            ("1.2-rc1", "1.2~rc1"),
        ] {
            assert_eq!(expected, osv_version(input));
        }
    }

    #[test]
    fn test_known() {
        let withdrawn = Vulnerability {
            withdrawn: Some("2026-01-02T00:00:00Z".parse().unwrap()),
            ..vulnerability("GHSA-2", &["CVE-1"])
        };
        let vulnerabilities = [
            vulnerability("GHSA-1", &[]),
            withdrawn,
            vulnerability("MAL-1", &[]),
        ];
        let groups = known(&vulnerabilities);
        let ids: Vec<&str> = groups.iter().flatten().map(|v| v.id.as_str()).collect();
        assert_eq!(vec!["GHSA-1"], ids);
    }

    #[test]
    fn test_is_fixed() {
        let remaining = HashSet::from(["CVE-1"]);
        let is_fixed =
            |ids: &[&str]| super::is_fixed(ids.iter().copied(), &remaining, |id| id == "CVE-2");
        assert!(is_fixed(&["CVE-3", "GHSA-3"]));
        assert!(!is_fixed(&["CVE-1", "GHSA-1"]));
        assert!(!is_fixed(&["CVE-2", "GHSA-2"]));
    }

    #[test]
    fn test_group() {
        let vulnerabilities = [
            vulnerability("GHSA-1", &["CVE-1"]),
            vulnerability("GHSA-2", &[]),
            vulnerability("PYSEC-1", &["CVE-2"]),
            vulnerability("PYSEC-2", &["CVE-1", "CVE-2"]),
        ];
        let groups = group(&vulnerabilities);
        let ids: Vec<Vec<&str>> = groups
            .iter()
            .map(|group| group.iter().map(|v| v.id.as_str()).collect())
            .collect();
        assert_eq!(
            vec![vec!["GHSA-2"], vec!["GHSA-1", "PYSEC-1", "PYSEC-2"]],
            ids
        );
    }
}
