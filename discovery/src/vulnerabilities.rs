//! Known vulnerabilities, from OSV and from Debian's security tracker.

use crate::{retry::with_timeout, Error};
use freshdebs_common::vulnerabilities::{identifiers, is_fixed, is_malicious, known, osv_version};
use libversion::version_compare2;
use osv::schema::{Ecosystem, Vulnerability};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Vulnerabilities that are fixed by going to the latest version.
    pub fixed: u32,
    /// Vulnerabilities that Debian has no fix for, and for which we don't know whether
    /// the latest version does.
    pub open: u32,
    /// The latest version is known to be malware.
    pub malicious: bool,
    /// Identifiers of those that OSV has.
    pub known: HashSet<String>,
}

/// Versions of a project that have a vulnerability.
#[derive(Debug, Clone, PartialEq, Eq, Hash, sqlx::FromRow)]
pub struct Range {
    pub start_version: Option<String>,
    pub end_version: Option<String>,
    pub start_excluded: bool,
    pub end_excluded: bool,
}

impl Range {
    fn contains(&self, version: &str) -> bool {
        let is_after = self.start_version.as_deref().is_none_or(|start| {
            match version_compare2(version, start) {
                Ordering::Less => false,
                Ordering::Equal => !self.start_excluded,
                Ordering::Greater => true,
            }
        });
        let is_before =
            self.end_version
                .as_deref()
                .is_none_or(|end| match version_compare2(version, end) {
                    Ordering::Less => true,
                    Ordering::Equal => !self.end_excluded,
                    Ordering::Greater => false,
                });
        is_after && is_before
    }
}

/// The ranges for each vulnerability of a project.
pub type Ranges = HashMap<String, Vec<Range>>;

/// Whether an update fixes a vulnerability; None if the ranges don't say.
fn is_fixed_by(ranges: &[Range], packaged: &str, latest: &str) -> Option<bool> {
    // Many of those without an end are from before there was a fix.
    let affected = |version| {
        ranges
            .iter()
            .any(|range| range.end_version.is_some() && range.contains(version))
    };
    let is_open_ended = |range: &Range| range.end_version.is_none() && range.contains(latest);
    if affected(latest) {
        Some(false)
    } else if affected(packaged) && !ranges.iter().any(is_open_ended) {
        Some(true)
    } else {
        None
    }
}

impl Report {
    /// Add the vulnerabilities that Debian's package has, unless OSV has them.
    pub fn add_open_issues<'a>(
        &mut self,
        issues: impl IntoIterator<Item = &'a str>,
        ranges: &Ranges,
        packaged: &str,
        latest: &str,
    ) {
        for issue in issues {
            if self.known.contains(issue) {
                continue;
            }
            let ranges = ranges.get(issue).map_or(&[][..], Vec::as_slice);
            match is_fixed_by(ranges, packaged, latest) {
                Some(true) => self.fixed += 1,
                Some(false) => {}
                None => self.open += 1,
            }
        }
    }
}

/// Check what the latest version of a project fixes, compared to the version
/// that is packaged now, if any.
///
/// `is_patched` says whether the package has a fix for a vulnerability of the
/// upstream version that it is based on.
pub async fn check(
    ecosystem: &Ecosystem,
    project: &str,
    packaged: Option<&str>,
    latest: &str,
    is_patched: impl Fn(&str) -> bool,
) -> Result<Report, Error> {
    let query = |version| {
        let query = osv::client::query_package(project, version, ecosystem.clone());
        with_timeout("OSV", query)
    };
    let packaged = packaged.map(osv_version);
    let before = async {
        match &packaged {
            Some(version) => query(version).await,
            None => Ok(None),
        }
    };
    let (before, after) = futures::try_join!(before, query(latest))?;
    Ok(report(
        &before.unwrap_or_default(),
        &after.unwrap_or_default(),
        is_patched,
    ))
}

fn report(
    before: &[Vulnerability],
    after: &[Vulnerability],
    is_patched: impl Fn(&str) -> bool,
) -> Report {
    let remaining = known(after);
    let remaining: HashSet<&str> = remaining
        .iter()
        .flatten()
        .flat_map(|v| identifiers(v))
        .collect();
    let before = known(before);
    let fixed = before.iter().filter(|group| {
        let ids = group.iter().flat_map(|v| identifiers(v));
        is_fixed(ids, &remaining, &is_patched)
    });
    let ids = before.iter().flatten().flat_map(|v| identifiers(v));
    let ids = ids.chain(remaining.iter().copied());
    Report {
        fixed: fixed.count() as u32,
        open: 0,
        malicious: after
            .iter()
            .any(|v| is_malicious(v) && v.withdrawn.is_none()),
        known: ids.map(str::to_string).collect(),
    }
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
    fn test_report() {
        let before = [
            vulnerability("GHSA-1", &["CVE-1"]),
            vulnerability("PYSEC-1", &["CVE-1"]),
            vulnerability("GHSA-2", &["CVE-2"]),
            vulnerability("GHSA-3", &[]),
            vulnerability("GHSA-4", &["CVE-4"]),
            // Links two entries that have nothing else in common.
            vulnerability("GHSA-5", &["CVE-5"]),
            vulnerability("GHSA-6", &["CVE-6"]),
            vulnerability("PYSEC-5", &["CVE-5", "CVE-6"]),
            vulnerability("MAL-1", &[]),
        ];
        let after = [vulnerability("PYSEC-2", &["CVE-2"])];
        let report = report(&before, &after, |id| id == "CVE-4");
        assert_eq!((3, false), (report.fixed, report.malicious));
    }

    fn range(start: Option<&str>, end: Option<&str>) -> Range {
        Range {
            start_version: start.map(str::to_string),
            end_version: end.map(str::to_string),
            start_excluded: false,
            end_excluded: true,
        }
    }

    #[test]
    fn test_range() {
        let versions = |range: Range| {
            let mut versions = vec!["1.0", "1.5", "2.0~rc1", "2.0", "10.0"];
            versions.retain(|version| range.contains(version));
            versions
        };
        let bounded = range(Some("1.5"), Some("2.0"));
        assert_eq!(vec!["1.5", "2.0~rc1"], versions(bounded.clone()));
        let other_bounds = Range {
            start_excluded: true,
            end_excluded: false,
            ..bounded
        };
        assert_eq!(vec!["2.0~rc1", "2.0"], versions(other_bounds));
        assert_eq!(vec!["2.0", "10.0"], versions(range(Some("2.0"), None)));
    }

    #[test]
    fn test_is_fixed_by() {
        let check = |ranges: &[Range]| is_fixed_by(ranges, "1.0", "2.0");
        assert_eq!(Some(true), check(&[range(None, Some("1.1"))]));
        assert_eq!(Some(false), check(&[range(None, Some("2.1"))]));
        let branches = [range(None, Some("1.1")), range(Some("2.0"), Some("2.1"))];
        assert_eq!(Some(false), check(&branches));
        assert_eq!(None, check(&[]));
        assert_eq!(None, check(&[range(None, None)]));
        assert_eq!(None, check(&[range(None, Some("0.5"))]));
    }

    #[test]
    fn test_add_open_issues() {
        let before = [vulnerability("GHSA-1", &["CVE-1"])];
        let mut report = report(&before, &[], |_| false);
        let ranges = Ranges::from([
            ("CVE-2".to_string(), vec![range(None, Some("1.1"))]),
            ("CVE-3".to_string(), vec![range(None, Some("2.1"))]),
        ]);
        let issues = ["CVE-1", "CVE-2", "CVE-3", "CVE-4"];
        report.add_open_issues(issues, &ranges, "1.0", "2.0");
        assert_eq!((2, 1), (report.fixed, report.open));
    }

    #[test]
    fn test_malicious() {
        let after = [vulnerability("MAL-1", &[])];
        let report = report(&after, &after, |_| false);
        assert_eq!((0, true), (report.fixed, report.malicious));
    }
}
