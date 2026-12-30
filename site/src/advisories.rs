//! Feed of the known vulnerabilities in our packages, in the format of OSV.

use std::collections::{BTreeMap, BTreeSet};

use debversion::Version;
use osv::schema::{Affected, Ecosystem, Package, Range, Reference, ReferenceType, Vulnerability};
use serde::Serialize;

use crate::ranges::debian_ranges;

/// The schema has this prefix for databases that aren't registered.
const PREFIX: &str = "x_FRESHDEBS-";

/// Only registered ecosystems are allowed. The versions are Debian's, but the
/// ranges aren't valid for packages from Debian itself, which has backported fixes.
const ECOSYSTEM: &str = "freshdebs";

/// First version of the schema with the "upstream" field.
const SCHEMA_VERSION: &str = "1.7.0";

#[derive(Debug, Clone, Default)]
pub struct Advisories {
    /// By identifier. The same one can be about several packages.
    records: BTreeMap<String, Vulnerability>,
    /// Identifiers of the records about each source package.
    packages: BTreeMap<String, BTreeSet<String>>,
}

/// What the index has for each of the source packages.
#[derive(Debug, Serialize)]
pub struct IndexEntry<'a> {
    package: &'a str,
    records: usize,
    /// When any of the records was last modified.
    #[serde(skip_serializing_if = "Option::is_none")]
    modified: Option<String>,
}

impl Advisories {
    /// Number of different records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The records about a source package, or None if we don't know about that.
    pub fn for_package(&self, source: &str) -> Option<Vec<&Vulnerability>> {
        let ids = self.packages.get(source)?;
        Some(ids.iter().filter_map(|id| self.records.get(id)).collect())
    }

    pub fn index(&self) -> Vec<IndexEntry<'_>> {
        self.packages
            .iter()
            .map(|(package, ids)| IndexEntry {
                package,
                records: ids.len(),
                modified: ids
                    .iter()
                    .filter_map(|id| self.records.get(id))
                    .map(|record| record.modified)
                    .max()
                    .map(|modified| modified.to_rfc3339()),
            })
            .collect()
    }

    /// Add a source package and the vulnerabilities of the project that it is
    /// made from.
    pub fn add<'a>(
        &mut self,
        source: &str,
        version: &Version,
        project: &str,
        vulnerabilities: impl IntoIterator<Item = &'a Vulnerability>,
    ) {
        let ids = self.packages.entry(source.to_string()).or_default();
        for vulnerability in vulnerabilities {
            let Some(affected) = affected(vulnerability, project, source, version) else {
                continue;
            };
            let id = format!("{PREFIX}{}", vulnerability.id);
            let record = self
                .records
                .entry(id.clone())
                .or_insert_with(|| record(id.clone(), vulnerability));
            record.affected.get_or_insert_default().push(affected);
            ids.insert(id);
        }
    }
}

/// How a vulnerability of a project affects the source package made from it.
fn affected(
    vulnerability: &Vulnerability,
    project: &str,
    source: &str,
    version: &Version,
) -> Option<Affected> {
    let upstream = vulnerability.affected.iter().flatten();
    let upstream: Vec<&Affected> = upstream
        .filter(|affected| affected.package.as_ref().is_some_and(|p| p.name == project))
        .collect();
    let ranges: Vec<Range> = upstream
        .iter()
        .flat_map(|affected| debian_ranges(affected, version.epoch))
        .collect();
    // Some records only have Git commits, which say nothing about packages.
    if ranges.is_empty() {
        return None;
    }
    Some(Affected {
        package: Some(Package {
            name: source.to_string(),
            ecosystem: Ecosystem::Debian(Some(ECOSYSTEM.to_string())),
            purl: None,
        }),
        severity: upstream.iter().find_map(|a| a.severity.clone()),
        ranges: Some(ranges),
        versions: None,
        ecosystem_specific: None,
        database_specific: None,
    })
}

/// Create a record without any affected packages.
fn record(id: String, vulnerability: &Vulnerability) -> Vulnerability {
    let aliases = vulnerability.aliases.iter().flatten();
    let upstream: BTreeSet<&String> = aliases.chain([&vulnerability.id]).collect();
    let mut references = vulnerability.references.clone().unwrap_or_default();
    references.push(Reference {
        reference_type: ReferenceType::Advisory,
        url: format!("https://osv.dev/vulnerability/{}", vulnerability.id),
    });
    Vulnerability {
        schema_version: SCHEMA_VERSION.to_string(),
        id,
        aliases: None,
        upstream: Some(upstream.into_iter().cloned().collect()),
        related: None,
        affected: None,
        references: Some(references),
        database_specific: None,
        // TODO(jelmer): Packages that are added later don't change the time of
        // modification, so consumers that only look at that will miss them.
        ..vulnerability.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vulnerability() -> Vulnerability {
        serde_json::from_value(serde_json::json!({
            "id": "GHSA-1",
            "aliases": ["CVE-1"],
            "modified": "2026-01-01T00:00:00Z",
            "summary": "Crash",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "foo"},
                    "ranges": [
                        {"type": "GIT", "repo": "https://example.com/foo",
                         "events": [{"introduced": "0"}]},
                        {"type": "ECOSYSTEM",
                         "events": [{"introduced": "0"}, {"fixed": "1.2"},
                                    {"introduced": "2.0rc1"}, {"last_affected": "2.1"}]},
                    ],
                },
                {
                    "package": {"ecosystem": "PyPI", "name": "other"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                },
            ],
        }))
        .unwrap()
    }

    #[test]
    fn test_add() {
        let mut advisories = Advisories::default();
        let version = "1:1.5-1~fresh1".parse().unwrap();
        advisories.add("python-foo", &version, "foo", [&vulnerability()]);
        advisories.add("bar", &version, "unrelated", [&vulnerability()]);
        assert_eq!(None, advisories.for_package("baz").map(|r| r.len()));
        assert_eq!(Some(0), advisories.for_package("bar").map(|r| r.len()));
        assert_eq!(
            serde_json::json!([
                {"package": "bar", "records": 0},
                {"package": "python-foo", "records": 1, "modified": "2026-01-01T00:00:00+00:00"},
            ]),
            serde_json::to_value(advisories.index()).unwrap()
        );
        assert_eq!(
            serde_json::json!([{
                "schema_version": "1.7.0",
                "id": "x_FRESHDEBS-GHSA-1",
                "modified": "2026-01-01T00:00:00Z",
                "upstream": ["CVE-1", "GHSA-1"],
                "summary": "Crash",
                "affected": [{
                    "package": {"name": "python-foo", "ecosystem": "Debian:freshdebs"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [
                        {"introduced": "0"}, {"fixed": "1:1.2"},
                        {"introduced": "1:2.0~rc1"}, {"last_affected": "1:2.1.~"},
                    ]}],
                }],
                "references": [
                    {"type": "ADVISORY", "url": "https://osv.dev/vulnerability/GHSA-1"},
                ],
            }]),
            serde_json::to_value(advisories.for_package("python-foo")).unwrap()
        );
    }
}
