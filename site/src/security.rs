//! Known vulnerabilities in what we ship, from OSV and from Debian's security
//! tracker by way of UDD.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use cvss::{Cvss, Severity};
use debversion::Version;
use freshdebs_common::vulnerabilities::{self, identifiers, is_fixed, is_malicious, known};
use futures::{stream, StreamExt, TryStreamExt};
use osv::schema::{Ecosystem, Event, SeverityType, Vulnerability};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPool;
use udd::SecurityIssueReleaseStatus;

use crate::advisories::Advisories;
use crate::debian::tracked_issues;
use crate::snapshot::Snapshot;
use crate::upstream::Project;

const OSV_URL: &str = "https://api.osv.dev/v1";

/// Most queries that OSV accepts at once.
const BATCH_SIZE: usize = 1000;

const CONCURRENCY: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("OSV: {0}")]
    Osv(#[from] reqwest::Error),
    #[error("OSV gave {actual} results for {expected} queries")]
    ResultCount { expected: usize, actual: usize },
    #[error("UDD: {0}")]
    Udd(#[from] sqlx::Error),
}

/// A vulnerability, under all the names that it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub ids: BTreeSet<String>,
    pub summary: Option<String>,
    /// First upstream version without the vulnerability, if there is one.
    pub fixed_in: Option<String>,
    /// Absent if none of the databases has a score.
    pub severity: Option<Severity>,
}

impl Issue {
    /// The CVE, if there is one.
    pub fn id(&self) -> &str {
        self.ids
            .iter()
            .find(|id| id.starts_with("CVE-"))
            .or(self.ids.first())
            .map_or("", String::as_str)
    }

    pub fn url(&self) -> String {
        let id = self.id();
        if id.starts_with("CVE-") {
            format!("https://security-tracker.debian.org/tracker/{id}")
        } else {
            format!("https://osv.dev/vulnerability/{id}")
        }
    }
}

/// What is known about the version of a source package that we have.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// In the version in Debian unstable, but not in ours.
    pub fixed: Vec<Issue>,
    /// In our version.
    pub affected: Vec<Issue>,
    /// Open in Debian unstable; our version is newer but may have them too.
    pub unclear: Vec<Issue>,
}

/// Reports by source package.
pub type Security = BTreeMap<String, Report>;

/// State of an issue in Debian unstable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackerIssue {
    pub id: String,
    pub description: Option<String>,
    /// Absent as long as it isn't fixed.
    pub fixed_version: Option<Version>,
}

/// The upstream release of a version, in the form that OSV has it.
fn osv_version(version: &Version) -> String {
    vulnerabilities::osv_version(&version.upstream_version)
}

fn compare(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    Some(a.parse::<Version>().ok()?.cmp(&b.parse::<Version>().ok()?))
}

/// The first fixed version of a project after the given one.
fn fixed_in(vulnerability: &Vulnerability, project: &str, version: &str) -> Option<String> {
    vulnerability
        .affected
        .iter()
        .flatten()
        .filter(|affected| affected.package.as_ref().is_some_and(|p| p.name == project))
        .flat_map(|affected| affected.ranges.iter().flatten())
        .filter(|range| !matches!(range.range_type, osv::schema::RangeType::Git))
        .flat_map(|range| &range.events)
        .filter_map(|event| match event {
            Event::Fixed(fixed) => Some(fixed),
            _ => None,
        })
        .filter(|fixed| compare(fixed, version).is_some_and(|order| order.is_gt()))
        .min_by(|a, b| compare(a, b).unwrap_or(std::cmp::Ordering::Equal))
        .cloned()
}

/// How bad a vulnerability is, going by its score in the newest version of CVSS that
/// it has one for.
fn severity(vulnerability: &Vulnerability) -> Option<Severity> {
    let vectors = vulnerability.severity.iter().flatten();
    let vectors = vectors.filter_map(|severity| {
        let version = match severity.severity_type {
            SeverityType::CVSSv2 => 2,
            SeverityType::CVSSv3 => 3,
            SeverityType::CVSSv4 => 4,
            _ => return None,
        };
        let vector = severity.score.parse::<Cvss>().inspect_err(|e| {
            log::warn!(
                "invalid score {} in {}: {e}",
                severity.score,
                vulnerability.id
            )
        });
        Some((version, vector.ok()?))
    });
    let (_, vector) = vectors.max_by_key(|(version, _)| *version)?;
    Some(vector.severity())
}

/// Turn entries from several databases into one issue for each vulnerability.
fn issues(vulnerabilities: &[&Vulnerability], project: &str, version: &str) -> Vec<Issue> {
    let mut issues: Vec<Issue> = known(vulnerabilities.iter().copied())
        .into_iter()
        .map(|group| Issue {
            ids: group
                .iter()
                .flat_map(|v| identifiers(v))
                .map(str::to_string)
                .collect(),
            summary: group.iter().find_map(|v| v.summary.clone()),
            fixed_in: group.iter().find_map(|v| fixed_in(v, project, version)),
            severity: group.iter().filter_map(|v| severity(v)).max(),
        })
        .collect();
    issues.sort_by(|a, b| a.id().cmp(b.id()));
    issues
}

/// Combine what the databases say about a source package.
///
/// `before` has the issues in the version in Debian, `after` those in ours.
fn report(
    before: Vec<Issue>,
    after: Vec<Issue>,
    tracker: &[TrackerIssue],
    ours: &Version,
    debian: Option<&Version>,
) -> Report {
    let ours = osv_version(ours);
    let has = |issues: &[Issue], id: &str| issues.iter().any(|issue| issue.ids.contains(id));
    let remaining = after.iter().flat_map(|issue| &issue.ids);
    let remaining: HashSet<&str> = remaining.map(String::as_str).collect();
    let is_patched = |id: &str| {
        tracker.iter().any(|issue| {
            issue.id == id && matches!((&issue.fixed_version, debian), (Some(f), Some(d)) if f <= d)
        })
    };
    let fixed = before.into_iter().filter(|issue| {
        let ids = issue.ids.iter().map(String::as_str);
        is_fixed(ids, &remaining, is_patched)
    });
    let mut report = Report {
        fixed: fixed.collect(),
        affected: after,
        unclear: Vec::new(),
    };
    for issue in tracker {
        if has(&report.affected, &issue.id) || has(&report.fixed, &issue.id) {
            continue;
        }
        let fixed_in = issue.fixed_version.as_ref().map(osv_version);
        let found = Issue {
            ids: BTreeSet::from([issue.id.clone()]),
            summary: issue.description.clone(),
            fixed_in: fixed_in.clone(),
            severity: None,
        };
        match (fixed_in, debian) {
            (Some(fixed), _) => {
                if compare(&fixed, &ours).is_some_and(|order| order.is_gt()) {
                    report.affected.push(found);
                }
            }
            (None, Some(debian)) if osv_version(debian) == ours => report.affected.push(found),
            (None, _) => report.unclear.push(found),
        }
    }
    report
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Query {
    package: QueryPackage,
    /// Leave out to look for vulnerabilities in any version.
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct QueryPackage {
    name: String,
    ecosystem: Ecosystem,
}

#[derive(Debug, Deserialize)]
struct BatchResponse {
    results: Vec<BatchResult>,
}

#[derive(Debug, Default, Deserialize)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<Entry>,
    next_page_token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Entry {
    id: String,
    modified: String,
}

/// Client for OSV that remembers the vulnerabilities it has seen.
#[derive(Debug)]
pub struct Osv {
    client: reqwest::Client,
    /// By identifier, with the time they were last modified.
    known: HashMap<String, (String, Vulnerability)>,
}

impl Osv {
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            known: HashMap::new(),
        }
    }

    /// Look up which vulnerabilities there are for each of the queries.
    async fn query(&self, queries: &[Query]) -> Result<Vec<Vec<Entry>>, Error> {
        let mut entries = vec![Vec::new(); queries.len()];
        let mut pending: Vec<(usize, Query)> = queries.iter().cloned().enumerate().collect();
        while !pending.is_empty() {
            let batch: Vec<_> = pending.drain(..pending.len().min(BATCH_SIZE)).collect();
            let queries: Vec<&Query> = batch.iter().map(|(_, query)| query).collect();
            let response: BatchResponse = self
                .client
                .post(format!("{OSV_URL}/querybatch"))
                .json(&serde_json::json!({ "queries": queries }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if response.results.len() != batch.len() {
                return Err(Error::ResultCount {
                    expected: batch.len(),
                    actual: response.results.len(),
                });
            }
            for ((index, mut query), result) in batch.into_iter().zip(response.results) {
                entries[index].extend(result.vulns);
                if result.next_page_token.is_some() {
                    query.page_token = result.next_page_token;
                    pending.push((index, query));
                }
            }
        }
        Ok(entries)
    }

    async fn fetch(&self, entry: &Entry) -> Result<Vulnerability, Error> {
        let url = format!("{OSV_URL}/vulns/{}", entry.id);
        let response = self.client.get(url).send().await?.error_for_status()?;
        Ok(response.json().await?)
    }

    /// Fetch the vulnerabilities that are new or have changed.
    async fn update(&mut self, entries: &[Vec<Entry>]) -> Result<(), Error> {
        let wanted: BTreeMap<String, Entry> = entries
            .iter()
            .flatten()
            .filter(|entry| {
                self.known
                    .get(&entry.id)
                    .is_none_or(|(modified, _)| *modified != entry.modified)
            })
            .map(|entry| (entry.id.clone(), entry.clone()))
            .collect();
        let this = &*self;
        let fetched: Vec<(String, (String, Vulnerability))> = stream::iter(wanted.into_values())
            .map(|entry| async move {
                let vulnerability = this.fetch(&entry).await?;
                Ok::<_, Error>((entry.id, (entry.modified, vulnerability)))
            })
            .buffer_unordered(CONCURRENCY)
            .try_collect()
            .await?;
        self.known.extend(fetched);
        Ok(())
    }

    fn get(&self, entries: &[Entry]) -> Vec<&Vulnerability> {
        entries
            .iter()
            .filter_map(|entry| self.known.get(&entry.id))
            .map(|(_, vulnerability)| vulnerability)
            .collect()
    }
}

/// Look up the issues that Debian's security tracker has for source packages.
async fn tracker_issues(
    udd: &PgPool,
    sources: &[&str],
) -> Result<HashMap<String, Vec<TrackerIssue>>, Error> {
    let mut issues = HashMap::<String, Vec<TrackerIssue>>::new();
    for tracked in tracked_issues(udd, sources, "sid").await? {
        if tracked.urgency.as_deref() == Some("unimportant") {
            continue;
        }
        let fixed_version = match tracked.status {
            Some(SecurityIssueReleaseStatus::Resolved) => tracked.fixed_version,
            Some(SecurityIssueReleaseStatus::Open) => None,
            // Nobody knows yet whether the package is affected.
            Some(SecurityIssueReleaseStatus::Undetermined) | None => continue,
        };
        issues
            .entry(tracked.source)
            .or_default()
            .push(TrackerIssue {
                id: tracked.issue,
                description: tracked.description,
                fixed_version,
            });
    }
    Ok(issues)
}

fn query(project: &Project, version: Option<&Version>) -> Option<Query> {
    Some(Query {
        package: QueryPackage {
            name: project.name.clone(),
            ecosystem: project.registry.osv_ecosystem()?,
        },
        version: version.map(osv_version),
        page_token: None,
    })
}

/// Look up what is known about everything in a snapshot.
pub async fn check(
    osv: &mut Osv,
    udd: &PgPool,
    snapshot: &Snapshot,
) -> Result<(Security, Advisories), Error> {
    let sources: BTreeMap<&str, _> = snapshot
        .packages
        .values()
        .map(|package| (package.source.as_str(), package))
        .collect();
    let mut queries = Vec::new();
    let mut lookups = Vec::new();
    for (source, package) in &sources {
        let debian = snapshot
            .debian
            .as_ref()
            .and_then(|debian| debian.get(source, "unstable"));
        let project = snapshot
            .projects
            .as_ref()
            .and_then(|projects| projects.get(&package.codebase));
        let mut query = |version: Option<&Version>| {
            queries.push(query(project?, version)?);
            Some(queries.len() - 1)
        };
        let before = debian.and_then(|version| query(Some(version)));
        let after = query(Some(&package.version));
        let all = query(None);
        lookups.push((*source, package, project, debian, before, after, all));
    }
    let names: Vec<&str> = sources.keys().copied().collect();
    let (entries, tracker) = tokio::try_join!(osv.query(&queries), tracker_issues(udd, &names))?;
    osv.update(&entries).await?;
    let mut advisories = Advisories::default();
    for (source, package, project, _, _, _, all) in &lookups {
        if let (Some(project), Some(all)) = (project, all) {
            let known = osv.get(&entries[*all]).into_iter();
            let known = known.filter(|v| !is_malicious(v));
            advisories.add(source, &package.version, &project.name, known);
        }
    }
    let security = lookups
        .into_iter()
        .map(|(source, package, project, debian, before, after, _)| {
            let ours = osv_version(&package.version);
            let found = |index: Option<usize>| match (index, project) {
                (Some(index), Some(project)) => {
                    issues(&osv.get(&entries[index]), &project.name, &ours)
                }
                _ => Vec::new(),
            };
            let tracker = tracker.get(source).map_or(&[][..], Vec::as_slice);
            let report = report(
                found(before),
                found(after),
                tracker,
                &package.version,
                debian,
            );
            (source.to_string(), report)
        })
        .collect();
    Ok((security, advisories))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vulnerability(id: &str, aliases: &[&str], fixed: &[&str]) -> Vulnerability {
        let events: Vec<_> = fixed
            .iter()
            .map(|version| serde_json::json!({ "fixed": version }))
            .collect();
        serde_json::from_value(serde_json::json!({
            "id": id,
            "aliases": aliases,
            "modified": "2026-01-01T00:00:00Z",
            "affected": [{
                "package": {"name": "foo", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }],
        }))
        .unwrap()
    }

    fn issue(id: &str, fixed_in: Option<&str>) -> Issue {
        Issue {
            ids: BTreeSet::from([id.to_string()]),
            summary: None,
            fixed_in: fixed_in.map(str::to_string),
            severity: None,
        }
    }

    #[test]
    fn test_severity() {
        let v3 = ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
        let v4 = (
            "CVSS_V4",
            "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
        );
        for (scores, expected) in [
            (vec![], None),
            (vec![v3], Some(Severity::Critical)),
            (vec![v4, v3], Some(Severity::Low)),
            (vec![("CVSS_V3", "CVSS:3.1/invalid")], None),
            (
                vec![("CVSS_V4", "CVSS:4.0/invalid"), v3],
                Some(Severity::Critical),
            ),
        ] {
            let mut vulnerability = vulnerability("CVE-2026-1", &[], &[]);
            let severity_of = |(kind, score): &(&str, &str)| {
                serde_json::from_value(serde_json::json!({"type": kind, "score": score})).unwrap()
            };
            vulnerability.severity = Some(scores.iter().map(severity_of).collect());
            assert_eq!(severity(&vulnerability), expected, "{scores:?}");
        }
    }

    fn tracked(id: &str, fixed_version: Option<&str>) -> TrackerIssue {
        TrackerIssue {
            id: id.to_string(),
            description: None,
            fixed_version: fixed_version.map(|v| v.parse().unwrap()),
        }
    }

    fn version(version: &str) -> Version {
        version.parse().unwrap()
    }

    #[test]
    fn test_issues() {
        let vulnerabilities = [
            vulnerability("GHSA-1", &["CVE-2"], &["1.0", "1.10", "1.9"]),
            vulnerability("PYSEC-1", &["CVE-2"], &[]),
            vulnerability("GHSA-3", &[], &[]),
            vulnerability("MAL-1", &[], &[]),
        ];
        let issues = issues(&vulnerabilities.iter().collect::<Vec<_>>(), "foo", "1.2");
        assert_eq!(
            vec![("CVE-2", Some("1.9")), ("GHSA-3", None)],
            issues
                .iter()
                .map(|issue| (issue.id(), issue.fixed_in.as_deref()))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            vec![
                "https://security-tracker.debian.org/tracker/CVE-2",
                "https://osv.dev/vulnerability/GHSA-3"
            ],
            issues.iter().map(Issue::url).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_report() {
        assert_eq!(
            Report {
                fixed: vec![issue("CVE-1", None)],
                affected: vec![issue("CVE-2", None), issue("CVE-6", Some("2.1"))],
                unclear: vec![issue("CVE-4", None)],
            },
            report(
                vec![
                    issue("CVE-1", None),
                    issue("CVE-2", None),
                    issue("CVE-3", None)
                ],
                vec![issue("CVE-2", None)],
                &[
                    tracked("CVE-1", None),
                    tracked("CVE-3", Some("1.0-2")),
                    tracked("CVE-4", None),
                    tracked("CVE-5", Some("0.9-1")),
                    tracked("CVE-6", Some("2.1-1")),
                ],
                &version("2.0-1~fresh1"),
                Some(&version("1.0-3")),
            )
        );
    }

    #[test]
    fn test_report_same_release_as_debian() {
        assert_eq!(
            vec![issue("CVE-1", None)],
            report(
                vec![],
                vec![],
                &[tracked("CVE-1", None)],
                &version("1.0-1~fresh1"),
                Some(&version("1.0-1")),
            )
            .affected
        );
    }
}
