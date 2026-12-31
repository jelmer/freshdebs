//! Metrics about the packages, for Prometheus.

use std::collections::BTreeMap;

use ::metrics::{describe_gauge, gauge, with_local_recorder};
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use cvss::Severity;
use metrics_exporter_prometheus::PrometheusBuilder;
use tokio::sync::watch;

use crate::archive::Origin;
use crate::security::Security;
use crate::snapshot::{Current, Snapshot};
use crate::status;

const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const LAST_REFRESH: &str = "freshdebs_last_refresh_timestamp_seconds";
const DATA_SOURCE_UP: &str = "freshdebs_data_source_up";
const SOURCE_PACKAGES: &str = "freshdebs_source_packages";
const BINARY_PACKAGES: &str = "freshdebs_binary_packages";
const SUPERSEDED: &str = "freshdebs_superseded_binary_packages";
const PROJECTS: &str = "freshdebs_projects";
const CODEBASES: &str = "freshdebs_codebases";
const VULNERABILITY_INFO: &str = "freshdebs_vulnerability_info";

fn describe() {
    describe_gauge!(LAST_REFRESH, "When the package indexes were last read");
    describe_gauge!(
        DATA_SOURCE_UP,
        "Whether the site could get the data that it needs from elsewhere"
    );
    describe_gauge!(SOURCE_PACKAGES, "Source packages in the archive");
    describe_gauge!(BINARY_PACKAGES, "Binary packages in the archive");
    describe_gauge!(
        SUPERSEDED,
        "Binary packages of which Debian unstable has a newer version"
    );
    describe_gauge!(PROJECTS, "Upstream projects by what is happening with them");
    describe_gauge!(
        CODEBASES,
        "Codebases by the result of the last attempt to make a package"
    );
    describe_gauge!(
        VULNERABILITY_INFO,
        "Known vulnerabilities in source packages, compared to Debian unstable; always 1"
    );
}

fn origin(origin: Origin) -> &'static str {
    match origin {
        Origin::New => "new",
        Origin::Debian => "debian",
    }
}

/// Record the metrics about a snapshot. Metrics whose labels need a source
/// that isn't available are left out, rather than being emitted as zero.
fn record(snapshot: &Snapshot) {
    gauge!(LAST_REFRESH).set(snapshot.loaded.timestamp() as f64);
    for (source, is_up) in [
        ("debian", snapshot.debian.is_some()),
        ("providers", snapshot.providers.is_some()),
        ("projects", snapshot.projects.is_some()),
        ("attempts", snapshot.attempts.is_some()),
        ("plans", snapshot.plans.is_some()),
        ("repology", snapshot.repology.is_some()),
        ("security", snapshot.security.is_some()),
        ("advisories", snapshot.advisories.is_some()),
    ] {
        gauge!(DATA_SOURCE_UP, "source" => source).set(u8::from(is_up));
    }

    gauge!(SOURCE_PACKAGES).set(snapshot.sources.len() as f64);
    if let Some(projects) = &snapshot.projects {
        let mut counts: BTreeMap<(&str, &str), u64> = BTreeMap::new();
        for package in snapshot.packages.values() {
            let project = projects.get(&package.codebase);
            let registry = project.map_or("unknown", |project| project.registry.slug());
            *counts
                .entry((registry, origin(package.origin)))
                .or_default() += 1;
        }
        for ((registry, origin), count) in counts {
            gauge!(BINARY_PACKAGES, "registry" => registry, "origin" => origin).set(count as f64);
        }
    }
    if let Some(debian) = &snapshot.debian {
        let superseded = snapshot.packages.values().filter(|p| debian.supersedes(p));
        gauge!(SUPERSEDED).set(superseded.count() as f64);
    }

    if let (Some(projects), Some(plans), Some(attempts)) =
        (&snapshot.projects, &snapshot.plans, &snapshot.attempts)
    {
        for (codebase, project) in projects {
            let state = status::State::new(codebase, plans, attempts);
            gauge!(PROJECTS, "registry" => project.registry.slug(), "state" => state.slug())
                .increment(1);
        }
    }
    for last in snapshot.attempts.iter().flat_map(|a| a.last.values()) {
        gauge!(
            CODEBASES,
            "campaign" => last.campaign.clone(),
            "last_result_code" => last.result_code.clone()
        )
        .increment(1);
    }

    if let Some(security) = &snapshot.security {
        record_vulnerabilities(security);
    }
}

fn record_vulnerabilities(security: &Security) {
    for (source, report) in security {
        for (status, issues) in [
            ("fixed", &report.fixed),
            ("affected", &report.affected),
            ("unclear", &report.unclear),
        ] {
            for issue in issues {
                let severity = issue.severity.map_or("unknown", Severity::as_str);
                gauge!(
                    VULNERABILITY_INFO,
                    "source_package" => source.clone(),
                    "vulnerability" => issue.id().to_string(),
                    "status" => status,
                    "severity" => severity,
                    "fixed_version" => issue.fixed_in.clone().unwrap_or_default()
                )
                .set(1);
            }
        }
    }
}

/// Render the metrics about a snapshot and about this process.
///
/// A fresh recorder is built every time, rather than kept for the process, so
/// that no label combinations remain from earlier snapshots. Otherwise a
/// registry that no project is in anymore would keep appearing with a stale
/// count.
fn render(snapshot: &Snapshot) -> String {
    let recorder = PrometheusBuilder::new().build_recorder();
    let process = metrics_process::Collector::default();
    with_local_recorder(&recorder, || {
        describe();
        process.describe();
        record(snapshot);
        process.collect();
    });
    recorder.handle().render()
}

async fn handle_metrics(State(receiver): State<watch::Receiver<Current>>) -> Response {
    let current = receiver.borrow().clone();
    match current {
        Some(snapshot) => {
            ([(header::CONTENT_TYPE, CONTENT_TYPE)], render(&snapshot)).into_response()
        }
        None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// Create the router for the metrics, which are not part of the public site.
pub fn router(receiver: watch::Receiver<Current>) -> Router {
    Router::new()
        .route("/metrics", get(handle_metrics))
        .with_state(receiver)
}
