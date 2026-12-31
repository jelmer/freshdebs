//! Metrics about the packages, for Prometheus.

use ::metrics::{describe_gauge, gauge, with_local_recorder};
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use metrics_exporter_prometheus::PrometheusBuilder;
use tokio::sync::watch;

use crate::archive::Origin;
use crate::snapshot::{Current, Snapshot};

const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const LAST_REFRESH: &str = "freshdebs_last_refresh_timestamp_seconds";
const DATA_SOURCE_UP: &str = "freshdebs_data_source_up";
const SOURCE_PACKAGES: &str = "freshdebs_source_packages";
const BINARY_PACKAGES: &str = "freshdebs_binary_packages";
const SUPERSEDED: &str = "freshdebs_superseded_binary_packages";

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
}

fn origin(origin: Origin) -> &'static str {
    match origin {
        Origin::New => "new",
        Origin::Debian => "debian",
    }
}

/// Record the metrics about a snapshot. Those for which we don't have the data are
/// left out, rather than being zero.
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
    ] {
        gauge!(DATA_SOURCE_UP, "source" => source).set(u8::from(is_up));
    }

    gauge!(SOURCE_PACKAGES).set(snapshot.sources.len() as f64);
    if let Some(projects) = &snapshot.projects {
        for package in snapshot.packages.values() {
            let project = projects.get(&package.codebase);
            let registry = project.map_or("unknown", |project| project.registry.slug());
            gauge!(BINARY_PACKAGES, "registry" => registry, "origin" => origin(package.origin))
                .increment(1);
        }
    }
    if let Some(debian) = &snapshot.debian {
        let superseded = snapshot.packages.values().filter(|p| debian.supersedes(p));
        gauge!(SUPERSEDED).set(superseded.count() as f64);
    }
}

/// Render the metrics about a snapshot and about this process.
///
/// This starts afresh every time, so that there is nothing left of e.g. a state
/// that no project is in anymore.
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
