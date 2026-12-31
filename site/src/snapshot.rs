//! What the pages show, kept in memory so that requests don't have to wait for
//! other services.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::postgres::PgPool;
use tokio::sync::watch;
use url::Url;

use crate::advisories::Advisories;
use crate::archive::{self, Archive, Package, Source};
use crate::attempts::{self, Attempts};
use crate::changelog::{self, Changelogs};
use crate::debian::{debian_providers, debian_versions, Providers, Versions};
use crate::dependency;
use crate::plans::{self, Plans};
use crate::repology;
use crate::security::{self, Osv, Security};
use crate::upstream::{self, Projects};

const REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);
const RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// The suites of Debian to compare with, from newest to oldest.
pub const SUITES: [&str; 4] = ["experimental", "unstable", "testing", "stable"];

#[derive(Debug, Clone)]
pub struct Snapshot {
    /// When the package indexes were read.
    pub loaded: DateTime<Utc>,
    pub packages: BTreeMap<String, Package>,
    pub sources: BTreeMap<String, Source>,
    /// Doesn't have those that couldn't be fetched, or not yet.
    pub changelogs: Arc<Changelogs>,
    /// Absent if UDD was not available.
    pub debian: Option<Versions>,
    /// Packages in Debian that provide what ours depend on; absent if UDD was
    /// not available.
    pub providers: Option<Providers>,
    /// Absent if the janitor's runner was not available.
    pub projects: Option<Projects>,
    /// Absent if the janitor's runner was not available.
    pub attempts: Option<Attempts>,
    /// Absent if the janitor's runner was not available.
    pub plans: Option<Plans>,
    /// Absent if the janitor's database was not available.
    pub repology: Option<Vec<repology::Project>>,
    /// Absent if there was no complete answer yet.
    pub security: Option<Security>,
    /// Absent if there was no complete answer yet.
    pub advisories: Option<Arc<Advisories>>,
}

/// Where to get everything from.
pub struct Services {
    pub archive: Archive,
    pub udd: PgPool,
    /// Database of the janitor.
    pub janitor: PgPool,
    pub client: reqwest::Client,
    pub runner_url: Url,
}

/// The current snapshot, or None if there hasn't been one yet.
pub type Current = Option<Arc<Snapshot>>;

/// Log why something is not available, since the pages work without it.
fn available<T, E: Display>(result: Result<T, E>, action: &str) -> Option<T> {
    result
        .inspect_err(|e| log::error!("unable to {action}: {e}"))
        .ok()
}

impl Snapshot {
    async fn load(services: &Services) -> Result<Self, archive::Error> {
        let archive = &services.archive;
        let (packages, sources) = tokio::try_join!(archive.packages(), archive.sources())?;
        let depends = packages.values().filter_map(|p| p.depends.as_ref());
        let dependencies: BTreeSet<&str> = depends.flat_map(dependency::names).collect();
        let names: BTreeSet<&str> = packages
            .values()
            .flat_map(|package| [package.name.as_str(), package.source.as_str()])
            .chain(dependencies.iter().copied())
            .collect();
        let names = Vec::from_iter(names);
        let dependencies = Vec::from_iter(dependencies);
        let (debian, providers, projects, attempts, plans, repology) = tokio::join!(
            debian_versions(&services.udd, &names, &SUITES),
            debian_providers(&services.udd, &dependencies, &SUITES),
            upstream::projects(&services.client, &services.runner_url),
            attempts::attempts(&services.client, &services.runner_url),
            plans::plans(&services.client, &services.runner_url),
            repology::projects(&services.janitor),
        );
        Ok(Self {
            loaded: Utc::now(),
            packages,
            sources,
            changelogs: Arc::default(),
            debian: available(debian, "query UDD"),
            providers: available(providers, "query UDD for providers"),
            projects: available(projects, "get codebases from the runner"),
            attempts: available(attempts, "get runs from the runner"),
            plans: available(plans, "get candidates from the runner"),
            repology: available(repology, "get the names in Repology"),
            security: None,
            advisories: None,
        })
    }

    fn is_complete(&self) -> bool {
        self.debian.is_some()
            && self.providers.is_some()
            && self.projects.is_some()
            && self.attempts.is_some()
            && self.plans.is_some()
            && self.repology.is_some()
    }
}

/// Keep the snapshot up to date, until nobody uses it anymore.
pub async fn refresh(services: Services, sender: watch::Sender<Current>) {
    let mut osv = Osv::new(services.client.clone());
    let mut changelogs = changelog::Cache::default();
    let mut security = None;
    let mut advisories = None;
    while !sender.is_closed() {
        let interval = match Snapshot::load(&services).await {
            Ok(mut snapshot) => {
                // Looking for vulnerabilities and changelogs can take a while, so
                // don't make the packages wait for it.
                snapshot.changelogs = Arc::new(changelogs.entries());
                snapshot.security = security.clone();
                snapshot.advisories = advisories.clone();
                sender.send_replace(Some(Arc::new(snapshot.clone())));
                changelogs
                    .update(&services.archive, &snapshot.sources)
                    .await;
                snapshot.changelogs = Arc::new(changelogs.entries());
                sender.send_replace(Some(Arc::new(snapshot.clone())));
                let checked = security::check(&mut osv, &services.udd, &snapshot)
                    .await
                    .inspect_err(|e| log::error!("unable to look up vulnerabilities: {e}"));
                let complete = snapshot.is_complete() && checked.is_ok();
                if let Ok(checked) = checked {
                    security = Some(checked.0);
                    advisories = Some(Arc::new(checked.1));
                    snapshot.security = security.clone();
                    snapshot.advisories = advisories.clone();
                    sender.send_replace(Some(Arc::new(snapshot)));
                }
                if complete {
                    REFRESH_INTERVAL
                } else {
                    RETRY_INTERVAL
                }
            }
            Err(e) => {
                log::error!("{e}");
                RETRY_INTERVAL
            }
        };
        tokio::time::sleep(interval).await;
    }
}
