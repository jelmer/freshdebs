//! Find popular upstream projects that are not in Debian yet, and queue them
//! for packaging by the janitor.

pub mod debian;
pub mod extra;
pub mod packaging;
pub mod plan;
pub mod registry;
pub mod repology;
pub mod repository;
mod retry;
pub mod run;
pub mod runner;
pub mod store;
pub mod value;
pub mod vulnerabilities;

use std::sync::LazyLock;
use std::time::Duration;

/// Projects ranked below this are never packaged: the further down, the easier
/// it is for somebody to get a malicious package in.
pub const MAX_RANK: u32 = 10_000;

pub const USER_AGENT: &str = "freshdebs-discovery (+https://www.freshdebs.org/)";

/// How long to wait for a server that doesn't send anything.
const TIMEOUT: Duration = Duration::from_secs(120);

/// Client for everything except the runner. This has no limit on the total time, since
/// some indexes are large.
pub(crate) static HTTP: LazyLock<reqwest::Client> = LazyLock::new(|| {
    let builder = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(TIMEOUT);
    builder.build().expect("valid HTTP client configuration")
});

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    #[error("crates.io: {0}")]
    CratesIo(#[from] crates_io_api::Error),
    #[error("project metadata: {0}")]
    Metadata(#[from] upstream_ontologist::ProviderError),
    #[error("OSV: {0}")]
    Osv(#[from] osv::client::ApiError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("unable to parse {what}: {reason}")]
    Parse { what: String, reason: String },
    #[error("git {command}: {message}")]
    Git { command: String, message: String },
    #[error("there is no public packaging at {0}")]
    NoSuchPackaging(String),
    #[error("{0} wants us to send fewer requests")]
    RateLimited(String),
    #[error("no answer from {0} in time")]
    TimedOut(String),
    #[error("no projects; is there a list of the most popular ones?")]
    NoProjects,
    #[error("nothing from Repology yet; run \"discover repology\" first")]
    NoRepology,
    #[error("runner rejected candidates: {0}")]
    Rejected(String),
}

impl Error {
    pub(crate) fn parse(what: &str, reason: impl std::fmt::Display) -> Self {
        Error::Parse {
            what: what.to_string(),
            reason: reason.to_string(),
        }
    }
}
