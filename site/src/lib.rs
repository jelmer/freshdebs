//! Public web site for freshdebs.org.

pub mod advisories;
pub mod archive;
pub mod attempts;
pub mod changelog;
pub mod debian;
pub mod dependency;
pub mod plans;
mod ranges;
pub mod repology;
pub mod security;
pub mod snapshot;
pub mod status;
pub mod upstream;

use std::collections::BTreeMap;
use std::sync::Arc;

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::prelude::{Engine, BASE64_STANDARD};
use tokio::sync::watch;

use archive::{Origin, Package, Source};
use attempts::Chart;
use debian::Versions;
use debian_control::lossy::Relation;
use dependency::Candidate;
use security::{Issue, Report, Security};
use sha2::{Digest, Sha256};
use snapshot::{Current, Snapshot, SUITES};
use status::StatusTemplate;
use upstream::{Project, Projects, Registry};
use url::Url;

const STYLE: &str = include_str!("../static/style.css");
const FILTER_SCRIPT: &str = include_str!("../static/filter.js");

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("This is still being loaded, try again in a minute.")]
    Loading,
    #[error("unable to render page: {0}")]
    Template(#[from] askama::Error),
    #[error("There is no package named {0}.")]
    UnknownPackage(String),
    #[error("None of our packages has the dependency {0}.")]
    UnknownDependency(String),
    #[error("There are no packages from {0}.")]
    UnknownRegistry(String),
    #[error("There is no file named {0}.")]
    NoAdvisories(String),
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = match self {
            Error::Loading => StatusCode::SERVICE_UNAVAILABLE,
            Error::UnknownPackage(_)
            | Error::UnknownDependency(_)
            | Error::UnknownRegistry(_)
            | Error::NoAdvisories(_) => StatusCode::NOT_FOUND,
            Error::Template(_) => {
                log::error!("{self}");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
        (status, self.to_string()).into_response()
    }
}

/// Number of packages by origin.
#[derive(Debug, Clone, Copy, Default)]
struct Counts {
    /// Packaged by freshdebs.
    new: usize,
    /// Taken from Debian, and updated to a newer upstream release.
    updated: usize,
}

impl Counts {
    fn total(&self) -> usize {
        self.new + self.updated
    }

    fn add(&mut self, origin: Origin) {
        match origin {
            Origin::New => self.new += 1,
            Origin::Debian => self.updated += 1,
        }
    }
}

#[derive(Template)]
#[template(path = "packages.html")]
struct PackagesTemplate<'a> {
    /// Set if these are only the packages from one registry.
    registry: Option<Registry>,
    packages: Vec<&'a Package>,
    debian: Option<&'a Versions>,
    projects: Option<&'a Projects>,
    security: Option<&'a Security>,
}

impl<'a> PackagesTemplate<'a> {
    /// List the packages in a snapshot, or only those from one registry.
    fn new(snapshot: &'a Snapshot, registry: Option<Registry>) -> Self {
        let mut table = Self {
            registry,
            packages: Vec::new(),
            debian: snapshot.debian.as_ref(),
            projects: snapshot.projects.as_ref(),
            security: snapshot.security.as_ref(),
        };
        table.packages = snapshot
            .packages
            .values()
            .filter(|package| {
                registry.is_none() || registry == table.project(package).map(|p| p.registry)
            })
            .collect();
        table
    }

    /// All supported registries, with the number of packages from each.
    fn registries(&self) -> Vec<(Registry, Counts)> {
        let mut counts =
            BTreeMap::from(Registry::ALL.map(|registry| (registry, Counts::default())));
        for package in &self.packages {
            if let Some(project) = self.project(package) {
                counts
                    .entry(project.registry)
                    .or_default()
                    .add(package.origin);
            }
        }
        counts.into_iter().collect()
    }

    fn report(&self, package: &Package) -> Option<&Report> {
        self.security?.get(&package.source)
    }

    fn project(&self, package: &Package) -> Option<&Project> {
        self.projects?.get(&package.codebase)
    }
}

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate<'a> {
    table: PackagesTemplate<'a>,
    /// Registries that we have packages from, with the number of packages.
    registries: Vec<(Registry, Counts)>,
}

#[derive(Template)]
#[template(path = "registries.html")]
struct RegistriesTemplate {
    /// All supported registries, with the number of packages.
    registries: Vec<(Registry, Counts)>,
}

#[derive(Template)]
#[template(path = "registry.html")]
struct RegistryTemplate<'a> {
    registry: Registry,
    table: PackagesTemplate<'a>,
    /// Number of packages that are not based on one in Debian.
    created: usize,
    /// Absent if the janitor's runner was not available.
    attempts: Option<Chart>,
}

#[derive(Template)]
#[template(path = "package.html")]
struct PackageTemplate<'a> {
    package: &'a Package,
    source: Option<&'a Source>,
    /// Names of the other packages built from the same source.
    siblings: Vec<&'a str>,
    project: Option<&'a Project>,
    repology: Option<&'a repology::Project>,
    debian: Option<&'a Versions>,
    security: Option<&'a Report>,
    /// Whether there is a file in the vulnerability feed for the source package.
    in_feed: bool,
    /// Changelog entry for this version.
    changelog: Option<&'a str>,
}

impl PackageTemplate<'_> {
    /// Whether Debian has caught up with this package.
    fn superseded(&self) -> bool {
        self.debian
            .and_then(|debian| debian.get(&self.package.name, "unstable"))
            .is_some_and(|version| *version > self.package.version)
    }

    /// Page of Repology about this project. If we don't know what it is called
    /// there, let Repology look up the one that has this package.
    fn repology_url(&self) -> Option<Url> {
        if let Some(project) = self.repology {
            return Some(project.url());
        }
        let (repository, name) = match self.package.origin {
            Origin::Debian => ("debian_unstable", &self.package.source),
            Origin::New => {
                let project = self.project?;
                (project.registry.repology_repository()?, &project.name)
            }
        };
        let params = [
            ("repo", repository),
            ("name_type", "srcname"),
            ("target_page", "project_versions"),
            ("name", name),
        ];
        let url = Url::parse_with_params("https://repology.org/tools/project-by", params);
        Some(url.expect("is a valid URL"))
    }
}

fn current(receiver: &watch::Receiver<Current>) -> Result<Arc<Snapshot>, Error> {
    receiver.borrow().clone().ok_or(Error::Loading)
}

async fn handle_index(
    State(receiver): State<watch::Receiver<Current>>,
) -> Result<Html<String>, Error> {
    let snapshot = current(&receiver)?;
    let table = PackagesTemplate::new(&snapshot, None);
    let mut registries = table.registries();
    registries.retain(|(_, counts)| counts.total() > 0);
    let template = IndexTemplate { table, registries };
    Ok(Html(template.render()?))
}

async fn handle_registries(
    State(receiver): State<watch::Receiver<Current>>,
) -> Result<Html<String>, Error> {
    let snapshot = current(&receiver)?;
    let registries = PackagesTemplate::new(&snapshot, None).registries();
    Ok(Html(RegistriesTemplate { registries }.render()?))
}

async fn handle_registry(
    State(receiver): State<watch::Receiver<Current>>,
    Path(slug): Path<String>,
) -> Result<Html<String>, Error> {
    let registry = Registry::from_slug(&slug).ok_or(Error::UnknownRegistry(slug))?;
    let snapshot = current(&receiver)?;
    let table = PackagesTemplate::new(&snapshot, Some(registry));
    let attempts = snapshot.attempts.as_ref().zip(snapshot.projects.as_ref());
    let is_new = |package: &&&Package| package.origin == Origin::New;
    let template = RegistryTemplate {
        registry,
        created: table.packages.iter().filter(is_new).count(),
        attempts: attempts.map(|(attempts, projects)| Chart::new(attempts, projects, registry)),
        table,
    };
    Ok(Html(template.render()?))
}

async fn handle_package(
    State(receiver): State<watch::Receiver<Current>>,
    Path(name): Path<String>,
) -> Result<Html<String>, Error> {
    let snapshot = current(&receiver)?;
    let package = snapshot
        .packages
        .get(&name)
        .ok_or(Error::UnknownPackage(name))?;
    let template = PackageTemplate {
        package,
        source: snapshot.sources.get(&package.source),
        siblings: snapshot
            .packages
            .values()
            .filter(|other| other.source == package.source && other.name != package.name)
            .map(|other| other.name.as_str())
            .collect(),
        project: snapshot
            .projects
            .as_ref()
            .and_then(|projects| projects.get(&package.codebase)),
        repology: snapshot
            .repology
            .iter()
            .flatten()
            .find(|project| project.codebase == package.codebase),
        debian: snapshot.debian.as_ref(),
        security: snapshot
            .security
            .as_ref()
            .and_then(|security| security.get(&package.source)),
        in_feed: snapshot
            .advisories
            .as_ref()
            .is_some_and(|advisories| advisories.for_package(&package.source).is_some()),
        changelog: snapshot.changelogs.get(&package.source).map(String::as_str),
    };
    Ok(Html(template.render()?))
}

/// Go to the package for a project in Repology.
async fn handle_repology(
    State(receiver): State<watch::Receiver<Current>>,
    Path(name): Path<String>,
) -> Result<Redirect, Error> {
    let snapshot = current(&receiver)?;
    let projects = snapshot.repology.as_ref().ok_or(Error::Loading)?;
    let codebases = projects.iter().filter(|project| project.name == name);
    let package = codebases
        .filter_map(|project| {
            let packages = snapshot.packages.values();
            packages
                .filter(|package| package.codebase == project.codebase)
                // The main one, as far as the names tell.
                .min_by_key(|package| {
                    (
                        package.name != package.source,
                        package.name.ends_with("-doc"),
                    )
                })
        })
        .next()
        .ok_or(Error::UnknownPackage(name))?;
    Ok(Redirect::temporary(&format!("/packages/{}", package.name)))
}

#[derive(Template)]
#[template(path = "dependency.html")]
struct DependencyTemplate<'a> {
    relation: &'a Relation,
    candidates: Vec<Candidate<'a>>,
    /// Candidates in each of Debian's suites, if we know.
    debian: Option<Vec<(&'a str, Vec<Candidate<'a>>)>>,
}

async fn handle_dependency(
    State(receiver): State<watch::Receiver<Current>>,
    Path(dependency): Path<String>,
) -> Result<Html<String>, Error> {
    let snapshot = current(&receiver)?;
    let relation: Relation = match dependency.parse() {
        Ok(relation) => relation,
        Err(_) => return Err(Error::UnknownDependency(dependency)),
    };
    if !snapshot.is_dependency(&relation.name) {
        return Err(Error::UnknownDependency(dependency));
    }
    let template = DependencyTemplate {
        relation: &relation,
        candidates: snapshot.candidates(&relation),
        debian: snapshot.debian_candidates(&relation),
    };
    Ok(Html(template.render()?))
}

/// A source package and some of its vulnerabilities.
struct PackageIssues<'a> {
    /// One of the packages that are built from it.
    package: &'a Package,
    issues: &'a [Issue],
}

/// Source packages with each kind of vulnerability.
struct IssueLists<'a> {
    fixed: Vec<PackageIssues<'a>>,
    affected: Vec<PackageIssues<'a>>,
    unclear: Vec<PackageIssues<'a>>,
}

impl<'a> IssueLists<'a> {
    fn new(security: &'a Security, packages: &'a BTreeMap<String, Package>) -> Self {
        let mut by_source = BTreeMap::new();
        for package in packages.values() {
            let main = by_source.entry(&package.source).or_insert(package);
            if package.name == package.source {
                *main = package;
            }
        }
        let list = |issues: fn(&Report) -> &[Issue]| {
            by_source
                .iter()
                .filter_map(|(source, package)| {
                    let issues = issues(security.get(*source)?);
                    (!issues.is_empty()).then_some(PackageIssues { package, issues })
                })
                .collect()
        };
        Self {
            fixed: list(|report| &report.fixed),
            affected: list(|report| &report.affected),
            unclear: list(|report| &report.unclear),
        }
    }
}

#[derive(Template)]
#[template(path = "security.html")]
struct SecurityTemplate<'a> {
    /// Absent if they haven't been looked up yet.
    lists: Option<IssueLists<'a>>,
}

async fn handle_security(
    State(receiver): State<watch::Receiver<Current>>,
) -> Result<Html<String>, Error> {
    let snapshot = current(&receiver)?;
    let security = snapshot.security.as_ref();
    let lists = security.map(|security| IssueLists::new(security, &snapshot.packages));
    Ok(Html(SecurityTemplate { lists }.render()?))
}

#[derive(Debug, Default, serde::Deserialize)]
struct Lookup {
    #[serde(default)]
    q: String,
}

async fn handle_status(
    State(receiver): State<watch::Receiver<Current>>,
    Query(Lookup { q }): Query<Lookup>,
) -> Result<Html<String>, Error> {
    let snapshot = current(&receiver)?;
    let query = q.trim();
    let matches = status::search(&snapshot, query);
    let template = StatusTemplate { query, matches };
    Ok(Html(template.render()?))
}

#[derive(Template)]
#[template(path = "osv.html")]
struct OsvTemplate {
    /// Number of records, if those have been loaded.
    count: Option<usize>,
}

async fn handle_osv(
    State(receiver): State<watch::Receiver<Current>>,
) -> Result<Html<String>, Error> {
    let snapshot = receiver.borrow().clone();
    let advisories = snapshot.and_then(|snapshot| snapshot.advisories.clone());
    let template = OsvTemplate {
        count: advisories.map(|advisories| advisories.len()),
    };
    Ok(Html(template.render()?))
}

/// Serve the index of the feed, or the records about a source package.
async fn handle_advisories(
    State(receiver): State<watch::Receiver<Current>>,
    Path(file): Path<String>,
) -> Result<Response, Error> {
    let snapshot = current(&receiver)?;
    let advisories = snapshot.advisories.as_ref().ok_or(Error::Loading)?;
    if file == "index.json" {
        return Ok(Json(advisories.index()).into_response());
    }
    let records = file
        .strip_suffix(".json")
        .and_then(|source| advisories.for_package(source))
        .ok_or(Error::NoAdvisories(file))?;
    Ok(Json(records).into_response())
}

/// Allow pages to be cached, but not errors, since those may be temporary.
async fn set_cache_control(
    State(cache_control): State<HeaderValue>,
    mut response: Response,
) -> Response {
    if response.status().is_success() {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, cache_control);
    }
    response
}

/// Policy that only allows the inline style and script that are ours.
fn content_security_policy() -> HeaderValue {
    let hash = |text: &str| BASE64_STANDARD.encode(Sha256::digest(text));
    // Cloudflare adds a script from our own host, to show email addresses.
    HeaderValue::try_from(format!(
        "default-src 'none'; style-src 'sha256-{}'; script-src 'self' 'sha256-{}'; \
         base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        hash(STYLE),
        hash(FILTER_SCRIPT),
    ))
    .expect("only has valid characters")
}

async fn set_security_headers(
    State(policy): State<HeaderValue>,
    mut response: Response,
) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, policy);
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Files for adding our repository to apt.
#[derive(Debug, Clone)]
pub struct Setup {
    /// The freshdebs-archive package.
    pub package: Bytes,
    pub script: Bytes,
}

/// Create the router; pages may be cached for up to `cache_max_age` seconds.
pub fn router(receiver: watch::Receiver<Current>, setup: Setup, cache_max_age: u32) -> Router {
    let serve = |content_type: &'static str, contents: Bytes| {
        get(move || async move { ([(header::CONTENT_TYPE, content_type)], contents) })
    };
    let cache_control = HeaderValue::try_from(format!("public, max-age={cache_max_age}"))
        .expect("only has valid characters");
    Router::new()
        .route("/", get(handle_index))
        .route("/packages/{name}", get(handle_package))
        .route("/repology/{project}", get(handle_repology))
        .route("/dependency/{dependency}", get(handle_dependency))
        .route("/registries/", get(handle_registries))
        .route(
            "/registries/crates.io",
            get(|| async { Redirect::permanent("/registries/crates_io") }),
        )
        .route("/registries/{slug}", get(handle_registry))
        .route("/status/", get(handle_status))
        .route("/security/", get(handle_security))
        .route("/osv/", get(handle_osv))
        .route("/osv/{file}", get(handle_advisories))
        .route(
            "/archive.deb",
            serve("application/vnd.debian.binary-package", setup.package),
        )
        .route(
            "/install.sh",
            serve("text/x-shellscript; charset=utf-8", setup.script),
        )
        .route_layer(middleware::map_response_with_state(
            cache_control,
            set_cache_control,
        ))
        .route("/health", get(|| async { "ok" }))
        .layer(middleware::map_response_with_state(
            content_security_policy(),
            set_security_headers,
        ))
        .with_state(receiver)
}
