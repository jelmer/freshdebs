//! The commands that all registries have.

use crate::{
    debian::{Archive, Branch, Package},
    extra,
    packaging::GitStore,
    plan::{count_repositories, plan, skip_shared_sources, Plan, Planned, SkipReason},
    registry::{Project, Registry},
    repology::{self, Found},
    repository,
    retry::retry,
    runner,
    store::{self, Queued},
    value::{Action, Factors},
    vulnerabilities::{self, Ranges, Report},
    Error, MAX_RANK, USER_AGENT,
};
use debversion::{upstream::upstream_release, Version};
use janitor_types::{api::runner::CodebaseUpload, identifiers::CodebaseName};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;
use url::Url;

#[derive(clap::Args, Debug)]
pub struct Options {
    /// Print what would be done for this number of popular projects, without using the
    /// database or the runner
    #[arg(long, global = true, value_name = "LIMIT")]
    dry_run: Option<u32>,

    /// Database of the janitor; the password comes from PGPASSWORD
    #[arg(
        long,
        global = true,
        default_value = "postgresql://janitor@localhost:5432/janitor"
    )]
    database_url: String,

    /// Private port of the runner
    #[arg(long, global = true, default_value = "http://localhost:9911/")]
    runner_url: Url,

    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand, Debug)]
enum Command {
    /// Update the list of the most popular projects
    Rank {
        /// Number of projects to consider for packaging, rather than the default for
        /// this registry
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_RANK)))]
        limit: Option<u32>,
    },
    /// Create codebases for popular projects, and queue candidates for those that have a
    /// new version or that became more urgent
    Schedule {
        /// Directory with the repositories of the git store. If this is set,
        /// packages that share a packaging repository get a copy of their own there
        #[arg(long, requires = "git_store_url")]
        git_store: Option<PathBuf>,
        /// URL of the git store, as seen by the workers
        #[arg(long, requires = "git_store")]
        git_store_url: Option<Url>,
    },
}

/// The newest of the version of a project that we have and the one in Debian,
/// without what comes after the upstream release.
fn packaged<'a>(ours: Option<&'a Version>, plan: &'a Plan) -> Option<&'a str> {
    let ours = ours.map(|version| upstream_release(&version.upstream_version));
    let newer = |a: &&str, b: &&str| match (a.parse::<Version>(), b.parse::<Version>()) {
        (Ok(a), Ok(b)) => a.cmp(&b),
        _ => a.cmp(b),
    };
    ours.into_iter().chain(plan.in_debian()).max_by(newer)
}

/// Whether to queue a project.
#[derive(Debug)]
enum Decision {
    Queue(Factors),
    Skip(SkipReason),
    /// It was queued already, and hasn't become more urgent.
    AlreadyQueued,
}

/// The decision for a version that shouldn't be queued; None if it can be.
fn not_to_queue(version: &str, report: &Report, queued: Option<&Queued>) -> Option<Decision> {
    // This is often only reported after it was queued.
    if report.malicious {
        return Some(Decision::Skip(SkipReason::Malicious));
    }
    let is_current = queued.is_some_and(|queued| queued.is_current(version, report));
    is_current.then_some(Decision::AlreadyQueued)
}

fn log_summary(projects: &[Planned]) {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for planned in projects {
        let key = match &planned.plan {
            Plan::Debianize { .. } => "to package",
            Plan::NewUpstream { .. } => "to update",
            Plan::Skip(reason) => reason.as_str(),
        };
        *counts.entry(key).or_default() += 1;
    }
    for (key, count) in counts {
        log::info!("{key}: {count}");
    }
}

/// The package in Debian for a project, by name or else by repository.
fn debian_package<'a, R: Registry>(
    registry: &R,
    archive: &'a Archive,
    project: &Project,
    repositories: &HashMap<Url, usize>,
) -> Result<Option<&'a Package>, Error> {
    let package = registry.debian_package(archive, &project.name)?;
    if package.is_some() || project.bundled || project.covered {
        return Ok(package);
    }
    let repository = project
        .repository
        .as_deref()
        .and_then(|url| repository::normalize(url).ok())
        // Otherwise the package could be for one of the other projects in there.
        .filter(|url| repositories.get(url).is_none_or(|n| *n == 1));
    Ok(repository.and_then(|url| archive.with_repository(&url)))
}

/// The janitor that packages the projects.
struct Janitor {
    pool: sqlx::PgPool,
    client: reqwest::Client,
    runner_url: Url,
}

impl Janitor {
    async fn connect(database_url: &str, runner_url: Url) -> Result<Self, Error> {
        let pool = sqlx::PgPool::connect(database_url).await?;
        store::migrate(&pool).await?;
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(Duration::from_secs(120))
            .build()?;
        Ok(Self {
            pool,
            client,
            runner_url,
        })
    }
}

/// Run one of the commands for a registry.
pub async fn run<R: Registry>(registry: &R, options: Options) -> Result<(), Error> {
    let janitor = match options.dry_run {
        Some(_) => None,
        None => Some(Janitor::connect(&options.database_url, options.runner_url).await?),
    };
    let janitor = janitor.as_ref();
    match options.command {
        Command::Rank { limit } => {
            let limit = options.dry_run.or(limit).unwrap_or(R::LIMIT);
            let mut projects = registry.popular(limit).await?;
            // Otherwise all of them would stop getting updates.
            if projects.is_empty() {
                return Err(Error::NoProjects);
            }
            log::info!("{} popular projects", projects.len());
            extra::add(R::REGISTRY, &mut projects)?;
            if !R::REGISTRY.is_other() {
                let mut names = registry.names_in_debian(&load_archive().await?).await?;
                if let Some(janitor) = janitor {
                    names.extend(repology::names_in_debian::<R>(&janitor.pool).await?);
                }
                add_unpopular::<R>(names, &mut projects);
                log::info!("{} projects with those in Debian", projects.len());
            }
            match janitor {
                Some(janitor) => store::record_ranks::<R>(&janitor.pool, &projects).await?,
                None => {
                    for project in &projects {
                        println!("{}\t{}", project.rank, project.name);
                    }
                }
            }
            Ok(())
        }
        Command::Schedule {
            git_store,
            git_store_url,
        } => {
            let git_store = git_store
                .zip(git_store_url)
                .map(|(directory, url)| GitStore::new(directory, url));
            let projects = match janitor {
                Some(janitor) => store::projects::<R>(&janitor.pool).await?,
                None => {
                    let limit = options.dry_run.unwrap_or(R::LIMIT);
                    registry.popular(limit).await?
                }
            };
            if projects.is_empty() {
                return Err(Error::NoProjects);
            }
            schedule(registry, janitor, git_store, projects).await
        }
    }
}

/// Load what is in Debian.
async fn load_archive() -> Result<Archive, Error> {
    let udd = udd::connect_public_mirror().await?;
    let archive = Archive::load(&udd).await?;
    udd.close().await;
    Ok(archive)
}

/// Add projects that Debian has packages for, which are only updated.
fn add_unpopular<R: Registry>(names: Vec<String>, projects: &mut Vec<Project>) {
    let normalize = |name: &str| R::REGISTRY.normalize_name(name);
    let mut known: HashSet<String> = projects.iter().map(|p| normalize(&p.name)).collect();
    let last = projects.last().map_or(0, |project| project.rank);
    let names = names
        .into_iter()
        .filter(|name| known.insert(normalize(name)));
    let unpopular = names.zip(last.max(R::LIMIT) + 1..);
    projects.extend(unpopular.map(|(name, rank)| Project {
        name,
        rank,
        ..Default::default()
    }));
}

/// Projects with what to do for them.
struct Plans<'a> {
    projects: Vec<Planned<'a>>,
    /// Newest version of each codebase in our own archive.
    packaged: HashMap<String, Version>,
    /// What Repology knows about each project.
    repology: HashMap<String, Found>,
}

/// Look up the latest version of projects, and make plans.
async fn make_plans<'a, R: Registry>(
    registry: &R,
    archive: &'a Archive,
    janitor: Option<&Janitor>,
    projects: Vec<Project>,
) -> Result<Plans<'a>, Error> {
    let projects = registry.latest(projects).await?;
    // The others don't get new packages.
    let popular = projects.iter().filter(|p| p.rank <= R::LIMIT);
    let repositories = count_repositories(popular);
    let mut projects = projects
        .into_iter()
        .map(|mut project| {
            project.bundled |= registry.is_provided(archive, &project.name);
            let debian = debian_package(registry, archive, &project, &repositories)?;
            let plan = match plan(&project, debian, &repositories)? {
                Plan::Debianize { .. } if !R::CAN_DEBIANIZE => {
                    Plan::Skip(SkipReason::UnsupportedLanguage)
                }
                plan => plan,
            };
            Ok(Planned {
                project,
                debian,
                plan,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    skip_shared_sources(&mut projects);
    let (packaged, repology) = match janitor {
        Some(janitor) => {
            let names: Vec<_> = projects.iter().map(|planned| &planned.project).collect();
            let packaged = store::packaged_versions(&janitor.pool).await?;
            let repology = repology::find::<R>(&janitor.pool, &names).await?;
            skip_unpackaged(registry, &packaged, &repology, &mut projects)?;
            if R::PREFERS_OTHERS {
                let others = store::sources_of_others::<R>(&janitor.pool).await?;
                for Planned { plan, .. } in &mut projects {
                    if matches!(plan, Plan::NewUpstream { source, .. } if others.contains(source)) {
                        *plan = Plan::Skip(SkipReason::SharedSource);
                    }
                }
            }
            (packaged, repology)
        }
        None => Default::default(),
    };
    log_summary(&projects);
    Ok(Plans {
        projects,
        packaged,
        repology,
    })
}

/// Skip new packages for what no distribution has or isn't popular, unless we have a package
/// already or somebody asked for one.
fn skip_unpackaged<R: Registry>(
    registry: &R,
    packaged: &HashMap<String, Version>,
    repology: &HashMap<String, Found>,
    projects: &mut [Planned],
) -> Result<(), Error> {
    let extra = extra::names(R::REGISTRY)?;
    for Planned { project, plan, .. } in projects {
        let is_new = matches!(plan, Plan::Debianize { .. })
            && !packaged.contains_key(registry.codebase(&project.name)?.as_str());
        let is_packaged = repology
            .get(&project.name)
            .is_some_and(|found| found.is_packaged);
        if !is_new || extra.contains(&project.name) {
            continue;
        }
        if !is_packaged {
            *plan = Plan::Skip(SkipReason::NotInDistributions);
        } else if project.rank > R::LIMIT {
            *plan = Plan::Skip(SkipReason::NotPopular);
        }
    }
    Ok(())
}

/// The codebase for a project that can be packaged or that Debian has a package
/// for, whether or not there is anything to do for it now.
fn codebase<R: Registry>(registry: &R, planned: &Planned) -> Result<Option<CodebaseUpload>, Error> {
    let Planned {
        project,
        debian,
        plan,
    } = planned;
    let (name, branch, action) = match (debian, plan) {
        (Some(package), _) => {
            let Some(branch) = package.branch()? else {
                return Ok(None);
            };
            let name = CodebaseName::new(&package.source)
                .map_err(|e| Error::parse("source package", e))?;
            (name, Some(branch), Action::NewUpstream)
        }
        (None, Plan::Debianize { .. }) => {
            (registry.codebase(&project.name)?, None, Action::Debianize)
        }
        (None, _) => return Ok(None),
    };
    let factors = Factors {
        action,
        rank: project.rank,
        fixed_vulnerabilities: 0,
        open_vulnerabilities: 0,
        reverse_dependencies: project.reverse_dependencies,
    };
    Ok(Some(runner::codebase_for::<R>(
        name,
        &project.name,
        branch,
        factors.value(),
    )))
}

/// The codebases that can be added to those with the given names and branches.
fn new_codebases(
    codebases: Vec<CodebaseUpload>,
    mut names: HashSet<String>,
    mut branches: HashSet<(String, String)>,
) -> Vec<CodebaseUpload> {
    let is_new = |codebase: &CodebaseUpload| {
        // Those that exist can have a branch in the git store.
        let name = codebase.name.as_ref();
        if !name.is_some_and(|name| names.insert(name.as_str().to_string())) {
            return false;
        }
        // Some packages share a repository. The others get a codebase with their first
        // candidate, with their own copy in the git store.
        codebase.branch_url.as_ref().is_none_or(|url| {
            let subpath = codebase.subpath.clone().unwrap_or_default();
            branches.insert((url.clone(), subpath))
        })
    };
    codebases.into_iter().filter(is_new).collect()
}

/// Create codebases for the projects that don't have any yet.
async fn create_codebases<R: Registry>(
    registry: &R,
    janitor: &Janitor,
    projects: &[Planned<'_>],
) -> Result<(), Error> {
    let known = store::codebases(&janitor.pool).await?;
    let branches = store::branches(&janitor.pool).await?;
    let mut codebases = Vec::new();
    for planned in projects {
        codebases.extend(codebase(registry, planned)?);
    }
    let new = new_codebases(codebases, known, branches.into_keys().collect());
    log::info!("{} new codebases", new.len());
    for codebases in new.chunks(100) {
        runner::upload_codebases(&janitor.client, &janitor.runner_url, codebases).await?;
    }
    Ok(())
}

/// The branch of a codebase, if that has the packaging of others as well. Those need
/// a copy with just their own.
fn shared_branch(
    codebase: &CodebaseUpload,
    name: &str,
    branches: &mut HashMap<(String, String), String>,
) -> Option<Branch> {
    let url = codebase.branch_url.clone()?;
    let is_shared = codebase.subpath.is_some() || {
        let user = branches.entry((url.clone(), String::new()));
        user.or_insert_with(|| name.to_string()) != name
    };
    is_shared.then(|| Branch {
        url,
        subpath: codebase.subpath.clone(),
    })
}

/// Decides about projects one by one, and queues candidates for them.
struct Scheduler<'a, R> {
    registry: &'a R,
    archive: &'a Archive,
    /// None if this only prints what it would do.
    janitor: Option<&'a Janitor>,
    git_store: Option<GitStore>,
    /// Newest version of each codebase in our own archive.
    packaged: HashMap<String, Version>,
    /// What Repology knows about each project.
    repology: HashMap<String, Found>,
    /// The last candidate for each project.
    queued: HashMap<String, Queued>,
    /// Codebases by branch.
    branches: HashMap<(String, String), String>,
    /// Vulnerabilities by source package.
    ranges: HashMap<String, Ranges>,
}

impl<R: Registry> Scheduler<'_, R> {
    fn codebase(&self, planned: &Planned<'_>) -> Result<Option<CodebaseName>, Error> {
        runner::codebase_name(self.registry, &planned.project.name, &planned.plan)
    }

    /// Check which vulnerabilities the latest version of a project fixes.
    async fn check_vulnerabilities(
        &self,
        planned: &Planned<'_>,
        latest: &str,
    ) -> Result<Report, Error> {
        let Planned { project, plan, .. } = planned;
        let codebase = self.codebase(planned)?;
        let ours = codebase.and_then(|codebase| self.packaged.get(codebase.as_str()));
        let packaged = packaged(ours, plan);
        let is_patched = |issue: &str| match plan {
            Plan::NewUpstream {
                source, in_debian, ..
            } => packaged == Some(in_debian) && self.archive.is_fixed(source, issue),
            _ => false,
        };
        let mut report = match R::REGISTRY.osv_ecosystem() {
            Some(ecosystem) => {
                vulnerabilities::check(&ecosystem, &project.name, packaged, latest, is_patched)
                    .await?
            }
            None => Report::default(),
        };
        if let Plan::NewUpstream {
            source, in_debian, ..
        } = plan
        {
            // The tracker doesn't know about our own packages.
            if packaged == Some(in_debian) {
                let none = Ranges::new();
                let ranges = self.ranges.get(source).unwrap_or(&none);
                let issues = self.archive.open_issues(source);
                report.add_open_issues(issues, ranges, in_debian, latest);
            }
        }
        Ok(report)
    }

    async fn decide(&self, planned: &Planned<'_>) -> Result<Decision, Error> {
        let Planned { project, plan, .. } = planned;
        let (action, version) = match plan.target() {
            Ok(target) => target,
            Err(reason) => return Ok(Decision::Skip(reason)),
        };
        let report = self.check_vulnerabilities(planned, version).await?;
        let queued = self.queued.get(&project.name);
        if let Some(decision) = not_to_queue(version, &report, queued) {
            return Ok(decision);
        }
        Ok(Decision::Queue(Factors {
            action,
            rank: project.rank,
            fixed_vulnerabilities: report.fixed,
            open_vulnerabilities: report.open,
            reverse_dependencies: self.registry.reverse_dependencies(project).await?,
        }))
    }

    /// Store what is known about a project.
    async fn record(
        &self,
        planned: &Planned<'_>,
        skip_reason: Option<SkipReason>,
    ) -> Result<(), Error> {
        let Some(janitor) = self.janitor else {
            return Ok(());
        };
        let found = self.repology.get(&planned.project.name);
        let repology_project = found.and_then(|found| found.project.as_deref());
        store::record_project::<R>(&janitor.pool, planned, skip_reason, repology_project).await
    }

    /// Take a project out of the queue.
    async fn withdraw(&self, planned: &Planned<'_>) -> Result<(), Error> {
        let (Some(janitor), Some(codebase)) = (self.janitor, self.codebase(planned)?) else {
            return Ok(());
        };
        let name = &planned.project.name;
        log::warn!("{name}: malicious; withdrawing {codebase}");
        runner::withdraw(
            &janitor.client,
            &janitor.runner_url,
            &codebase,
            &planned.plan,
        )
        .await?;
        store::forget_queued::<R>(&janitor.pool, name).await
    }

    /// Let a codebase use a copy of its packaging, if that is in a shared repository.
    async fn use_own_copy(
        &mut self,
        name: &str,
        codebase: &mut CodebaseUpload,
    ) -> Result<(), Error> {
        let Some(git_store) = &mut self.git_store else {
            return Ok(());
        };
        if let Some(branch) = shared_branch(codebase, name, &mut self.branches) {
            codebase.branch_url = Some(git_store.import(name, &branch).await?);
            codebase.subpath = None;
        }
        Ok(())
    }

    async fn queue(&mut self, planned: &Planned<'_>, factors: &Factors) -> Result<(), Error> {
        let Planned { project, plan, .. } = planned;
        let Some((mut codebase, candidate)) =
            runner::upload_for(self.registry, self.archive, &project.name, plan, factors)?
        else {
            return Ok(());
        };
        let name = candidate.codebase.as_str();
        log::info!("{name}: {} for {factors:?}", candidate.campaign);
        let (Some(janitor), Ok((_, version))) = (self.janitor, plan.target()) else {
            println!("{}\t{name}\t{plan:?}", factors.value());
            return Ok(());
        };
        match self.use_own_copy(name, &mut codebase).await {
            Err(e @ Error::NoSuchPackaging(_)) => {
                log::warn!("{}: {e}", project.name);
                let reason = SkipReason::NoPackagingBranch;
                return self.record(planned, Some(reason)).await;
            }
            result => result?,
        }
        runner::upload(&janitor.client, &janitor.runner_url, &codebase, &candidate).await?;
        store::record_queued::<R>(&janitor.pool, &project.name, version, name, factors).await
    }

    async fn schedule(&mut self, planned: &Planned<'_>) -> Result<(), Error> {
        let name = &planned.project.name;
        let decision = retry(name, || self.decide(planned)).await?;
        let skip_reason = match decision {
            Decision::Skip(reason) => Some(reason),
            Decision::Queue(_) | Decision::AlreadyQueued => None,
        };
        self.record(planned, skip_reason).await?;
        match decision {
            Decision::Queue(factors) => self.queue(planned, &factors).await,
            Decision::Skip(SkipReason::Malicious) if self.queued.contains_key(name) => {
                self.withdraw(planned).await
            }
            Decision::Skip(_) | Decision::AlreadyQueued => {
                log::debug!("{name}: {decision:?}");
                Ok(())
            }
        }
    }
}

/// Create codebases and queue candidates for projects.
async fn schedule<R: Registry>(
    registry: &R,
    janitor: Option<&Janitor>,
    git_store: Option<GitStore>,
    projects: Vec<Project>,
) -> Result<(), Error> {
    let archive = load_archive().await?;
    let Plans {
        projects,
        packaged,
        repology,
    } = make_plans(registry, &archive, janitor, projects).await?;
    let (queued, branches, ranges) = match janitor {
        Some(janitor) => {
            create_codebases(registry, janitor, &projects).await?;
            (
                store::queued::<R>(&janitor.pool).await?,
                store::branches(&janitor.pool).await?,
                repology::vulnerabilities(&janitor.pool, archive.with_open_issues()).await?,
            )
        }
        None => Default::default(),
    };
    let mut scheduler = Scheduler {
        registry,
        archive: &archive,
        janitor,
        git_store,
        packaged,
        repology,
        queued,
        branches,
        ranges,
    };
    for planned in &projects {
        scheduler
            .schedule(planned)
            .await
            .inspect_err(|_| log::error!("unable to schedule {}", planned.project.name))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        debian::{tests::package, Branch},
        registry::{CratesIo, Npm},
    };

    #[test]
    fn test_not_to_queue() {
        let queued = Queued {
            version: "1.0".to_string(),
            fixed_vulnerabilities: 0,
            open_vulnerabilities: 0,
        };
        let report = |malicious| Report {
            malicious,
            ..Default::default()
        };
        let decide = |version, malicious| not_to_queue(version, &report(malicious), Some(&queued));
        assert!(matches!(
            decide("1.0", true),
            Some(Decision::Skip(SkipReason::Malicious))
        ));
        assert!(matches!(
            decide("1.0", false),
            Some(Decision::AlreadyQueued)
        ));
        assert!(decide("1.1", false).is_none());
    }

    #[test]
    fn test_packaged() {
        let update = Plan::NewUpstream {
            source: "foo".to_string(),
            branch: Branch {
                url: "https://salsa.debian.org/debian/foo.git".to_string(),
                subpath: None,
            },
            in_debian: "1.9".to_string(),
            version: "2.0".to_string(),
        };
        let older: Version = "1.2-1~fresh1".parse().unwrap();
        let newer: Version = "1.10+dfsg-1~fresh1".parse().unwrap();
        assert_eq!(Some("1.9"), packaged(None, &update));
        assert_eq!(Some("1.9"), packaged(Some(&older), &update));
        assert_eq!(Some("1.10"), packaged(Some(&newer), &update));
        let new = Plan::Debianize {
            repository: "https://github.com/example/foo".parse().unwrap(),
            version: "2.0".to_string(),
        };
        assert_eq!(None, packaged(None, &new));
        assert_eq!(Some("1.2"), packaged(Some(&older), &new));
    }

    #[test]
    fn test_codebase() {
        let project = Project {
            name: "foo".to_string(),
            rank: 1,
            ..Default::default()
        };
        let codebase = |plan: Plan, debian: Option<&Package>| {
            let planned = Planned {
                project: project.clone(),
                debian,
                plan,
            };
            let upload = codebase(&Npm, &planned).unwrap()?;
            Some((upload.name?.into_string(), upload.branch_url, upload.value?))
        };
        let up_to_date = Plan::Skip(SkipReason::UpToDate);
        let foo = package("foo", "1.0-1", "node-foo");
        assert_eq!(
            Some((
                "foo".to_string(),
                Some("https://salsa.debian.org/debian/foo.git".to_string()),
                50
            )),
            codebase(up_to_date.clone(), Some(&foo))
        );
        let without_branch = Package {
            vcs_url: None,
            ..foo
        };
        assert_eq!(None, codebase(up_to_date, Some(&without_branch)));
        let new = Plan::Debianize {
            repository: "https://github.com/example/foo".parse().unwrap(),
            version: "1.0".to_string(),
        };
        assert_eq!(
            Some(("node-foo".to_string(), None, 100)),
            codebase(new, None)
        );
        assert_eq!(None, codebase(Plan::Skip(SkipReason::Bundled), None));
    }

    #[test]
    fn test_shared_branch() {
        let mut branches = HashMap::from([(
            ("https://example.com/ogre".to_string(), String::new()),
            "ogre-14".to_string(),
        )]);
        let mut shared = |name: &str, url: &str, subpath: Option<&str>| {
            let codebase = CodebaseUpload {
                branch_url: Some(url.to_string()),
                subpath: subpath.map(str::to_string),
                ..Default::default()
            };
            shared_branch(&codebase, name, &mut branches).is_some()
        };
        assert!(!shared("ogre-14", "https://example.com/ogre", None));
        assert!(shared("ogre-1.12", "https://example.com/ogre", None));
        assert!(!shared("boost1.90", "https://example.com/boost", None));
        assert!(shared("boost1.92", "https://example.com/boost", None));
        let debcargo_conf = "https://example.com/debcargo-conf";
        assert!(shared("rust-foo", debcargo_conf, Some("src/foo")));
    }

    #[test]
    fn test_new_codebases() {
        let codebase = |name: &str, url: Option<&str>| CodebaseUpload {
            name: Some(CodebaseName::new(name).unwrap()),
            branch_url: url.map(str::to_string),
            ..Default::default()
        };
        let new = new_codebases(
            vec![
                codebase("known", Some("https://example.com/known")),
                codebase("ogre-14", Some("https://example.com/ogre")),
                codebase("ogre-1.12", Some("https://example.com/ogre")),
                codebase("copy", Some("https://example.com/used")),
                codebase("foo", None),
                codebase("bar", None),
            ],
            HashSet::from(["known".to_string()]),
            HashSet::from([("https://example.com/used".to_string(), String::new())]),
        );
        let names = new.iter().flat_map(|codebase| &codebase.name);
        assert_eq!(
            vec!["ogre-14", "foo", "bar"],
            names.map(|name| name.as_str()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_add_unpopular() {
        let mut projects = vec![Project {
            name: "serde_json".to_string(),
            rank: 1,
            ..Default::default()
        }];
        let names = ["serde-json", "foo", "bar", "foo"].map(str::to_string);
        add_unpopular::<CratesIo>(names.into(), &mut projects);
        let projects: Vec<_> = projects.iter().map(|p| (p.name.as_str(), p.rank)).collect();
        assert_eq!(
            vec![("serde_json", 1), ("foo", 5001), ("bar", 5002)],
            projects
        );
    }

    #[test]
    fn test_skip_unpackaged() {
        let registry = CratesIo::new().unwrap();
        let debianize = Plan::Debianize {
            repository: "https://github.com/example/foo".parse().unwrap(),
            version: "1.0".to_string(),
        };
        let planned = |name: &str, plan| Planned {
            project: Project {
                name: name.to_string(),
                ..Default::default()
            },
            debian: None,
            plan,
        };
        // git-cliff is on the list of extra projects.
        let names = [
            "elsewhere",
            "ours",
            "git-cliff",
            "nowhere",
            "unknown",
            "rare",
        ];
        let mut plans: Vec<_> = names
            .iter()
            .map(|name| planned(name, debianize.clone()))
            .collect();
        plans[5].project.rank = CratesIo::LIMIT + 1;
        plans.push(planned("nowhere", Plan::Skip(SkipReason::UpToDate)));
        let ours = registry.codebase("ours").unwrap().to_string();
        let packaged = HashMap::from([(ours, "1.0-1".parse().unwrap())]);
        let found = |is_packaged| Found {
            project: None,
            is_packaged,
        };
        let repology = HashMap::from([
            ("elsewhere".to_string(), found(true)),
            ("nowhere".to_string(), found(false)),
            ("rare".to_string(), found(true)),
        ]);
        skip_unpackaged(&registry, &packaged, &repology, &mut plans).unwrap();
        let skipped = Plan::Skip(SkipReason::NotInDistributions);
        let plans: Vec<_> = plans.into_iter().map(|planned| planned.plan).collect();
        assert_eq!(
            vec![
                debianize.clone(),
                debianize.clone(),
                debianize,
                skipped.clone(),
                skipped,
                Plan::Skip(SkipReason::NotPopular),
                Plan::Skip(SkipReason::UpToDate),
            ],
            plans
        );
    }
}
