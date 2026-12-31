//! Looking up what is happening with an upstream project.

use std::collections::BTreeMap;

use askama::Template;

use crate::archive::Package;
use crate::attempts::{Attempts, LastAttempt, Outcome};
use crate::plans::Plans;
use crate::snapshot::Snapshot;
use crate::upstream::Project;

#[derive(Template)]
#[template(path = "status.html")]
pub(crate) struct StatusTemplate<'a> {
    pub query: &'a str,
    /// Absent if this could not be looked up.
    pub matches: Option<Vec<Match<'a>>>,
}

/// Most projects to show for a search.
const MAX_RESULTS: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Building,
    /// Has the position in the queue.
    Planned(u32),
    Packaged,
    NothingToDo,
    Failed,
    /// The last attempt was too long ago to know what came of it.
    Tried,
    /// There is nothing to package.
    NotPlanned,
}

impl State {
    pub(crate) fn new(codebase: &str, plans: &Plans, attempts: &Attempts) -> Self {
        let plan = plans.plans.get(codebase);
        if plans.active.contains(codebase) {
            return State::Building;
        }
        if let Some(position) = plan.and_then(|plan| plan.position) {
            return State::Planned(position);
        }
        let Some(last) = attempts.last.get(codebase) else {
            return match plan {
                Some(_) => State::Tried,
                None => State::NotPlanned,
            };
        };
        match &last.result {
            Ok(Outcome::Created | Outcome::Updated) => State::Packaged,
            Ok(Outcome::NothingToDo) => State::NothingToDo,
            Err(_) => State::Failed,
        }
    }

    /// Its name in the metrics.
    pub(crate) fn slug(&self) -> &'static str {
        match self {
            State::Building => "building",
            State::Planned(_) => "planned",
            State::Packaged => "packaged",
            State::NothingToDo => "nothing-to-do",
            State::Failed => "failed",
            State::Tried => "tried",
            State::NotPlanned => "not-planned",
        }
    }
}

/// A project that matches a search.
pub(crate) struct Match<'a> {
    codebase: &'a str,
    project: &'a Project,
    /// Our packages for it.
    packages: Vec<&'a Package>,
    /// The version that is planned, or that was packaged last.
    version: Option<&'a str>,
    state: State,
    last: Option<&'a LastAttempt>,
}

/// How well something matches a search; the best comes first.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Quality {
    Exact,
    Prefix,
    Substring,
}

/// Registries differ in whether they care about case and underscores.
fn normalize(name: &str) -> String {
    name.trim().to_lowercase().replace('_', "-")
}

fn quality(name: &str, query: &str) -> Option<Quality> {
    let name = normalize(name);
    if name == query {
        Some(Quality::Exact)
    } else if name.starts_with(query) {
        Some(Quality::Prefix)
    } else {
        name.contains(query).then_some(Quality::Substring)
    }
}

/// Find projects by their own name, or by the name of a source or binary package.
/// None if we don't know the projects or what is planned for them.
pub(crate) fn search<'a>(snapshot: &'a Snapshot, query: &str) -> Option<Vec<Match<'a>>> {
    let projects = snapshot.projects.as_ref()?;
    let plans = snapshot.plans.as_ref()?;
    let attempts = snapshot.attempts.as_ref()?;
    let query = normalize(query);
    if query.is_empty() {
        return Some(Vec::new());
    }
    let mut packages = BTreeMap::<&str, Vec<&Package>>::new();
    for package in snapshot.packages.values() {
        packages.entry(&package.codebase).or_default().push(package);
    }
    let mut matches: Vec<(Quality, Match)> = projects
        .iter()
        .filter_map(|(codebase, project)| {
            let packages = packages.get(codebase.as_str());
            let packages = packages.map(Vec::as_slice).unwrap_or_default();
            let quality = [codebase, &project.name]
                .into_iter()
                .chain(packages.iter().map(|package| &package.name))
                .filter_map(|name| quality(name, &query))
                .min()?;
            let found = Match {
                codebase,
                project,
                packages: packages.to_vec(),
                version: plans
                    .plans
                    .get(codebase)
                    .and_then(|plan| plan.version.as_deref()),
                state: State::new(codebase, plans, attempts),
                last: attempts.last.get(codebase),
            };
            Some((quality, found))
        })
        .collect();
    matches.sort_by(|(a, _), (b, _)| a.cmp(b));
    Some(matches.into_iter().map(|(_, found)| found).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quality() {
        assert_eq!(quality("Foo_Bar", "foo-bar"), Some(Quality::Exact));
        assert_eq!(quality("foo-bar", "foo"), Some(Quality::Prefix));
        assert_eq!(quality("python-foo", "foo"), Some(Quality::Substring));
        assert_eq!(quality("bar", "foo"), None);
    }
}
