//! Finding the packages that satisfy a dependency.

use debian_control::lossy::{Relation, Relations};
use debversion::Version;

use crate::snapshot::{Snapshot, SUITES};

/// Names of the packages in dependencies.
pub fn names(depends: &Relations) -> impl Iterator<Item = &str> {
    depends.0.iter().flatten().map(|r| r.name.as_str())
}

/// Whether a dependency is satisfied by this version of the package in it.
fn is_satisfied(relation: &Relation, version: &Version) -> bool {
    relation.satisfied_by((relation.name.clone(), version.clone()))
}

/// A package that satisfies a dependency.
#[derive(Debug, PartialEq, Eq)]
pub struct Candidate<'a> {
    pub package: &'a str,
    pub version: &'a Version,
    /// Whether it has another name, and provides the one in the dependency.
    pub is_provider: bool,
}

impl Snapshot {
    /// Our packages that satisfy a dependency.
    pub fn candidates(&self, relation: &Relation) -> Vec<Candidate<'_>> {
        let candidates = self.packages.values().filter_map(|package| {
            let is_provider = package.name != relation.name;
            let is_candidate = if is_provider {
                package.provides.iter().any(|p| p.satisfies(relation))
            } else {
                is_satisfied(relation, &package.version)
            };
            is_candidate.then_some(Candidate {
                package: &package.name,
                version: &package.version,
                is_provider,
            })
        });
        candidates.collect()
    }

    /// Packages in each of Debian's suites that satisfy a dependency, or None
    /// if we don't know.
    pub fn debian_candidates<'a>(
        &'a self,
        relation: &'a Relation,
    ) -> Option<Vec<(&'static str, Vec<Candidate<'a>>)>> {
        let (versions, providers) = (self.debian.as_ref()?, self.providers.as_ref()?);
        let in_suite = |suite| {
            let named = versions.get(&relation.name, suite);
            let named = named.filter(|version| is_satisfied(relation, version));
            let named = named.map(|version| Candidate {
                package: &relation.name,
                version,
                is_provider: false,
            });
            let providers = providers
                .get(&relation.name, suite)
                .filter(|provider| provider.provided.satisfies(relation))
                .map(|provider| Candidate {
                    package: &provider.package,
                    version: &provider.version,
                    is_provider: true,
                });
            named.into_iter().chain(providers).collect()
        };
        Some(SUITES.map(|suite| (suite, in_suite(suite))).into())
    }

    /// Whether any of our packages has a dependency on this name, since only
    /// those are looked up in Debian.
    pub fn is_dependency(&self, name: &str) -> bool {
        let mut depends = self.packages.values().filter_map(|p| p.depends.as_ref());
        depends.any(|depends| names(depends).any(|n| n == name))
    }
}
