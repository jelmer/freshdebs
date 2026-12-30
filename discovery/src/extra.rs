//! Projects that are packaged whether or not they are popular.

use crate::{registry::Project, Error};
use freshdebs_common::registry::Registry;
use std::collections::BTreeMap;

const PROJECTS: &str = include_str!("../extra-projects.toml");

/// Names of projects, by the slug of their registry.
fn parse(list: &str) -> Result<BTreeMap<String, Vec<String>>, Error> {
    toml::from_str(list).map_err(|e| Error::parse("extra projects", e))
}

/// Add the extra projects of a registry after the most popular ones.
pub fn add(registry: Registry, projects: &mut Vec<Project>) -> Result<(), Error> {
    add_from(PROJECTS, registry, projects)
}

/// Names of the extra projects of a registry.
pub fn names(registry: Registry) -> Result<Vec<String>, Error> {
    Ok(parse(PROJECTS)?.remove(registry.slug()).unwrap_or_default())
}

fn add_from(list: &str, registry: Registry, projects: &mut Vec<Project>) -> Result<(), Error> {
    let names = parse(list)?.remove(registry.slug()).unwrap_or_default();
    for name in names {
        if projects.iter().any(|project| project.name == name) {
            continue;
        }
        projects.push(Project {
            name,
            rank: projects.last().map_or(0, |project| project.rank) + 1,
            ..Default::default()
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registries() {
        for registry in parse(PROJECTS).unwrap().keys() {
            assert!(Registry::from_slug(registry).is_some(), "{registry}");
        }
    }

    #[test]
    fn test_add() {
        let list = r#"pypi = ["popular", "extra"]
npm = ["other"]"#;
        let popular = Project {
            name: "popular".to_string(),
            rank: 7,
            downloads: 10,
            ..Default::default()
        };
        let mut projects = vec![popular.clone()];
        add_from(list, Registry::PyPI, &mut projects).unwrap();
        let extra = Project {
            name: "extra".to_string(),
            rank: 8,
            ..Default::default()
        };
        assert_eq!(projects, [popular, extra]);
    }
}
