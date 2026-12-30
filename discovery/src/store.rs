//! The upstream_project table in the janitor's database.

use crate::{
    plan::{Planned, SkipReason},
    registry::{Project, Registry},
    value::Factors,
    vulnerabilities::Report,
    Error,
};
use debversion::Version;
use libversion::version_compare2;
use sqlx::PgPool;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// Create the table if it doesn't exist yet.
pub async fn migrate(pool: &PgPool) -> Result<(), Error> {
    sqlx::raw_sql(include_str!("schema.sql"))
        .execute(pool)
        .await?;
    Ok(())
}

/// The last candidate for a project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Queued {
    pub version: String,
    pub fixed_vulnerabilities: i32,
    pub open_vulnerabilities: i32,
}

impl Queued {
    /// Whether this is for the same version, and that hasn't become more urgent.
    pub fn is_current(&self, version: &str, report: &Report) -> bool {
        self.version == version
            && i64::from(report.fixed) <= self.fixed_vulnerabilities.into()
            && i64::from(report.open) <= self.open_vulnerabilities.into()
    }
}

/// The last candidate for each project that has had one.
pub async fn queued<R: Registry>(pool: &PgPool) -> Result<HashMap<String, Queued>, Error> {
    let rows: Vec<(String, String, i32, i32)> = sqlx::query_as(
        "SELECT name, queued_version, coalesce(fixed_vulnerabilities, 0), \
         coalesce(open_vulnerabilities, 0) FROM upstream_project \
         WHERE registry = $1 AND queued_version IS NOT NULL",
    )
    .bind(R::REGISTRY.slug())
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(name, version, fixed_vulnerabilities, open_vulnerabilities)| {
                let queued = Queued {
                    version,
                    fixed_vulnerabilities,
                    open_vulnerabilities,
                };
                (name, queued)
            },
        )
        .collect())
}

/// Newest version of each codebase in our own archive.
pub async fn packaged_versions(pool: &PgPool) -> Result<HashMap<String, Version>, Error> {
    let rows: Vec<(String, Version)> = sqlx::query_as(
        "SELECT codebase, max(version) FROM debian_build JOIN run ON run.id = run_id \
         WHERE distribution = 'freshdebs' AND result_code = 'success' GROUP BY codebase",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Update the list of the most popular projects.
pub async fn record_ranks<R: Registry>(pool: &PgPool, projects: &[Project]) -> Result<(), Error> {
    // In a transaction now() is the same for all of them.
    let mut transaction = pool.begin().await?;
    for project in projects {
        sqlx::query(
            "INSERT INTO upstream_project \
             (registry, name, rank, downloads, repository_url, reverse_dependencies, ranked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, now()) \
             ON CONFLICT (registry, name) DO UPDATE SET \
               rank = EXCLUDED.rank, downloads = EXCLUDED.downloads, \
               repository_url = coalesce(EXCLUDED.repository_url, upstream_project.repository_url), \
               reverse_dependencies = \
                 coalesce(EXCLUDED.reverse_dependencies, upstream_project.reverse_dependencies), \
               ranked_at = EXCLUDED.ranked_at",
        )
        .bind(R::REGISTRY.slug())
        .bind(&project.name)
        .bind(project.rank as i32)
        .bind(project.downloads)
        .bind(&project.repository)
        .bind(project.reverse_dependencies.map(|n| n as i64))
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(())
}

/// The most popular projects, and others that we have packages for.
pub async fn projects<R: Registry>(pool: &PgPool) -> Result<Vec<Project>, Error> {
    type Row = (String, i32, i64, Option<String>, Option<i64>);
    let rows: Vec<Row> = sqlx::query_as(
        "WITH project AS (SELECT * FROM upstream_project WHERE registry = $1) \
         SELECT name, rank, downloads, repository_url, reverse_dependencies FROM project \
         WHERE ranked_at = (SELECT max(ranked_at) FROM project) OR codebase IN ( \
           SELECT codebase FROM run JOIN debian_build ON run.id = run_id \
           WHERE distribution = 'freshdebs' AND result_code = 'success') \
         ORDER BY rank, name",
    )
    .bind(R::REGISTRY.slug())
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(name, rank, downloads, repository, reverse_dependencies)| Project {
                name,
                rank: rank as u32,
                downloads,
                repository,
                reverse_dependencies: reverse_dependencies.map(|n| n as u64),
                ..Default::default()
            },
        )
        .collect())
}

/// Source packages in Debian that other registries take care of.
pub async fn sources_of_others<R: Registry>(pool: &PgPool) -> Result<HashSet<String>, Error> {
    let sources: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        // Projects that are no longer popular aren't looked at anymore.
        "SELECT debian_source, debian_version, version FROM upstream_project \
         WHERE registry <> $1 AND debian_source IS NOT NULL \
         AND (skip_reason IS NULL OR skip_reason = $2) \
         AND last_seen > now() - interval '8 days'",
    )
    .bind(R::REGISTRY.slug())
    .bind(SkipReason::UpToDate.as_str())
    .fetch_all(pool)
    .await?;
    // If Debian has something newer, that didn't come from the registry.
    let is_from_registry = |debian: &Option<String>, latest: &Option<String>| {
        let (Some(debian), Some(latest)) = (debian, latest) else {
            return true;
        };
        version_compare2(debian, latest) != Ordering::Greater
    };
    Ok(sources
        .into_iter()
        .filter(|(_, debian, latest)| is_from_registry(debian, latest))
        .map(|(source, _, _)| source)
        .collect())
}

/// Names of the codebases that the janitor knows.
pub async fn codebases(pool: &PgPool) -> Result<HashSet<String>, Error> {
    let names: Vec<String> =
        sqlx::query_scalar("SELECT name::text FROM codebase WHERE name IS NOT NULL")
            .fetch_all(pool)
            .await?;
    Ok(names.into_iter().collect())
}

/// The codebase for each branch and subpath. The janitor allows only one.
pub async fn branches(pool: &PgPool) -> Result<HashMap<(String, String), String>, Error> {
    let branches: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT branch_url, coalesce(subpath, ''), name::text FROM codebase \
         WHERE branch_url IS NOT NULL AND name IS NOT NULL",
    )
    .fetch_all(pool)
    .await?;
    Ok(branches
        .into_iter()
        .map(|(url, subpath, name)| ((url, subpath), name))
        .collect())
}

/// Record the latest version of a project, and why it is skipped if it is.
pub async fn record_project<R: Registry>(
    pool: &PgPool,
    Planned {
        project, debian, ..
    }: &Planned<'_>,
    skip_reason: Option<SkipReason>,
    repology_project: Option<&str>,
) -> Result<(), Error> {
    sqlx::query(
        // Projects can be there because of others that need them, without a rank.
        "INSERT INTO upstream_project \
           (registry, name, version, repository_url, debian_source, debian_version, \
            skip_reason, rank, downloads, repology_project) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         ON CONFLICT (registry, name) DO UPDATE SET \
           version = EXCLUDED.version, repository_url = EXCLUDED.repository_url, \
           debian_source = EXCLUDED.debian_source, debian_version = EXCLUDED.debian_version, \
           skip_reason = EXCLUDED.skip_reason, \
           repology_project = EXCLUDED.repology_project, last_seen = now()",
    )
    .bind(R::REGISTRY.slug())
    .bind(&project.name)
    .bind(&project.version)
    .bind(&project.repository)
    .bind(debian.map(|p| &p.source))
    .bind(debian.map(|p| p.upstream_version()))
    .bind(skip_reason.map(|r| r.as_str()))
    .bind(project.rank as i32)
    .bind(project.downloads)
    .bind(repology_project)
    .execute(pool)
    .await?;
    Ok(())
}

/// Record that a candidate for a project was uploaded.
pub async fn record_queued<R: Registry>(
    pool: &PgPool,
    project: &str,
    version: &str,
    codebase: &str,
    factors: &Factors,
) -> Result<(), Error> {
    sqlx::query(
        "UPDATE upstream_project SET queued_version = $3, codebase = $4, value = $5, \
         fixed_vulnerabilities = $6, reverse_dependencies = $7, open_vulnerabilities = $8 \
         WHERE registry = $1 AND name = $2",
    )
    .bind(R::REGISTRY.slug())
    .bind(project)
    .bind(version)
    .bind(codebase)
    .bind(factors.value())
    .bind(factors.fixed_vulnerabilities as i32)
    .bind(factors.reverse_dependencies.map(|n| n as i64))
    .bind(factors.open_vulnerabilities as i32)
    .execute(pool)
    .await?;
    Ok(())
}

/// Record that there is no candidate for a project any more.
pub async fn forget_queued<R: Registry>(pool: &PgPool, project: &str) -> Result<(), Error> {
    sqlx::query(
        "UPDATE upstream_project SET queued_version = NULL WHERE registry = $1 AND name = $2",
    )
    .bind(R::REGISTRY.slug())
    .bind(project)
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_current() {
        let queued = Queued {
            version: "1.0".to_string(),
            fixed_vulnerabilities: 1,
            open_vulnerabilities: 1,
        };
        let report = |fixed, open| Report {
            fixed,
            open,
            ..Default::default()
        };
        assert!(queued.is_current("1.0", &report(1, 1)));
        assert!(queued.is_current("1.0", &report(0, 0)));
        assert!(!queued.is_current("1.0", &report(2, 1)));
        assert!(!queued.is_current("1.0", &report(1, 2)));
        assert!(!queued.is_current("1.1", &report(1, 1)));
    }
}
