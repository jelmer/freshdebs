//! What Repology calls the projects that we package.

use sqlx::PgPool;
use url::Url;

/// A project in Repology, and the janitor's codebase for it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Project {
    pub codebase: String,
    pub name: String,
}

impl Project {
    /// Page with the versions in all distributions.
    pub fn url(&self) -> Url {
        let mut url = Url::parse("https://repology.org/project/").expect("is a valid URL");
        url.path_segments_mut()
            .expect("is not opaque")
            .pop_if_empty()
            .extend([self.name.as_str(), "versions"]);
        url
    }
}

/// Load the projects that discovery has found in Repology.
pub async fn projects(janitor: &PgPool) -> sqlx::Result<Vec<Project>> {
    sqlx::query_as(
        "SELECT DISTINCT codebase, repology_project AS name FROM upstream_project \
         WHERE codebase IS NOT NULL AND repology_project IS NOT NULL ORDER BY codebase, name",
    )
    .fetch_all(janitor)
    .await
}
