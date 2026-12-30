//! What other distributions package, according to Repology.
//!
//! The dumps of its database are much larger than what we need from them, so only
//! the names of projects, the distributions that have them, the repositories that
//! they come from and the versions that are vulnerable go into our database.

use crate::{
    registry::{Project, Registry},
    repository, store,
    vulnerabilities::{Range, Ranges},
    Error, HTTP,
};
use freshdebs_common::registry as common;
use futures::TryStreamExt;
use indexmap::IndexSet;
use serde::de::IgnoredAny;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, BufReader};
use tokio_util::io::StreamReader;
use url::Url;

const DUMP_URL: &str = "https://dumps.repology.org/repology-database-dump-latest.sql.zst";

/// Collections that anybody can add packages to, and those with installers for
/// Windows. Being in there doesn't mean that a distribution has reviewed something.
const NOT_DISTRIBUTIONS: &[&str] = &[
    "appget",
    "aur",
    "baulk",
    "buckaroo",
    "chaotic-aur",
    "chocolatey",
    "gentoo_ovl_guru",
    "just-install",
    "mpr",
    "noir",
    "npackd_stable",
    "npackd_stable64",
    "npackd_unstable",
    "pacstall",
    "scoop",
    "tur",
    "vaur",
    "wakemeops",
    "winget",
    "xrepo",
];

/// Links to where upstream is, rather than to e.g. the packaging: the homepage,
/// download, repository and issue tracker.
const UPSTREAM_LINKS: std::ops::RangeInclusive<u32> = 0..=3;

/// The tables that have what we need.
const TABLES: &[&str] = &[
    "cves",
    "links",
    "manual_cpes",
    "packages",
    "project_cpe",
    "repositories",
];

/// Number of rows to insert at once.
const CHUNK: usize = 10_000;

/// Undo the escaping that PostgreSQL does for COPY; None for null.
fn unescape(field: &str) -> Result<Option<String>, Error> {
    if field == r"\N" {
        return Ok(None);
    }
    let mut ret = String::with_capacity(field.len());
    let mut chars = field.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            ret.push(c);
            continue;
        }
        ret.push(match chars.next() {
            Some('t') => '\t',
            Some('n') => '\n',
            Some('r') => '\r',
            Some('b') => '\u{8}',
            Some('f') => '\u{c}',
            Some('v') => '\u{b}',
            Some('\\') => '\\',
            other => {
                return Err(Error::parse(
                    "Repology dump",
                    format!("unknown escape {other:?}"),
                ))
            }
        });
    }
    Ok(Some(ret))
}

/// The start of the data of a table.
struct Table {
    name: String,
    columns: Vec<String>,
}

impl Table {
    /// Parse "COPY repology.links (id, url) FROM stdin;".
    fn parse(line: &str) -> Option<Self> {
        let (name, rest) = line.strip_prefix("COPY repology.")?.split_once(" (")?;
        let (columns, _) = rest.split_once(") FROM stdin;")?;
        Some(Self {
            name: name.to_string(),
            columns: columns.split(", ").map(str::to_string).collect(),
        })
    }

    fn get<'a>(&self, row: &[&'a str], column: &str) -> Result<&'a str, Error> {
        let index = self.columns.iter().position(|c| c == column);
        index
            .and_then(|index| row.get(index).copied())
            .ok_or_else(|| {
                Error::parse(
                    "Repology dump",
                    format!("{} has no column {column}", self.name),
                )
            })
    }
}

/// A product that has a vulnerability: the fields of its name in the list of
/// vulnerabilities, and then the range of versions.
#[derive(serde::Deserialize)]
#[rustfmt::skip]
struct Match(
    String, String,
    IgnoredAny, IgnoredAny, IgnoredAny, IgnoredAny, IgnoredAny, IgnoredAny,
    Option<String>, Option<String>, bool, bool,
);

/// What we need from a dump. The large collections have indexes rather than names.
#[derive(Default)]
struct Dump {
    repositories: IndexSet<String>,
    projects: IndexSet<String>,
    urls: IndexSet<String>,
    /// Links to repositories, by id.
    links: HashMap<u32, usize>,
    /// Links to pages on registries, by id.
    pages: HashMap<u32, (common::Registry, String)>,
    /// Projects and the repositories that have them.
    packages: HashSet<(usize, usize)>,
    /// URLs, projects that have them as upstream, and the repository that says so.
    upstreams: HashSet<(usize, usize, usize)>,
    /// Registry, name in there and project.
    names: Vec<(common::Registry, String, usize)>,
    distributions: HashSet<String>,
    /// Identifiers of vulnerabilities.
    cves: IndexSet<String>,
    /// Vulnerable versions of products, by vendor and name.
    vulnerable: HashMap<(String, String), Vec<(usize, Range)>>,
    /// Projects and the products that those are in the list of vulnerabilities.
    products: HashSet<(String, (String, String))>,
}

impl Dump {
    async fn read(mut input: impl AsyncBufRead + Unpin) -> Result<Self, Error> {
        let mut ret = Self::default();
        let mut table = None;
        let mut line = Vec::new();
        loop {
            line.clear();
            if input.read_until(b'\n', &mut line).await? == 0 {
                break;
            }
            // Other tables have lines that aren't worth decoding.
            let wanted = table.is_some() || line.starts_with(b"COPY ");
            if !wanted {
                continue;
            }
            let line = std::str::from_utf8(&line)
                .map_err(|e| Error::parse("Repology dump", e))?
                .trim_end_matches('\n');
            match &table {
                None => {
                    table =
                        Table::parse(line).filter(|table| TABLES.contains(&table.name.as_str()));
                }
                Some(_) if line == r"\." => table = None,
                Some(table) => ret.add(table, &line.split('\t').collect::<Vec<_>>())?,
            }
        }
        if ret.upstreams.is_empty() || ret.names.is_empty() || ret.distributions.is_empty() {
            return Err(Error::parse("Repology dump", "it is incomplete"));
        }
        Ok(ret)
    }

    fn add(&mut self, table: &Table, row: &[&str]) -> Result<(), Error> {
        match table.name.as_str() {
            "links" => self.add_link(table, row),
            "packages" => self.add_package(table, row),
            "cves" => self.add_cve(table, row),
            "manual_cpes" | "project_cpe" => self.add_product(table, row),
            _ => self.add_repository(table, row),
        }
    }

    fn add_link(&mut self, table: &Table, row: &[&str]) -> Result<(), Error> {
        let Some(url) = unescape(table.get(row, "url")?)? else {
            return Ok(());
        };
        let id = || {
            let id = table.get(row, "id")?;
            id.parse().map_err(|e| Error::parse("link id", e))
        };
        if let Some(url) = repository::containing(&url) {
            let (index, _) = self.urls.insert_full(url.into());
            self.links.insert(id()?, index);
        } else if let Some(page) = Url::parse(&url).ok().and_then(common::Project::from_url) {
            // For the others Repology has the registry itself.
            if page.registry.repology_repository().is_none() {
                self.pages.insert(id()?, (page.registry, page.name));
            }
        }
        Ok(())
    }

    fn add_package(&mut self, table: &Table, row: &[&str]) -> Result<(), Error> {
        let field = |column| unescape(table.get(row, column)?);
        let (Some(repository), Some(project)) = (field("repo")?, field("effname")?) else {
            return Err(Error::parse("Repology dump", "package without a name"));
        };
        let (project, _) = self.projects.insert_full(project);
        let registry = common::Registry::ALL
            .into_iter()
            .find(|registry| registry.repology_repository() == Some(repository.as_str()));
        if let Some(registry) = registry {
            if let Some(name) = field("srcname")? {
                self.names.push((registry, name, project));
            }
            if registry != common::Registry::Other {
                return Ok(());
            }
        }
        let (repository, _) = self.repositories.insert_full(repository);
        self.packages.insert((project, repository));
        let Some(links) = field("links")? else {
            return Ok(());
        };
        // Some have the fragment of the URL as well.
        let links: Vec<Vec<serde_json::Value>> =
            serde_json::from_str(&links).map_err(|e| Error::parse("links of package", e))?;
        for link in links {
            let number = |index: usize| {
                let number = link.get(index).and_then(serde_json::Value::as_u64);
                number
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| Error::parse("links of package", format!("{link:?}")))
            };
            if UPSTREAM_LINKS.contains(&number(0)?) {
                let id = number(1)?;
                if let Some(url) = self.links.get(&id) {
                    self.upstreams.insert((*url, project, repository));
                }
                if let Some((registry, name)) = self.pages.get(&id) {
                    self.names.push((*registry, name.clone(), project));
                }
            }
        }
        Ok(())
    }

    fn add_product(&mut self, table: &Table, row: &[&str]) -> Result<(), Error> {
        let field = |column| unescape(table.get(row, column)?);
        if let (Some(project), Some(vendor), Some(product)) = (
            field("effname")?,
            field("cpe_vendor")?,
            field("cpe_product")?,
        ) {
            self.products.insert((project, (vendor, product)));
        }
        Ok(())
    }

    fn add_cve(&mut self, table: &Table, row: &[&str]) -> Result<(), Error> {
        let field = |column| unescape(table.get(row, column)?);
        let (Some(cve), Some(matches)) = (field("cve_id")?, field("matches")?) else {
            return Ok(());
        };
        let (cve, _) = self.cves.insert_full(cve);
        let matches: Vec<Match> = serde_json::from_str(&matches)
            .map_err(|e| Error::parse("matches of vulnerability", e))?;
        for Match(vendor, product, _, _, _, _, _, _, start, end, start_excluded, end_excluded) in
            matches
        {
            let range = Range {
                start_version: start,
                end_version: end,
                start_excluded,
                end_excluded,
            };
            let ranges = self.vulnerable.entry((vendor, product)).or_default();
            ranges.push((cve, range));
        }
        Ok(())
    }

    /// Vulnerable versions of the projects that are in Debian.
    fn vulnerabilities(&self) -> HashSet<(&str, &str, &Range)> {
        let in_debian: HashSet<&str> = self
            .names
            .iter()
            .filter(|(registry, _, _)| registry.is_other())
            .map(|(_, _, project)| self.projects[*project].as_str())
            .collect();
        let products = self.products.iter();
        products
            .filter(|(project, _)| in_debian.contains(project.as_str()))
            .flat_map(|(project, product)| {
                let ranges = self.vulnerable.get(product).into_iter().flatten();
                ranges.map(|(cve, range)| (project.as_str(), self.cves[*cve].as_str(), range))
            })
            .collect()
    }

    fn add_repository(&mut self, table: &Table, row: &[&str]) -> Result<(), Error> {
        #[derive(serde::Deserialize)]
        struct Metadata {
            r#type: String,
        }
        let field = |column| unescape(table.get(row, column)?);
        // Repositories that were removed long ago have no metadata.
        let (Some(name), Some(metadata)) = (field("name")?, field("metadata")?) else {
            return Ok(());
        };
        let metadata: Metadata = serde_json::from_str(&metadata)
            .map_err(|e| Error::parse("metadata of repository", e))?;
        if metadata.r#type == "repository" && !NOT_DISTRIBUTIONS.contains(&name.as_str()) {
            self.distributions.insert(name);
        }
        Ok(())
    }

    fn is_distribution(&self, repository: usize) -> bool {
        self.distributions.contains(&self.repositories[repository])
    }

    /// Names of the distributions that have each project.
    fn packaged(&self) -> BTreeMap<&str, Vec<&str>> {
        let mut ret: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (project, repository) in &self.packages {
            if self.is_distribution(*repository) {
                let distributions = ret.entry(self.projects[*project].as_str()).or_default();
                distributions.push(&self.repositories[*repository]);
            }
        }
        for distributions in ret.values_mut() {
            distributions.sort_unstable();
        }
        ret
    }

    /// Repositories and the projects that distributions package from them.
    fn sources(&self) -> HashSet<(&str, &str)> {
        let upstreams = self.upstreams.iter();
        upstreams
            .filter(|(_, _, repository)| self.is_distribution(*repository))
            .map(|(url, project, _)| (self.urls[*url].as_str(), self.projects[*project].as_str()))
            .collect()
    }

    /// The registry, name and project of each name, with how the registry spells it.
    fn names(&self) -> BTreeMap<(&str, String, &str), &str> {
        let names = self.names.iter();
        names
            .map(|(registry, name, project)| {
                let slug: &'static str = registry.slug();
                let project = self.projects[*project].as_str();
                (
                    (slug, registry.normalize_name(name), project),
                    name.as_str(),
                )
            })
            .collect()
    }

    /// Replace what is in the database.
    async fn store(&self, pool: &PgPool) -> Result<(), Error> {
        let packaged: Vec<_> = self.packaged().into_iter().collect();
        let sources: Vec<_> = self.sources().into_iter().collect();
        let names: Vec<_> = self.names().into_iter().collect();
        let vulnerabilities: Vec<_> = self.vulnerabilities().into_iter().collect();
        log::info!(
            "{} projects in {} distributions, {} repositories, {} names on registries, \
             {} vulnerable ranges",
            packaged.len(),
            self.distributions.len(),
            sources.len(),
            names.len(),
            vulnerabilities.len()
        );
        let mut transaction = pool.begin().await?;
        sqlx::raw_sql(
            "TRUNCATE repology_project, repology_repository, repology_name, \
             repology_vulnerability",
        )
        .execute(&mut *transaction)
        .await?;
        for rows in packaged.chunks(CHUNK) {
            let projects: Vec<&str> = rows.iter().map(|(project, _)| *project).collect();
            // PostgreSQL has no arrays of arrays with different lengths.
            let distributions: Vec<String> = rows.iter().map(|(_, d)| d.join(" ")).collect();
            sqlx::query(
                "INSERT INTO repology_project (name, distributions) \
                 SELECT name, string_to_array(distributions, ' ') \
                 FROM unnest($1::text[], $2::text[]) AS t (name, distributions)",
            )
            .bind(projects)
            .bind(distributions)
            .execute(&mut *transaction)
            .await?;
        }
        for rows in sources.chunks(CHUNK) {
            let (urls, projects): (Vec<&str>, Vec<&str>) = rows.iter().copied().unzip();
            sqlx::query(
                "INSERT INTO repology_repository (url, project) \
                 SELECT * FROM unnest($1::text[], $2::text[])",
            )
            .bind(urls)
            .bind(projects)
            .execute(&mut *transaction)
            .await?;
        }
        for rows in names.chunks(CHUNK) {
            let registries: Vec<&str> = rows.iter().map(|row| row.0 .0).collect();
            let names: Vec<&str> = rows.iter().map(|row| row.0 .1.as_str()).collect();
            let projects: Vec<&str> = rows.iter().map(|row| row.0 .2).collect();
            let spellings: Vec<&str> = rows.iter().map(|row| row.1).collect();
            sqlx::query(
                "INSERT INTO repology_name (registry, name, project, spelling) \
                 SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[])",
            )
            .bind(registries)
            .bind(names)
            .bind(projects)
            .bind(spellings)
            .execute(&mut *transaction)
            .await?;
        }
        for rows in vulnerabilities.chunks(CHUNK) {
            let projects: Vec<&str> = rows.iter().map(|row| row.0).collect();
            let cves: Vec<&str> = rows.iter().map(|row| row.1).collect();
            let starts: Vec<_> = rows.iter().map(|row| &row.2.start_version).collect();
            let ends: Vec<_> = rows.iter().map(|row| &row.2.end_version).collect();
            let start_excluded: Vec<bool> = rows.iter().map(|row| row.2.start_excluded).collect();
            let end_excluded: Vec<bool> = rows.iter().map(|row| row.2.end_excluded).collect();
            sqlx::query(
                "INSERT INTO repology_vulnerability \
                 (project, cve, start_version, end_version, start_excluded, end_excluded) \
                 SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], \
                   $5::boolean[], $6::boolean[])",
            )
            .bind(projects)
            .bind(cves)
            .bind(starts)
            .bind(ends)
            .bind(start_excluded)
            .bind(end_excluded)
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        Ok(())
    }
}

#[derive(clap::Args, Debug)]
pub struct Options {
    /// Database of the janitor; the password comes from PGPASSWORD
    #[arg(long, default_value = "postgresql://janitor@localhost:5432/janitor")]
    database_url: String,

    /// Where to download the dump from
    #[arg(long, default_value = DUMP_URL)]
    url: Url,

    /// Read a dump that was downloaded already
    #[arg(long, conflicts_with = "url")]
    file: Option<PathBuf>,
}

/// Import a dump.
pub async fn run(options: Options) -> Result<(), Error> {
    let pool = PgPool::connect(&options.database_url).await?;
    store::migrate(&pool).await?;
    if let Some(path) = options.file {
        return import(&pool, BufReader::new(tokio::fs::File::open(path).await?)).await;
    }
    let response = HTTP.get(options.url).send().await?.error_for_status()?;
    let stream = response.bytes_stream().map_err(std::io::Error::other);
    import(&pool, StreamReader::new(stream)).await
}

/// Read a dump, and put what we need from it in the database.
async fn import(pool: &PgPool, dump: impl AsyncBufRead + Unpin) -> Result<(), Error> {
    let mut decoder = async_compression::tokio::bufread::ZstdDecoder::new(dump);
    decoder.multiple_members(true);
    let input = BufReader::with_capacity(1 << 20, decoder);
    Dump::read(input).await?.store(pool).await
}

/// Names of the projects on a registry that Debian has a package for.
pub async fn names_in_debian<R: Registry>(pool: &PgPool) -> Result<Vec<String>, Error> {
    let names = sqlx::query_scalar(
        "SELECT DISTINCT name.spelling FROM repology_name name \
         JOIN repology_name debian USING (project) \
         WHERE name.registry = $1 AND debian.registry = $2 ORDER BY name.spelling",
    )
    .bind(R::REGISTRY.slug())
    .bind(common::Registry::Other.slug())
    .fetch_all(pool)
    .await?;
    Ok(names)
}

/// Vulnerable versions of source packages in Debian, by the name of the package.
pub async fn vulnerabilities(
    pool: &PgPool,
    sources: Vec<&str>,
) -> Result<HashMap<String, Ranges>, Error> {
    #[derive(sqlx::FromRow)]
    struct Row {
        name: String,
        cve: String,
        #[sqlx(flatten)]
        range: Range,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT name, cve, start_version, end_version, start_excluded, end_excluded \
         FROM repology_vulnerability JOIN repology_name USING (project) \
         WHERE registry = $1 AND name = ANY($2)",
    )
    .bind(common::Registry::Other.slug())
    .bind(sources)
    .fetch_all(pool)
    .await?;
    let mut ret: HashMap<String, Ranges> = HashMap::new();
    for Row { name, cve, range } in rows {
        let ranges = ret.entry(name).or_default();
        ranges.entry(cve).or_default().push(range);
    }
    Ok(ret)
}

/// What Repology knows about a project.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// What it is called there.
    pub project: Option<String>,
    /// Whether a distribution has it.
    pub is_packaged: bool,
}

/// Look up projects by name.
pub async fn find<R: Registry>(
    pool: &PgPool,
    projects: &[&Project],
) -> Result<HashMap<String, Found>, Error> {
    let is_imported: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM repology_project)")
        .fetch_one(pool)
        .await?;
    // Otherwise it would look as if no distribution has anything.
    if !is_imported {
        return Err(Error::NoRepology);
    }
    let names = projects
        .iter()
        .map(|project| R::REGISTRY.normalize_name(&project.name));
    let rows: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT n.name, n.project, p.name IS NOT NULL FROM repology_name n \
         LEFT JOIN repology_project p ON p.name = n.project \
         WHERE registry = $1 AND n.name = ANY($2) ORDER BY n.project",
    )
    .bind(R::REGISTRY.slug())
    .bind(names.collect::<Vec<_>>())
    .fetch_all(pool)
    .await?;
    let mut by_name: HashMap<String, Vec<Found>> = HashMap::new();
    for (name, project, is_packaged) in rows {
        by_name.entry(name).or_default().push(Found {
            project: Some(project),
            is_packaged,
        });
    }

    let urls = projects.iter().filter_map(|project| upstream(project));
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT url, project FROM repology_repository WHERE url = ANY($1) ORDER BY project",
    )
    .bind(urls.collect::<Vec<_>>())
    .fetch_all(pool)
    .await?;
    let mut by_url: HashMap<String, Vec<String>> = HashMap::new();
    for (url, project) in rows {
        by_url.entry(url).or_default().push(project);
    }

    Ok(projects
        .iter()
        .map(|project| {
            let name = R::REGISTRY.normalize_name(&project.name);
            let by_name = by_name.get(&name).map_or(&[][..], Vec::as_slice);
            let url = upstream(project);
            let by_url = url.and_then(|url| by_url.get(&url));
            let by_url = by_url.map_or(&[][..], Vec::as_slice);
            let found = choose(R::REGISTRY, &name, by_name, by_url);
            (project.name.clone(), found)
        })
        .collect())
}

fn upstream(project: &Project) -> Option<String> {
    let url = repository::normalize(project.repository.as_deref()?).ok()?;
    Some(url.into())
}

/// The part of the name of a project in Repology after the language.
fn base_name(project: &str) -> &str {
    project.split_once(':').map_or(project, |(_, name)| name)
}

/// Choose from the projects in Repology with the right name, and those that
/// distributions package from the right repository.
fn choose(registry: common::Registry, name: &str, by_name: &[Found], by_url: &[String]) -> Found {
    if let Some(found) = by_name.iter().find(|found| found.is_packaged) {
        return found.clone();
    }
    let same_name = by_url
        .iter()
        .find(|project| registry.normalize_name(base_name(project)) == name);
    // Repositories can have other projects as well. Repology knows those from
    // some registries, so then this one would have been found by name.
    let is_known = registry.repology_repository().is_some() && !registry.is_other();
    match (same_name, by_url) {
        (Some(project), _) => Found {
            project: Some(project.clone()),
            is_packaged: true,
        },
        (None, [project]) if !is_known => Found {
            project: Some(project.clone()),
            is_packaged: true,
        },
        (None, [_, _, ..]) if !is_known => Found {
            project: None,
            is_packaged: true,
        },
        _ => by_name.first().cloned().unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUMP: &str = r#"-- PostgreSQL database dump
COPY repology.cves (cve_id, matches, cpe_pairs) FROM stdin;
CVE-2026-1	[["example", "foo", "*", "*", "*", "*", "*", "*", null, "1.1", false, true]]	{example:foo}
CVE-2026-2	[["example", "bar", "*", "*", "*", "*", "*", "*", null, null, false, false]]	{example:bar}
CVE-2026-3	\N	{}
\.
COPY repology.manual_cpes (id, effname, cpe_vendor, cpe_product) FROM stdin;
1	python:foo-bar	example	foo
2	node:bar	example	bar
\.
COPY repology.links (id, url, refcount) FROM stdin;
1	https://github.com/Example/foo	1
2	https://github.com/example/foo/archive/v1.tar.gz	1
3	https://github.com/distribution/packaging	1
4	https://www.npmjs.com/package/@scope/Bar	1
5	https://example.com/	1
\.
COPY repology.packages (id, repo, srcname, effname, links) FROM stdin;
1	pypi	Foo.Bar	python:foo-bar	[[0, 1]]
2	pypi	other	python:other	\N
3	debian_unstable	python-foo	python:foo-bar	[[0, 1, "readme"], [1, 2], [9, 3]]
4	arch	python-foo	python:foo-bar	\N
5	aur	other	python:other	[[2, 3]]
6	fedora_rawhide	nodejs-bar	node:bar	[[0, 4], [0, 5]]
\.
COPY repology.repositories (id, name, metadata) FROM stdin;
1	pypi	{"type": "modules"}
2	debian_unstable	{"type": "repository", "desc": "a \\"b\\""}
3	arch	{"type": "repository"}
4	aur	{"type": "repository"}
5	fedora_rawhide	{"type": "repository"}
6	gone	\N
\.
"#;

    #[tokio::test]
    async fn test_read() {
        let dump = Dump::read(DUMP.as_bytes()).await.unwrap();
        assert_eq!(
            BTreeMap::from([
                ("node:bar", vec!["fedora_rawhide"]),
                ("python:foo-bar", vec!["arch", "debian_unstable"]),
            ]),
            dump.packaged()
        );
        assert_eq!(
            HashSet::from([("https://github.com/example/foo", "python:foo-bar")]),
            dump.sources()
        );
        assert_eq!(
            vec![
                ("npm", "@scope/bar", "node:bar", "@scope/Bar"),
                ("other", "python-foo", "python:foo-bar", "python-foo"),
                ("pypi", "foo-bar", "python:foo-bar", "Foo.Bar"),
                ("pypi", "other", "python:other", "other"),
            ],
            dump.names()
                .iter()
                .map(|((registry, name, project), spelling)| {
                    (*registry, name.as_str(), *project, *spelling)
                })
                .collect::<Vec<_>>()
        );
        let range = Range {
            start_version: None,
            end_version: Some("1.1".to_string()),
            start_excluded: false,
            end_excluded: true,
        };
        assert_eq!(
            HashSet::from([("python:foo-bar", "CVE-2026-1", &range)]),
            dump.vulnerabilities()
        );
    }

    #[tokio::test]
    async fn test_read_incomplete() {
        let (dump, _) = DUMP.split_once("COPY repology.repositories").unwrap();
        assert!(Dump::read(dump.as_bytes()).await.is_err());
    }

    #[test]
    fn test_unescape() {
        assert_eq!(None, unescape(r"\N").unwrap());
        assert_eq!(Some("a\tb\\N".to_string()), unescape(r"a\tb\\N").unwrap());
        assert!(unescape(r"\x").is_err());
    }

    fn found(project: &str, is_packaged: bool) -> Found {
        Found {
            project: Some(project.to_string()),
            is_packaged,
        }
    }

    #[test]
    fn test_choose_by_name() {
        let names = [found("python:foo", false), found("foo", true)];
        assert_eq!(
            found("foo", true),
            choose(common::Registry::PyPI, "foo", &names, &[])
        );
        assert_eq!(
            Found::default(),
            choose(common::Registry::PyPI, "foo", &[], &[])
        );
    }

    #[test]
    fn test_choose_by_repository() {
        let choose = |registry, urls: &[&str]| {
            let urls: Vec<String> = urls.iter().map(|url| url.to_string()).collect();
            choose(registry, "foo", &[found("python:foo", false)], &urls)
        };
        let pypi = common::Registry::PyPI;
        assert_eq!(found("foo", true), choose(pypi, &["foo", "foo-extra"]));
        // This is for something else from the same repository.
        assert_eq!(found("python:foo", false), choose(pypi, &["foo-extra"]));
        let go = common::Registry::Go;
        assert_eq!(found("go:foo-bar", true), choose(go, &["go:foo-bar"]));
        let ambiguous = Found {
            project: None,
            is_packaged: true,
        };
        assert_eq!(ambiguous, choose(go, &["go:bar", "go:baz"]));
    }
}
