//! Reading the package indexes of the apt archive.

use std::collections::{BTreeMap, HashMap};

use deb822_fast::{Deb822, FromDeb822Paragraph};
use debian_control::{
    fields,
    lossy::{apt, Provided, Relations},
};
use debversion::Version;
use url::Url;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unable to fetch index: {0}")]
    Http(#[from] reqwest::Error),
    #[error("invalid index: {0}")]
    Syntax(#[from] deb822_fast::Error),
    #[error("invalid paragraph in index: {0}")]
    Paragraph(String),
    #[error("source package {0} has no .dsc file")]
    MissingDsc(String),
    #[error("{0} is not in a directory of a known campaign")]
    UnexpectedPath(String),
}

/// Where the packaging comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Packaged by freshdebs.
    New,
    /// Taken from Debian, and updated to a newer upstream release.
    Debian,
}

impl Origin {
    fn from_campaign(campaign: &str) -> Option<Self> {
        match campaign {
            "debianize" => Some(Origin::New),
            "fresh-releases" => Some(Origin::Debian),
            _ => None,
        }
    }
}

/// Get the origin and codebase from a path in the janitor's archive, which
/// starts with campaign/pkg/codebase/.
fn parse_filename(filename: &str) -> Result<(Origin, String), Error> {
    let mut parts = filename.split('/');
    let origin = parts.next().and_then(Origin::from_campaign);
    match (origin, parts.nth(1)) {
        (Some(origin), Some(codebase)) => Ok((origin, codebase.to_string())),
        _ => Err(Error::UnexpectedPath(filename.to_string())),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub version: Version,
    pub origin: Origin,
    /// Name of the janitor's codebase.
    pub codebase: String,
    pub source: String,
    pub summary: String,
    pub description: Vec<String>,
    pub homepage: Option<Url>,
    pub depends: Option<Relations>,
    pub provides: Vec<Provided>,
    pub filename: String,
    /// Path of the package with its debug symbols.
    pub debug_symbols: Option<String>,
}

impl Package {
    pub fn basename(&self) -> &str {
        basename(&self.filename)
    }
}

pub fn basename(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    pub version: Version,
    pub vcs_git: Option<String>,
    pub dsc: String,
    /// Tarball with the contents of debian/; native packages have none.
    pub packaging: Option<String>,
}

/// Parse a homepage, if it is safe to link to.
///
/// It comes from upstream metadata, so it can be anything, including a
/// javascript: URL.
fn safe_homepage(homepage: &str) -> Option<Url> {
    Url::parse(homepage)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
}

/// Split a description into the summary and the paragraphs that follow it.
fn parse_description(description: &str) -> (String, Vec<String>) {
    let (summary, long) = fields::parse_description(description);
    let paragraphs = long
        .split("\n\n")
        .map(|paragraph| paragraph.trim_matches('\n'))
        .filter(|paragraph| !paragraph.trim().is_empty())
        .map(str::to_string)
        .collect();
    (summary.to_string(), paragraphs)
}

fn parse_index<T: FromDeb822Paragraph<deb822_fast::Paragraph>>(
    contents: &str,
) -> Result<Vec<T>, Error> {
    contents
        .parse::<Deb822>()?
        .iter()
        .map(|para| T::from_paragraph(para).map_err(Error::Paragraph))
        .collect()
}

/// Parse a Packages index, keeping the newest version of each package.
///
/// Packages with debug symbols are not listed by themselves. Debian has those in
/// a separate archive, so they would seem to be missing there.
pub fn parse_packages(contents: &str) -> Result<BTreeMap<String, Package>, Error> {
    let mut newest = BTreeMap::<String, Package>::new();
    let mut debug_symbols = HashMap::new();
    for package in parse_index::<apt::Package>(contents)? {
        if newest
            .get(&package.name)
            .is_some_and(|known| known.version >= package.version)
        {
            continue;
        }
        let filename = package
            .filename
            .ok_or_else(|| Error::Paragraph(format!("{} has no Filename", package.name)))?;
        if let Some(name) = package.name.strip_suffix("-dbgsym") {
            debug_symbols.insert((name.to_string(), package.version), filename);
            continue;
        }
        let (summary, description) =
            parse_description(package.description.as_deref().unwrap_or_default());
        let (origin, codebase) = parse_filename(&filename)?;
        newest.insert(
            package.name.clone(),
            Package {
                origin,
                codebase,
                source: package
                    .source
                    .map_or_else(|| package.name.clone(), |source| source.name),
                name: package.name,
                version: package.version,
                summary,
                description,
                homepage: package.homepage.as_deref().and_then(safe_homepage),
                depends: package.depends,
                provides: package
                    .provides
                    .iter()
                    .flat_map(Relations::provided)
                    .collect(),
                filename,
                debug_symbols: None,
            },
        );
    }
    for package in newest.values_mut() {
        let key = (package.name.clone(), package.version.clone());
        package.debug_symbols = debug_symbols.remove(&key);
    }
    Ok(newest)
}

/// Parse a Sources index, keeping the newest version of each package.
pub fn parse_sources(contents: &str) -> Result<BTreeMap<String, Source>, Error> {
    let mut newest = BTreeMap::<String, Source>::new();
    for source in parse_index::<apt::Source>(contents)? {
        if newest
            .get(&source.package)
            .is_some_and(|known| known.version >= source.version)
        {
            continue;
        }
        let dsc = source
            .files
            .iter()
            .flatten()
            .find(|file| file.filename.ends_with(".dsc"))
            .ok_or_else(|| Error::MissingDsc(source.package.clone()))?;
        let packaging = source
            .files
            .iter()
            .flatten()
            .find(|file| file.filename.ends_with(".debian.tar.xz"))
            .map(|file| format!("{}/{}", source.directory, file.filename));
        newest.insert(
            source.package.clone(),
            Source {
                packaging,
                dsc: format!("{}/{}", source.directory, dsc.filename),
                name: source.package,
                version: source.version,
                vcs_git: source.vcs_git,
            },
        );
    }
    Ok(newest)
}

/// The apt archive, as served by the janitor.
#[derive(Debug, Clone)]
pub struct Archive {
    client: reqwest::Client,
    url: String,
    pool_url: String,
}

impl Archive {
    /// The files that the indexes at `url` refer to are relative to `pool_url`.
    pub fn new(client: reqwest::Client, url: &str, pool_url: &str) -> Self {
        Self {
            client,
            url: url.trim_end_matches('/').to_string(),
            pool_url: pool_url.trim_end_matches('/').to_string(),
        }
    }

    async fn fetch(&self, path: &str) -> Result<String, Error> {
        let url = format!("{}/dists/freshdebs/main/{path}", self.url);
        let response = self.client.get(url).send().await?.error_for_status()?;
        Ok(response.text().await?)
    }

    /// Download a file from the pool.
    pub async fn download(&self, path: &str) -> Result<Vec<u8>, Error> {
        let url = format!("{}/{path}", self.pool_url);
        let response = self.client.get(url).send().await?.error_for_status()?;
        Ok(response.bytes().await?.into())
    }

    pub async fn packages(&self) -> Result<BTreeMap<String, Package>, Error> {
        parse_packages(&self.fetch("binary-amd64/Packages").await?)
    }

    pub async fn sources(&self) -> Result<BTreeMap<String, Source>, Error> {
        parse_sources(&self.fetch("source/Sources").await?)
    }
}
