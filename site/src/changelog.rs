//! Changelog entries of our source packages.

use std::collections::BTreeMap;
use std::io::Read;

use debian_changelog::ChangeLog;
use debversion::Version;
use futures::{stream, StreamExt};

use crate::archive::{self, Archive, Source};

const CONCURRENCY: usize = 5;

/// More than this isn't a changelog that we want in memory.
const MAX_SIZE: u64 = 10 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Archive(#[from] archive::Error),
    #[error("unable to unpack: {0}")]
    Io(#[from] std::io::Error),
    #[error("no debian/changelog")]
    Missing,
    #[error("no entry for version {0}")]
    NoEntry(Version),
}

/// Text of the entry for the current version, by source package.
pub type Changelogs = BTreeMap<String, String>;

/// Find the changelog in a tarball with the contents of debian/.
fn read_changelog(tarball: &[u8]) -> Result<String, Error> {
    let mut tarball = tar::Archive::new(liblzma::read::XzDecoder::new(tarball));
    for entry in tarball.entries()? {
        let entry = entry?;
        if entry.path()?.as_ref() == std::path::Path::new("debian/changelog") {
            let mut contents = String::new();
            entry.take(MAX_SIZE).read_to_string(&mut contents)?;
            return Ok(contents);
        }
    }
    Err(Error::Missing)
}

/// Remembers the entries, since those don't change for a given version.
#[derive(Debug, Default)]
pub struct Cache(BTreeMap<String, (Version, String)>);

impl Cache {
    /// Fetch the entries that aren't there yet, and drop old ones.
    pub async fn update(&mut self, archive: &Archive, sources: &BTreeMap<String, Source>) {
        self.0
            .retain(|name, (version, _)| sources.get(name).is_some_and(|s| s.version == *version));
        let missing: Vec<Source> = sources
            .values()
            .filter(|source| !self.0.contains_key(&source.name))
            .cloned()
            .collect();
        let fetched: Vec<_> = stream::iter(missing)
            .map(|source| async move {
                let entry = fetch(archive, &source).await;
                (source, entry)
            })
            .buffer_unordered(CONCURRENCY)
            .collect()
            .await;
        for (source, entry) in fetched {
            match entry {
                Ok(Some(entry)) => {
                    self.0.insert(source.name, (source.version, entry));
                }
                Ok(None) => {}
                Err(e) => log::error!("unable to get changelog of {}: {e}", source.name),
            }
        }
    }

    pub fn entries(&self) -> Changelogs {
        self.0
            .iter()
            .map(|(name, (_, entry))| (name.clone(), entry.clone()))
            .collect()
    }
}

async fn fetch(archive: &Archive, source: &Source) -> Result<Option<String>, Error> {
    // TODO(jelmer): Native packages have the changelog in their only tarball.
    let Some(path) = source.packaging.as_deref() else {
        return Ok(None);
    };
    let tarball = archive.download(path).await?;
    let changelog = read_changelog(&tarball)?;
    ChangeLog::parse_relaxed(&changelog)
        .entry_for_version(&source.version)
        .map(|entry| Some(entry.to_string().trim_end().to_string()))
        .ok_or_else(|| Error::NoEntry(source.version.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANGELOG: &str = "\
foo (1.1-1~fresh1) freshdebs; urgency=medium

  * New upstream release.

 -- A <a@example.com>  Mon, 28 Dec 2026 22:39:34 +0000

foo (1.0-1) unstable; urgency=medium

  * Initial release.

 -- B <b@example.com>  Thu, 22 Oct 2026 15:22:01 -0500
";

    fn tarball(path: &str) -> Vec<u8> {
        let mut builder = tar::Builder::new(liblzma::write::XzEncoder::new(Vec::new(), 1));
        let mut header = tar::Header::new_gnu();
        header.set_size(CHANGELOG.len() as u64);
        builder
            .append_data(&mut header, path, CHANGELOG.as_bytes())
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn test_read_changelog() {
        assert_eq!(
            CHANGELOG,
            read_changelog(&tarball("debian/changelog")).unwrap()
        );
        assert!(matches!(
            read_changelog(&tarball("debian/control")),
            Err(Error::Missing)
        ));
        assert!(matches!(read_changelog(b"nonsense"), Err(Error::Io(_))));
    }
}
