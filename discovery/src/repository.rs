//! Repository URLs from project metadata.

use crate::plan::SkipReason;
use upstream_ontologist::vcs::{split_forge_url, strip_vcs_prefixes};
use url::Url;

/// Forges to accept repositories from.
const FORGES: &[&str] = &[
    "github.com",
    "codeberg.org",
    "gitlab.com",
    "salsa.debian.org",
    "gitlab.freedesktop.org",
];

/// Turn the URL that a project gives for its repository into one to clone.
///
/// Anybody can put anything in there and it ends up in the command that the
/// worker runs, so only plain repository URLs on known forges are accepted.
pub fn clone_url(url: &str) -> Result<Url, SkipReason> {
    let url = Url::parse(strip_vcs_prefixes(url)).map_err(|_| SkipReason::UnsupportedRepository)?;
    if url.host_str() == Some("git.bioconductor.org") {
        return bioconductor_url(&url);
    }
    let forge_url = split_forge_url(&url).ok_or(SkipReason::UnsupportedRepository)?;
    let repository = forge_url.repository;
    let is_known = repository.host_str().is_some_and(|h| FORGES.contains(&h));
    let mut segments = url.path().split('/');
    if !is_known || !segments.all(is_plain) {
        return Err(SkipReason::UnsupportedRepository);
    }
    if forge_url.page.is_some() {
        return Err(SkipReason::SharedRepository);
    }
    Ok(repository)
}

/// Turn the URL that a project gives for its repository into one that is the same
/// for all projects in there.
pub fn normalize(url: &str) -> Result<Url, SkipReason> {
    let url = clone_url(url)?;
    if !url.host_str().is_some_and(|h| FORGES.contains(&h)) {
        return Ok(url);
    }
    // Repository names are case insensitive on all of these.
    Url::parse(&url.as_str().to_lowercase()).map_err(|_| SkipReason::UnsupportedRepository)
}

/// The repository that a URL is in, whatever it is for there, in the same form as
/// from [normalize].
pub fn containing(url: &str) -> Option<Url> {
    let url = Url::parse(strip_vcs_prefixes(url)).ok()?;
    let repository = split_forge_url(&url)?.repository;
    if !repository.host_str().is_some_and(|h| FORGES.contains(&h)) {
        return None;
    }
    Url::parse(&repository.as_str().to_lowercase()).ok()
}

/// Bioconductor has a branch for each release, which is part of the URL in the
/// way that Breezy does that.
fn bioconductor_url(url: &Url) -> Result<Url, SkipReason> {
    let branch_url = url.path().strip_prefix("/packages/");
    let (name, branch) = branch_url
        .and_then(|path| path.split_once(",branch="))
        .ok_or(SkipReason::UnsupportedRepository)?;
    if name.is_empty() || !is_plain(name) || !is_plain(branch) {
        return Err(SkipReason::UnsupportedRepository);
    }
    Url::parse(&format!(
        "https://git.bioconductor.org/packages/{name},branch={branch}"
    ))
    .map_err(|_| SkipReason::UnsupportedRepository)
}

fn is_plain(segment: &str) -> bool {
    segment != ".."
        && !(segment.starts_with('-') && segment != "-")
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(url: &str) -> String {
        normalize(url).unwrap().to_string()
    }

    #[test]
    fn test_plain() {
        for url in [
            "https://github.com/example/foo",
            "http://www.github.com/Example/foo/",
            "git+https://github.com/example/foo.git",
            "https://github.com/example/foo#readme",
            "https://user:secret@github.com/example/foo?tab=readme",
        ] {
            assert_eq!("https://github.com/example/foo", ok(url), "{url}");
        }
        assert_eq!(
            "https://gitlab.com/group/sub/foo",
            ok("https://gitlab.com/group/sub/foo")
        );
    }

    #[test]
    fn test_containing() {
        for url in [
            "https://github.com/Example/foo",
            "https://github.com/example/foo/archive/v1.0.tar.gz",
            "https://github.com/example/foo/issues",
            "git+https://github.com/example/foo.git",
        ] {
            let found = containing(url).map(String::from);
            assert_eq!(Some("https://github.com/example/foo"), found.as_deref());
        }
        assert_eq!(None, containing("https://example.com/foo/bar"));
        assert_eq!(None, containing("https://github.com/example"));
        assert_eq!(None, containing("not a URL"));
    }

    #[test]
    fn test_bioconductor() {
        assert_eq!(
            "https://git.bioconductor.org/packages/BiocGenerics,branch=RELEASE_3_24",
            ok("https://git.bioconductor.org/packages/BiocGenerics,branch=RELEASE_3_24")
        );
    }

    #[test]
    fn test_subdirectory() {
        for url in [
            "https://github.com/example/foo/tree/main/bar",
            "https://gitlab.com/example/foo/-/tree/main/bar",
        ] {
            assert_eq!(Err(SkipReason::SharedRepository), normalize(url), "{url}");
        }
    }

    #[test]
    fn test_unsupported() {
        for url in [
            "",
            "example/foo",
            "https://example.com/example/foo",
            "https://github.com/example",
            "https://github.com/example/foo%20--trust",
            "https://github.com/example/foo;id",
            "https://github.com/example/$(id)",
            "https://github.com/example/--trust",
            "ext::sh -c id",
            "file:///etc/passwd",
            "https://git.bioconductor.org/packages/foo",
            "https://git.bioconductor.org/packages/foo,branch=a;id",
            "https://git.bioconductor.org/packages/foo/bar,branch=a",
        ] {
            assert_eq!(
                Err(SkipReason::UnsupportedRepository),
                normalize(url),
                "{url}"
            );
        }
    }
}
