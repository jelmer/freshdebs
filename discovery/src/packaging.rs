//! Local copies of packaging repositories from Debian that hold more than one
//! package.
//!
//! Some of those hold many packages, such as debcargo-conf. Cloning and
//! pushing the whole history of one of those for every package in it takes very
//! long. Instead, each package gets a repository with just its own history, the
//! way that "git subtree split" makes them.

use crate::{
    debian::{Branch, BRANCH_NAME},
    retry::retry,
    Error,
};
use percent_encoding::{percent_decode_str, utf8_percent_encode};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use url::Url;

/// Branch that the janitor uses for the packaging that it starts from.
const BRANCH: &str = "debian/latest";

/// The git store ignores this, since it isn't a valid name for a codebase.
const MIRRORS: &str = ".mirrors";

/// Directory with the repositories of all codebases.
#[derive(Debug)]
pub struct GitStore {
    directory: PathBuf,
    url: Url,
    /// Mirrors that have been updated already.
    updated: HashSet<PathBuf>,
}

/// Split a branch URL as Breezy uses them into the repository and the name of
/// the branch, if there is one.
fn split_branch_url(url: &str) -> (&str, Option<String>) {
    match url.split_once(",branch=") {
        Some((url, name)) => (
            url,
            Some(percent_decode_str(name).decode_utf8_lossy().into_owned()),
        ),
        None => (url, None),
    }
}

/// Find the default branch in the output of "git ls-remote --symref".
fn default_branch(refs: &str) -> Option<&str> {
    refs.lines().find_map(|line| {
        line.strip_prefix("ref: refs/heads/")?
            .strip_suffix("\tHEAD")
    })
}

async fn git(repository: &Path, args: &[&str], input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(repository)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Closes it as well, once everything has been written.
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input).await?;
    }
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        return Err(Error::Git {
            command: args.join(" "),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(output.stdout)
}

/// List the tags of a remote repository, as "git ls-remote" does; None if there is
/// no such repository.
pub async fn remote_tags(url: &str) -> Result<Option<String>, Error> {
    // The local repository isn't used, so it doesn't matter that it isn't one.
    let args = ["ls-remote", "--tags", "--refs", "--", url];
    match git(Path::new("/"), &args, b"").await {
        Ok(refs) => Ok(Some(String::from_utf8_lossy(&refs).into_owned())),
        Err(Error::Git { message, .. }) if is_missing(&message) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Run a git command that contacts another host, a few times if necessary.
async fn remote_git(repository: &Path, url: &str, args: &[&str]) -> Result<Vec<u8>, Error> {
    retry(url, || async {
        match git(repository, args, b"").await {
            Err(Error::Git { message, .. }) if is_missing(&message) => {
                Err(Error::NoSuchPackaging(url.to_string()))
            }
            result => result,
        }
    })
    .await
}

/// Whether git failed since there is no repository, or none that we can see.
/// GitHub and GitLab ask for a login then, or redirect to a page to log in on.
fn is_missing(message: &str) -> bool {
    message.contains("could not read Username")
        || message.contains("unable to update url base from redirection")
        || (message.contains("repository '") && message.contains("' not found"))
}

async fn git_line(repository: &Path, args: &[&str], input: &[u8]) -> Result<String, Error> {
    let output = git(repository, args, input).await?;
    Ok(String::from_utf8_lossy(&output).trim().to_string())
}

/// Replace the tree and parents of a commit. Signatures are dropped, since they
/// would no longer be valid.
fn rewrite_commit(commit: &[u8], tree: &str, parents: &[String]) -> Vec<u8> {
    let end = commit
        .windows(2)
        .position(|w| w == b"\n\n")
        .unwrap_or(commit.len());
    let (headers, message) = commit.split_at(end);
    let mut ret = format!("tree {tree}\n").into_bytes();
    for parent in parents {
        ret.extend(format!("parent {parent}\n").bytes());
    }
    let mut keep = false;
    for line in headers.split(|b| *b == b'\n') {
        // Lines that start with a space belong to the header before them.
        if !line.starts_with(b" ") {
            keep = [&b"author "[..], b"committer ", b"encoding "]
                .iter()
                .any(|header| line.starts_with(header));
        }
        if keep {
            ret.extend(line);
            ret.push(b'\n');
        }
    }
    // The first newline ends the last header, which has one already.
    ret.extend(message.get(1..).unwrap_or(b"\n"));
    ret
}

/// Create a history for a directory; returns the last commit of it.
async fn split(repository: &Path, head: &str, subpath: &str) -> Result<String, Error> {
    let args = [
        "rev-list",
        "--reverse",
        "--topo-order",
        "--parents",
        head,
        "--",
        subpath,
    ];
    let history = git_line(repository, &args, b"").await?;
    // What each commit became; nothing if the directory wasn't there.
    let mut rewritten: HashMap<&str, Option<String>> = HashMap::new();
    let mut last = None;
    for line in history.lines() {
        let mut ids = line.split(' ');
        let id = ids.next().unwrap_or_default();
        let mut parents: Vec<String> = Vec::new();
        for parent in ids.filter_map(|parent| rewritten.get(parent)?.clone()) {
            if !parents.contains(&parent) {
                parents.push(parent);
            }
        }
        let listing = git_line(repository, &["ls-tree", "-d", id, "--", subpath], b"").await?;
        let new = match listing.split_whitespace().nth(2) {
            Some(tree) => {
                let commit = git(repository, &["cat-file", "commit", id], b"").await?;
                let commit = rewrite_commit(&commit, tree, &parents);
                let args = ["hash-object", "-t", "commit", "-w", "--stdin"];
                Some(git_line(repository, &args, &commit).await?)
            }
            None => None,
        };
        last.clone_from(&new);
        rewritten.insert(id, new);
    }
    last.ok_or_else(|| Error::NoSuchPackaging(format!("directory {subpath}")))
}

impl GitStore {
    /// Use the git store that has its repositories in a directory, and that the
    /// workers can reach at a URL.
    pub fn new(directory: PathBuf, url: Url) -> Self {
        Self {
            directory,
            url,
            updated: HashSet::new(),
        }
    }

    /// The branch URL for the workers.
    fn branch_url(&self, codebase: &str, branch: &str) -> Result<String, Error> {
        let url = self
            .url
            .join(codebase)
            .map_err(|e| Error::parse("git store URL", e))?;
        Ok(format!(
            "{url},branch={}",
            utf8_percent_encode(branch, BRANCH_NAME)
        ))
    }

    /// Create the repository of a codebase if it isn't there yet.
    async fn create(&self, codebase: &str, branch: &str) -> Result<PathBuf, Error> {
        let repository = self.directory.join(codebase);
        if !repository.exists() {
            let branch_ref = format!("refs/heads/{branch}");
            git(&repository, &["init", "--quiet", "--bare"], b"").await?;
            git(&repository, &["symbolic-ref", "HEAD", &branch_ref], b"").await?;
        }
        Ok(repository)
    }

    /// Update our copy of the packaging of a codebase, and return where that is.
    pub async fn import(&mut self, codebase: &str, branch: &Branch) -> Result<String, Error> {
        if let Some(subpath) = &branch.subpath {
            return self.split(codebase, branch, subpath).await;
        }
        let (url, name) = split_branch_url(&branch.url);
        let name = match name {
            Some(name) => name,
            None => {
                let args = ["ls-remote", "--symref", "--", url, "HEAD"];
                let directory = self.directory.clone();
                let refs = remote_git(&directory, url, &args).await?;
                default_branch(&String::from_utf8_lossy(&refs))
                    .ok_or_else(|| Error::parse("packaging repository", "no default branch"))?
                    .to_string()
            }
        };
        let repository = self.create(codebase, &name).await?;
        // The other branches can have e.g. the upstream source.
        let refspecs = ["+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"];
        let args = ["fetch", "--quiet", "--", url, refspecs[0], refspecs[1]];
        remote_git(&repository, url, &args).await?;
        let branch_ref = format!("refs/heads/{name}");
        git(&repository, &["rev-parse", "--verify", &branch_ref], b"").await?;
        self.branch_url(codebase, &name)
    }

    /// Fetch a packaging repository, unless that has been done already.
    async fn mirror(&mut self, branch: &Branch) -> Result<PathBuf, Error> {
        let (url, name) = split_branch_url(&branch.url);
        let name = name.unwrap_or_else(|| "HEAD".to_string());
        let id: String = branch
            .url
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let path = self.directory.join(MIRRORS).join(id);
        if self.updated.contains(&path) {
            return Ok(path);
        }
        std::fs::create_dir_all(self.directory.join(MIRRORS))?;
        git(&path, &["init", "--quiet", "--bare"], b"").await?;
        let refspec = format!("+{name}:refs/heads/main");
        let args = ["fetch", "--quiet", "--no-tags", "--", url, &refspec];
        remote_git(&path, url, &args).await?;
        // Finding the commits for a directory is much faster with this.
        let args = ["commit-graph", "write", "--reachable", "--changed-paths"];
        git(&path, &args, b"").await?;
        self.updated.insert(path.clone());
        Ok(path)
    }

    /// Put the packaging of a codebase in a repository of its own, and return
    /// where that is.
    async fn split(
        &mut self,
        codebase: &str,
        branch: &Branch,
        subpath: &str,
    ) -> Result<String, Error> {
        let mirror = self.mirror(branch).await?;
        let head = split(&mirror, "refs/heads/main", subpath).await?;
        let split_ref = format!("refs/split/{codebase}");
        git(&mirror, &["update-ref", &split_ref, &head], b"").await?;

        let repository = self.create(codebase, BRANCH).await?;
        let mirror = mirror
            .to_str()
            .ok_or_else(|| Error::parse("path", mirror.display()))?;
        let refspec = format!("+{split_ref}:refs/heads/{BRANCH}");
        let args = ["fetch", "--quiet", "--no-tags", mirror, &refspec];
        git(&repository, &args, b"").await?;
        self.branch_url(codebase, BRANCH)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{http::StatusCode, Router};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    #[test]
    fn test_rewrite_commit() {
        let commit = b"tree 1\nparent 2\nauthor A <a@example.com> 1 +0000\n\
            committer B <b@example.com> 2 +0000\ngpgsig -----BEGIN\n abc\n -----END\n\
            encoding latin1\n\nSubject\n\nBody\n";
        assert_eq!(
            "tree 3\nparent 4\nauthor A <a@example.com> 1 +0000\n\
             committer B <b@example.com> 2 +0000\nencoding latin1\n\nSubject\n\nBody\n",
            String::from_utf8(rewrite_commit(commit, "3", &["4".to_string()])).unwrap()
        );
    }

    /// Commit files to a repository, with None for those to remove.
    async fn commit(repository: &Path, message: &str, files: &[(&str, Option<&str>)]) {
        let work_tree = repository.join("work");
        for (path, contents) in files {
            let path = work_tree.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            match contents {
                Some(contents) => std::fs::write(path, contents).unwrap(),
                None => std::fs::remove_file(path).unwrap(),
            }
        }
        let work_tree = format!("--work-tree={}", work_tree.display());
        for args in [&["add", "--all"][..], &["commit", "-q", "-m", message]] {
            let status = Command::new("git")
                .arg("--git-dir")
                .arg(repository)
                .arg(&work_tree)
                .args(["-c", "user.name=A", "-c", "user.email=a@example.com"])
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .status()
                .await
                .unwrap();
            assert!(status.success());
        }
    }

    #[tokio::test]
    async fn test_split() {
        let td = tempfile::tempdir().unwrap();
        let upstream = td.path().join("upstream");
        git(
            &upstream,
            &["init", "--quiet", "--bare", "-b", "master"],
            b"",
        )
        .await
        .unwrap();
        commit(&upstream, "Add foo", &[("src/foo/a", Some("1"))]).await;
        commit(&upstream, "Add bar", &[("src/bar/a", Some("1"))]).await;
        commit(&upstream, "Drop foo", &[("src/foo/a", None)]).await;
        commit(&upstream, "Add foo again", &[("src/foo/a", Some("2"))]).await;
        commit(
            &upstream,
            "Change both",
            &[("src/foo/a", Some("3")), ("src/bar/a", Some("2"))],
        )
        .await;

        let store_path = td.path().join("store");
        std::fs::create_dir(&store_path).unwrap();
        let branch = |subpath: &str| Branch {
            url: upstream.to_str().unwrap().to_string(),
            subpath: Some(subpath.to_string()),
        };
        let mut heads = Vec::new();
        // Doing it again doesn't change anything.
        for _ in 0..2 {
            let mut store = GitStore::new(
                store_path.clone(),
                "http://git.example.com/".parse().unwrap(),
            );
            assert_eq!(
                "http://git.example.com/rust-foo,branch=debian%2Flatest",
                store.import("rust-foo", &branch("src/foo")).await.unwrap()
            );
            assert!(store.import("rust-baz", &branch("src/baz")).await.is_err());
            let repository = store_path.join("rust-foo");
            heads.push(
                git_line(&repository, &["rev-parse", "HEAD"], b"")
                    .await
                    .unwrap(),
            );
            let log = git_line(&repository, &["log", "--format=%s", "HEAD"], b"").await;
            assert_eq!("Change both\nAdd foo again", log.unwrap());
            let files = git_line(&repository, &["ls-tree", "-r", "--name-only", "HEAD"], b"").await;
            assert_eq!("a", files.unwrap());
        }
        assert_eq!(heads[0], heads[1]);
        assert!(!store_path.join("rust-baz").exists());
    }

    #[tokio::test]
    async fn test_import() {
        let td = tempfile::tempdir().unwrap();
        let upstream = td.path().join("upstream");
        let args = ["init", "--quiet", "--bare", "-b", "debian/sid"];
        git(&upstream, &args, b"").await.unwrap();
        commit(&upstream, "Package foo", &[("debian/control", Some("1"))]).await;
        git(&upstream, &["branch", "pristine-tar"], b"")
            .await
            .unwrap();
        git(&upstream, &["tag", "debian/1.0-1"], b"").await.unwrap();

        let store_path = td.path().join("store");
        std::fs::create_dir(&store_path).unwrap();
        let url = upstream.to_str().unwrap();
        let import = |url: String| {
            let mut store = GitStore::new(
                store_path.clone(),
                "http://git.example.com/".parse().unwrap(),
            );
            async move { store.import("foo", &Branch { url, subpath: None }).await }
        };
        assert_eq!(
            "http://git.example.com/foo,branch=debian%2Fsid",
            import(url.to_string()).await.unwrap()
        );
        // What the janitor has added is kept.
        let repository = store_path.join("foo");
        let args = ["branch", "fresh-releases/main", "debian/sid"];
        git(&repository, &args, b"").await.unwrap();
        commit(&upstream, "Update foo", &[("debian/control", Some("2"))]).await;
        assert_eq!(
            "http://git.example.com/foo,branch=pristine-tar",
            import(format!("{url},branch=pristine-tar")).await.unwrap()
        );
        assert!(import(format!("{url},branch=missing")).await.is_err());

        let args = ["for-each-ref", "--format=%(refname) %(subject)"];
        assert_eq!(
            "refs/heads/debian/sid Update foo\n\
             refs/heads/fresh-releases/main Package foo\n\
             refs/heads/pristine-tar Package foo\n\
             refs/tags/debian/1.0-1 Package foo",
            git_line(&repository, &args, b"").await.unwrap()
        );
    }

    #[tokio::test]
    async fn test_remote_tags() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("file://{}/missing", dir.path().display());
        assert!(remote_tags(&url).await.is_err());

        let repository = dir.path().join("repository");
        git(&repository, &["init", "--quiet", "--bare"], b"")
            .await
            .unwrap();
        let url = format!("file://{}", repository.display());
        assert_eq!(Some(String::new()), remote_tags(&url).await.unwrap());
    }

    #[test]
    fn test_is_missing() {
        for message in [
            "fatal: could not read Username for 'https://salsa.debian.org': No such device or address",
            "fatal: unable to update url base from redirection:\n  asked for: https://salsa.debian.org/foo/info/refs?service=git-upload-pack\n   redirect: https://salsa.debian.org/users/sign_in",
            "fatal: repository 'https://git.example.com/foo/' not found",
        ] {
            assert!(is_missing(message), "{message}");
        }
        assert!(!is_missing(
            "fatal: unable to access 'https://git.example.com/foo/': Could not resolve host: git.example.com"
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn test_remote_git_tries_again() {
        // Unavailable twice, and then there is no such repository.
        let requests = Arc::new(AtomicU32::new(0));
        let count = requests.clone();
        let app = Router::new().fallback(move || async move {
            match count.fetch_add(1, Ordering::Relaxed) {
                0 | 1 => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::NOT_FOUND,
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/foo.git", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let args = ["ls-remote", "--", &url];
        let error = remote_git(Path::new("/"), &url, &args).await.unwrap_err();
        assert!(matches!(error, Error::NoSuchPackaging(_)), "{error}");
        assert_eq!(3, requests.load(Ordering::Relaxed));
    }

    #[tokio::test(start_paused = true)]
    async fn test_option_as_url() {
        let td = tempfile::tempdir().unwrap();
        let marker = td.path().join("marker");
        let url = "http://git.example.com/".parse().unwrap();
        let mut store = GitStore::new(td.path().to_path_buf(), url);
        let url = format!("--upload-pack=touch {};", marker.display());
        for (url, subpath) in [
            (url.clone(), None),
            (format!("{url},branch=main"), None),
            (url.clone(), Some("foo".to_string())),
        ] {
            let branch = Branch { url, subpath };
            assert!(store.import("foo", &branch).await.is_err());
        }
        assert!(remote_tags(&url).await.is_err());
        assert!(!marker.exists());
    }
}
