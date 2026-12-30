//! Upload of codebases and candidates to the janitor's runner.

use crate::{
    debian::{Archive, Branch},
    plan::Plan,
    registry::Registry,
    value::Factors,
    Error,
};
use janitor_types::api::runner::{CandidateUpload, CodebaseUpload, UploadCandidatesResponse};
use janitor_types::identifiers::{Campaign, CodebaseName};
use reqwest::{Response, StatusCode};
use serde::Deserialize;
use url::Url;

/// Name of the codebase for a project; None if it is skipped.
pub fn codebase_name<R: Registry>(
    registry: &R,
    project: &str,
    plan: &Plan,
) -> Result<Option<CodebaseName>, Error> {
    match plan {
        Plan::Skip(_) => Ok(None),
        Plan::Debianize { .. } => registry.codebase(project).map(Some),
        Plan::NewUpstream { source, .. } => CodebaseName::new(source)
            .map(Some)
            .map_err(|e| Error::parse("source package", e)),
    }
}

/// Codebase to upload for a project, with the branch that has its packaging.
pub fn codebase_for<R: Registry>(
    name: CodebaseName,
    project: &str,
    branch: Option<Branch>,
    value: i64,
) -> CodebaseUpload {
    CodebaseUpload {
        name: Some(name),
        subpath: branch.as_ref().and_then(|b| b.subpath.clone()),
        branch_url: branch.map(|b| b.url),
        // The worker can't handle this being absent.
        vcs_type: Some("git".to_string()),
        web_url: Some(R::REGISTRY.project_url(project)),
        value: Some(value),
        ..Default::default()
    }
}

/// Codebase and candidate to upload for a project; None if it is skipped.
pub fn upload_for<R: Registry>(
    registry: &R,
    archive: &Archive,
    project: &str,
    plan: &Plan,
    factors: &Factors,
) -> Result<Option<(CodebaseUpload, CandidateUpload)>, Error> {
    let Some(name) = codebase_name(registry, project, plan)? else {
        return Ok(None);
    };
    let Some(campaign) = plan.campaign() else {
        return Ok(None);
    };
    let branch_name = format!("{campaign}/main");
    let mut command = vec!["freshdebs-package", "--codebase", name.as_str()];
    command.extend(["--branch", &branch_name]);
    let options;
    let (branch, version) = match plan {
        Plan::Skip(_) => return Ok(None),
        Plan::Debianize {
            repository,
            version,
        } => {
            options = registry.debianize_options(archive, project);
            command.extend(["--", "debianize"]);
            command.extend(options.iter().map(String::as_str));
            command.extend(["--release", "--debian-branch", "", repository.as_str()]);
            (None, version)
        }
        Plan::NewUpstream {
            source,
            branch,
            version,
            ..
        } => {
            // New packages don't need to mention this in their changelog.
            command.extend(["--changelog", "--version", version]);
            command.extend(["--", "deb-new-upstream", "--refresh-patches"]);
            if R::MAJOR_VERSIONS_ARE_PROJECTS || archive.has_broken_watch(source) {
                command.extend(["--upstream-version", version]);
            }
            (Some(branch.clone()), version)
        }
    };
    // The worker splits this again.
    let command = shlex::try_join(command).map_err(|e| Error::parse("command", e))?;
    let value = factors.value();
    let codebase = codebase_for::<R>(name.clone(), project, branch, value);
    let candidate = CandidateUpload {
        codebase: name,
        campaign: Campaign::new(campaign).map_err(|e| Error::parse("campaign", e))?,
        command: Some(command),
        change_set: None,
        value: Some(value),
        success_chance: None,
        // Lets the janitor tell whether there is a new version.
        context: Some(version.clone()),
        publish_policy: None,
        bucket: None,
        requester: Some("discovery".to_string()),
        followup_for: None,
    };
    Ok(Some((codebase, candidate)))
}

fn endpoint(runner_url: &Url, path: &str) -> Result<Url, Error> {
    runner_url
        .join(path)
        .map_err(|e| Error::parse("runner URL", e))
}

/// None if the runner doesn't know something.
fn unless_missing(response: Response) -> Result<Option<Response>, Error> {
    if response.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    Ok(Some(response.error_for_status()?))
}

/// Delete the candidate for a plan, which takes it out of the queue as well.
pub async fn withdraw(
    client: &reqwest::Client,
    runner_url: &Url,
    codebase: &CodebaseName,
    plan: &Plan,
) -> Result<(), Error> {
    #[derive(Deserialize)]
    struct Candidate {
        id: i64,
    }

    let Some(campaign) = plan.campaign() else {
        return Ok(());
    };
    let url = endpoint(runner_url, &format!("candidates/{codebase}/{campaign}"))?;
    let Some(response) = unless_missing(client.get(url).send().await?)? else {
        return Ok(());
    };
    let Candidate { id } = response.json().await?;
    let url = endpoint(runner_url, &format!("candidates/{id}"))?;
    unless_missing(client.delete(url).send().await?)?;
    Ok(())
}

/// Upload codebases.
pub async fn upload_codebases(
    client: &reqwest::Client,
    runner_url: &Url,
    codebases: &[CodebaseUpload],
) -> Result<(), Error> {
    client
        .post(endpoint(runner_url, "codebases")?)
        .json(codebases)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

/// Upload a codebase and a candidate for it.
pub async fn upload(
    client: &reqwest::Client,
    runner_url: &Url,
    codebase: &CodebaseUpload,
    candidate: &CandidateUpload,
) -> Result<(), Error> {
    upload_codebases(client, runner_url, std::slice::from_ref(codebase)).await?;
    let response = client
        .post(endpoint(runner_url, "candidates")?)
        .json(&[candidate])
        .send()
        .await?
        .error_for_status()?;
    check_response(&response.json().await?)
}

/// The runner reports a candidate that it ignored in an otherwise successful
/// response.
fn check_response(response: &UploadCandidatesResponse) -> Result<(), Error> {
    if response.success.is_empty() {
        return Err(Error::Rejected(format!("{response:?}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        debian::Branch,
        plan::SkipReason,
        registry::{CratesIo, Go},
        value::Action,
    };
    use axum::{extract::Path, routing, Json, Router};
    use std::sync::{Arc, Mutex};

    fn upload(plan: Plan, action: Action) -> Option<(CodebaseUpload, CandidateUpload)> {
        upload_to(&Archive::default(), plan, action)
    }

    fn upload_to(
        archive: &Archive,
        plan: Plan,
        action: Action,
    ) -> Option<(CodebaseUpload, CandidateUpload)> {
        let factors = Factors {
            action,
            rank: 10,
            fixed_vulnerabilities: 0,
            open_vulnerabilities: 0,
            reverse_dependencies: None,
        };
        upload_for(&CratesIo::new().unwrap(), archive, "foo", &plan, &factors).unwrap()
    }

    #[tokio::test]
    async fn test_withdraw() {
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let find = |Path((codebase, campaign)): Path<(String, String)>| async move {
            if (codebase.as_str(), campaign.as_str()) != ("rust-foo", "debianize") {
                return Err(StatusCode::NOT_FOUND);
            }
            Ok(Json(serde_json::json!({"id": 12, "codebase": codebase})))
        };
        let log = deleted.clone();
        let delete = move |Path(id): Path<i64>| async move {
            log.lock().unwrap().push(id);
            Json(serde_json::json!({}))
        };
        let app = Router::new()
            .route("/candidates/{codebase}/{campaign}", routing::get(find))
            .route("/candidates/{id}", routing::delete(delete));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url: Url = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let plan = Plan::Debianize {
            repository: "https://github.com/example/foo".parse().unwrap(),
            version: "1.0".to_string(),
        };
        let client = reqwest::Client::new();
        for name in ["rust-foo", "rust-bar"] {
            let codebase = CodebaseName::new(name).unwrap();
            withdraw(&client, &url, &codebase, &plan).await.unwrap();
        }
        assert_eq!(vec![12], *deleted.lock().unwrap());
    }

    #[test]
    fn test_broken_watch() {
        let plan = Plan::NewUpstream {
            source: "foo".to_string(),
            branch: Branch {
                url: "https://salsa.debian.org/debian/foo.git".to_string(),
                subpath: None,
            },
            in_debian: "1.0".to_string(),
            version: "1.1".to_string(),
        };
        let mut archive = Archive::default();
        archive.set_broken_watch("foo");
        let (_, candidate) = upload_to(&archive, plan, Action::NewUpstream).unwrap();
        assert_eq!(
            Some(
                "freshdebs-package --codebase foo --branch fresh-releases/main \
                 --changelog --version 1.1 -- deb-new-upstream --refresh-patches --upstream-version 1.1"
            ),
            candidate.command.as_deref()
        );
    }

    #[test]
    fn test_debianize() {
        let plan = Plan::Debianize {
            repository: "https://github.com/example/foo".parse().unwrap(),
            version: "1.0".to_string(),
        };
        let (codebase, candidate) = upload(plan, Action::Debianize).unwrap();
        assert_eq!(
            CodebaseUpload {
                name: Some(CodebaseName::new("rust-foo").unwrap()),
                vcs_type: Some("git".to_string()),
                web_url: Some("https://crates.io/crates/foo".to_string()),
                value: Some(75),
                ..Default::default()
            },
            codebase
        );
        assert_eq!("rust-foo", candidate.codebase.as_str());
        assert_eq!("debianize", candidate.campaign.as_str());
        assert_eq!(Some("1.0"), candidate.context.as_deref());
        assert_eq!(Some(75), candidate.value);
        assert_eq!(
            Some(
                "freshdebs-package --codebase rust-foo --branch debianize/main -- \
                 debianize --debcargo --crate-name foo --release --debian-branch '' https://github.com/example/foo"
            ),
            candidate.command.as_deref()
        );
    }

    #[test]
    fn test_new_upstream() {
        let plan = Plan::NewUpstream {
            source: "rust-foo-0.4".to_string(),
            branch: Branch {
                url: "https://salsa.debian.org/rust-team/debcargo-conf.git".to_string(),
                subpath: Some("src/foo-0.4".to_string()),
            },
            in_debian: "0.4".to_string(),
            version: "1.0".to_string(),
        };
        let (codebase, candidate) = upload(plan, Action::NewUpstream).unwrap();
        assert_eq!(
            Some(CodebaseName::new("rust-foo-0.4").unwrap()),
            codebase.name
        );
        assert_eq!(
            Some("https://salsa.debian.org/rust-team/debcargo-conf.git"),
            codebase.branch_url.as_deref()
        );
        assert_eq!(Some("src/foo-0.4"), codebase.subpath.as_deref());
        assert_eq!("rust-foo-0.4", candidate.codebase.as_str());
        assert_eq!("fresh-releases", candidate.campaign.as_str());
        assert_eq!(
            Some(
                "freshdebs-package --codebase rust-foo-0.4 --branch fresh-releases/main \
                 --changelog --version 1.0 -- deb-new-upstream --refresh-patches"
            ),
            candidate.command.as_deref()
        );
    }

    #[test]
    fn test_new_upstream_go() {
        let plan = Plan::NewUpstream {
            source: "golang-foo".to_string(),
            branch: Branch {
                url: "https://salsa.debian.org/go-team/packages/golang-foo.git".to_string(),
                subpath: None,
            },
            in_debian: "1.0".to_string(),
            version: "1.1".to_string(),
        };
        let factors = Factors {
            action: Action::NewUpstream,
            rank: 10,
            fixed_vulnerabilities: 0,
            open_vulnerabilities: 0,
            reverse_dependencies: None,
        };
        let (_, candidate) = upload_for(
            &Go::default(),
            &Archive::default(),
            "example.com/foo",
            &plan,
            &factors,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            Some(
                "freshdebs-package --codebase golang-foo --branch fresh-releases/main \
                 --changelog --version 1.1 -- deb-new-upstream --refresh-patches --upstream-version 1.1"
            ),
            candidate.command.as_deref()
        );
    }

    #[test]
    fn test_quoted() {
        let plan = Plan::Debianize {
            repository: "https://example.com/foo'$(id)".parse().unwrap(),
            version: "1.0".to_string(),
        };
        let (_, candidate) = upload(plan, Action::Debianize).unwrap();
        let command = shlex::split(&candidate.command.unwrap()).unwrap();
        assert_eq!(
            ["--debian-branch", "", "https://example.com/foo'$(id)"],
            command[command.len() - 3..]
        );
    }

    #[test]
    fn test_skip() {
        assert!(upload(Plan::Skip(SkipReason::UpToDate), Action::Debianize).is_none());
    }

    #[test]
    fn test_check_response() {
        let response: UploadCandidatesResponse = serde_json::from_value(serde_json::json!({
            "success": [],
            "invalid_command": [],
            "invalid_value": [],
            "unknown_campaigns": ["debianize"],
            "unknown_codebases": [],
            "unknown_publish_policies": [],
            "unknown_change_sets": [],
        }))
        .unwrap();
        assert!(matches!(check_response(&response), Err(Error::Rejected(_))));
    }
}
