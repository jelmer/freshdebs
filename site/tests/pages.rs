use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use base64::prelude::{Engine, BASE64_STANDARD};
use cvss::Severity;
use debian_control::lossy::Provided;
use freshdebs_site::advisories::Advisories;
use freshdebs_site::archive::{parse_packages, parse_sources};
use freshdebs_site::attempts::{Attempt, Attempts, LastAttempt, Outcome};
use freshdebs_site::debian::{Provider, Providers, Versions};
use freshdebs_site::plans::{Plan, Plans};
use freshdebs_site::repology;
use freshdebs_site::security::{Issue, Report};
use freshdebs_site::snapshot::{Current, Snapshot};
use freshdebs_site::upstream::{Project, Projects, Registry};
use freshdebs_site::Setup;
use http_body_util::BodyExt;
use openmetrics_parser::prometheus::parse_prometheus;
use openmetrics_parser::{MetricsExposition, PrometheusType, PrometheusValue};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tower::ServiceExt;

fn versions(rows: &[(&str, &str, &str)]) -> Option<Versions> {
    let rows = rows.iter().map(|(package, suite, version)| {
        (
            package.to_string(),
            suite.to_string(),
            version.parse().unwrap(),
        )
    });
    Some(rows.collect())
}

fn debian() -> Option<Versions> {
    versions(&[
        ("python3-foo", "unstable", "1.9-1"),
        ("python3-foo", "stable", "1.2-1"),
        ("foo", "unstable", "1.9-1"),
    ])
}

fn providers() -> Providers {
    let provider = |package: &str, suite: &str, provided: Option<&str>| Provider {
        package: package.to_string(),
        version: "3.0-1".parse().unwrap(),
        role: suite.to_string(),
        provided: Provided {
            name: "libbar".to_string(),
            version: provided.map(|version| version.parse().unwrap()),
        },
    };
    Providers::from_iter([
        provider("old-bar", "stable", Some("1.0")),
        provider("new-bar", "unstable", Some("1.6")),
        provider("any-bar", "unstable", None),
    ])
}

fn projects() -> Projects {
    let url = "https://pypi.org/project/foo/".parse().unwrap();
    Projects::from([("foo".to_string(), Project::from_url(url).unwrap())])
}

fn attempts() -> Attempts {
    let today = "2026-12-29".parse().unwrap();
    let attempt = |outcome| Attempt {
        codebase: "foo".to_string(),
        day: today,
        outcome,
    };
    Attempts {
        today,
        attempts: vec![attempt(Outcome::Updated), attempt(Outcome::NothingToDo)],
        last: Default::default(),
    }
}

async fn get_response(path: &str, current: Current) -> Response {
    let (_sender, receiver) = watch::channel(current);
    let request = Request::get(path).body(Body::empty()).unwrap();
    let setup = Setup {
        package: "deb".into(),
        script: "#!/bin/sh".into(),
    };
    freshdebs_site::router(receiver, setup, 60)
        .oneshot(request)
        .await
        .unwrap()
}

async fn get_current(path: &str, current: Current) -> (StatusCode, String) {
    let response = get_response(path, current).await;
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

fn snapshot(debian: Option<Versions>) -> Current {
    Some(Arc::new(Snapshot {
        loaded: "2026-12-30T12:00:00Z".parse().unwrap(),
        packages: parse_packages(include_str!("data/Packages")).unwrap(),
        sources: parse_sources(include_str!("data/Sources")).unwrap(),
        changelogs: Arc::new(
            [("foo".to_string(), "foo (1.10)\n\n  * Fix <b>.".to_string())].into(),
        ),
        debian,
        providers: Some(providers()),
        projects: Some(projects()),
        attempts: Some(attempts()),
        plans: Some(Plans::default()),
        repology: Some(Vec::new()),
        security: None,
        advisories: None,
    }))
}

async fn get_page(path: &str, debian: Option<Versions>) -> (StatusCode, String) {
    get_current(path, snapshot(debian)).await
}

fn assert_contains(text: &str, expected: &[&str]) {
    for expected in expected {
        assert!(text.contains(expected), "{expected} not in {text}");
    }
}

#[tokio::test]
async fn test_index() {
    let (status, text) = get_page("/", debian()).await;
    assert_eq!(status, StatusCode::OK);
    assert_contains(
        &text,
        &[
            r#"<td><a href="/packages/python3-foo">python3-foo</a></td>"#,
            "<td>does &#60;foo&#62;</td>",
            r#"<td><a href="https://packages.debian.org/unstable/python3-foo">1.9-1</a></td>"#,
            r#"<td><a href="https://pypi.org/project/foo/">foo</a> from <a href="/registries/pypi">PyPI</a></td>"#,
            r#"By <a href="/registries/">origin</a>: <a href="/registries/pypi">PyPI</a> (2)</p>"#,
            r#"<td><span class="muted">unknown</span></td>"#,
            r#"<td><span class="muted">not packaged</span></td>"#,
        ],
    );
}

#[tokio::test]
async fn test_index_without_packages() {
    let snapshot = Snapshot {
        loaded: "2026-12-30T12:00:00Z".parse().unwrap(),
        packages: Default::default(),
        sources: Default::default(),
        changelogs: Arc::default(),
        debian: versions(&[]),
        providers: Some(providers()),
        projects: None,
        attempts: None,
        plans: None,
        repology: None,
        security: None,
        advisories: None,
    };
    let (status, text) = get_current("/", Some(Arc::new(snapshot))).await;
    assert_eq!(status, StatusCode::OK);
    assert_contains(&text, &["There are no packages yet."]);
}

#[tokio::test]
async fn test_setup() {
    for (path, content_type, contents) in [
        (
            "/archive.deb",
            "application/vnd.debian.binary-package",
            "deb",
        ),
        (
            "/install.sh",
            "text/x-shellscript; charset=utf-8",
            "#!/bin/sh",
        ),
    ] {
        let response = get_response(path, None).await;
        assert_eq!(response.headers()[header::CONTENT_TYPE], content_type);
        assert_eq!(
            get_current(path, None).await,
            (StatusCode::OK, contents.to_string())
        );
    }
}

#[tokio::test]
async fn test_loading() {
    assert_eq!(
        get_current("/", None).await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "This is still being loaded, try again in a minute.".to_string()
        )
    );
}

#[tokio::test]
async fn test_package() {
    let (status, text) = get_page("/packages/python3-foo", debian()).await;
    assert_eq!(status, StatusCode::OK);
    assert_contains(
        &text,
        &[
            "<h1>python3-foo</h1>",
            r#"<dt>Based on</dt><dd><a href="https://pypi.org/project/foo/">foo</a> from PyPI</dd>"#,
            r#"<a href="https://example.com/foo" rel="nofollow">https://example.com/foo</a>"#,
            "git clone https://git.example.com/foo.git -b main",
            r#"<a href="/pool/foo_1.10.dsc">.dsc</a>"#,
            r#"<a href="/fresh-releases/pkg/foo/python3-foo_1.10.deb">python3-foo_1.10.deb</a>"#,
            r#"<a href="/packages/foo-doc">foo-doc</a>"#,
        ],
    );
}

#[tokio::test]
async fn test_package_without_source() {
    let (status, text) = get_page("/packages/bar", debian()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!text.contains("git clone"));
    assert!(!text.contains("javascript:"));
}

#[tokio::test]
async fn test_unknown_package() {
    assert_eq!(
        get_page("/packages/nope", debian()).await,
        (
            StatusCode::NOT_FOUND,
            "There is no package named nope.".to_string()
        )
    );
}

#[tokio::test]
async fn test_updated_from_debian() {
    let (_, text) = get_page("/packages/python3-foo", debian()).await;
    assert_contains(
        &text,
        &[
            "This is Debian's own package, updated by freshdebs",
            r#"<dt>Debian unstable</dt><dd><a href="https://packages.debian.org/unstable/python3-foo">1.9-1</a></dd>"#,
            r#"<dt>Debian testing</dt><dd class="muted">not available</dd>"#,
            r#"<dt>Debian stable</dt><dd><a href="https://packages.debian.org/stable/python3-foo">1.2-1</a></dd>"#,
            r#"<a href="https://tracker.debian.org/pkg/foo">"#,
        ],
    );
    assert!(!text.contains("experimental"));
    assert!(!text.contains("has a newer version"));
}

#[tokio::test]
async fn test_new_package() {
    let (_, text) = get_page("/packages/bar", debian()).await;
    assert_contains(
        &text,
        &[
            "This package was created by freshdebs.",
            "Debian does not have this package.",
        ],
    );
    assert!(!text.contains("tracker.debian.org"));
}

fn repology_link(repository: &str, name: &str) -> String {
    format!(
        "<dt>Other distributions</dt><dd><a href=\"https://repology.org/tools/project-by\
         ?repo={repository}&#38;name_type=srcname&#38;target_page=project_versions\
         &#38;name={name}\">Versions according to Repology</a></dd>"
    )
}

#[tokio::test]
async fn test_repology() {
    let (_, text) = get_page("/packages/python3-foo", debian()).await;
    assert_contains(&text, &[&repology_link("debian_unstable", "foo")]);

    let get_new = |url: &str| {
        let project = Project::from_url(url.parse().unwrap()).unwrap();
        let mut current = snapshot(debian()).unwrap();
        Arc::make_mut(&mut current).projects = Some([("bar".to_string(), project)].into());
        get_current("/packages/bar", Some(current))
    };
    let (_, text) = get_new("https://crates.io/crates/bar-rs").await;
    assert_contains(&text, &[&repology_link("crates_io", "bar-rs")]);
    // Repology doesn't have the packages from npm.
    let (_, text) = get_new("https://www.npmjs.com/package/bar").await;
    assert!(!text.contains("repology.org"));
}

#[tokio::test]
async fn test_repology_project() {
    let mut current = snapshot(debian()).unwrap();
    let project = |codebase: &str, name: &str| repology::Project {
        codebase: codebase.to_string(),
        name: name.to_string(),
    };
    Arc::make_mut(&mut current).repology = Some(vec![
        project("foo", "python:foo"),
        project("unpackaged", "python:unpackaged"),
    ]);
    let (_, text) = get_current("/packages/python3-foo", Some(current.clone())).await;
    let link = "<a href=\"https://repology.org/project/python:foo/versions\">";
    assert_contains(&text, &[link]);

    let response = get_response("/repology/python:foo", Some(current.clone())).await;
    assert_eq!(StatusCode::TEMPORARY_REDIRECT, response.status());
    assert_eq!(
        "/packages/python3-foo",
        response.headers()[header::LOCATION]
    );
    for path in ["/repology/python:unpackaged", "/repology/foo"] {
        let (status, _) = get_current(path, Some(current.clone())).await;
        assert_eq!(StatusCode::NOT_FOUND, status, "{path}");
    }

    Arc::make_mut(&mut current).repology = None;
    let (status, _) = get_current("/repology/python:foo", Some(current)).await;
    assert_eq!(StatusCode::SERVICE_UNAVAILABLE, status);
}

#[tokio::test]
async fn test_new_binary_package() {
    let (_, text) = get_page("/packages/foo-doc", debian()).await;
    assert_contains(
        &text,
        &["Debian has the source package foo, but it does not build"],
    );
}

#[tokio::test]
async fn test_newer_in_debian() {
    let debian = versions(&[("python3-foo", "unstable", "1.10-1")]);
    let (_, text) = get_page("/packages/python3-foo", debian).await;
    assert_contains(&text, &["Debian unstable has a newer version"]);
}

#[tokio::test]
async fn test_debian_unknown() {
    let (status, text) = get_page("/packages/python3-foo", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_contains(&text, &["The versions in Debian could not be looked up."]);
}

#[tokio::test]
async fn test_cache_control() {
    for (path, current, expected) in [
        ("/", snapshot(debian()), Some("public, max-age=60")),
        (
            "/packages/python3-foo",
            snapshot(debian()),
            Some("public, max-age=60"),
        ),
        ("/packages/nonexistent", snapshot(debian()), None),
        ("/", None, None),
        ("/health", None, None),
    ] {
        let response = get_response(path, current).await;
        let cache_control = response
            .headers()
            .get(header::CACHE_CONTROL)
            .map(|value| value.to_str().unwrap());
        assert_eq!(cache_control, expected, "{path}");
    }
}

/// The contents of all elements with this tag, which can't have attributes.
fn inline<'a>(page: &'a str, tag: &str) -> Vec<&'a str> {
    page.split(&format!("<{tag}>"))
        .skip(1)
        .map(|rest| rest.split_once(&format!("</{tag}>")).unwrap().0)
        .collect()
}

#[tokio::test]
async fn test_security_headers() {
    let (_, page) = get_page("/", debian()).await;
    let hash = |tag| {
        let [text] = inline(&page, tag)[..] else {
            panic!("expected one {tag}");
        };
        BASE64_STANDARD.encode(Sha256::digest(text))
    };
    let policy = format!(
        "default-src 'none'; style-src 'sha256-{}'; script-src 'self' 'sha256-{}'; \
         base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        hash("style"),
        hash("script"),
    );
    for path in ["/", "/packages/nonexistent", "/archive.deb", "/nonexistent"] {
        let response = get_response(path, snapshot(debian())).await;
        let headers = response.headers();
        assert_eq!(headers[header::CONTENT_SECURITY_POLICY], policy, "{path}");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{path}");
    }
}

/// The policy blocks these.
#[tokio::test]
async fn test_no_inline_attributes() {
    for path in ["/", "/packages/python3-foo", "/registries/", "/osv/"] {
        let (status, page) = get_page(path, debian()).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        for attribute in [" style=", " onclick=", " onload="] {
            assert!(!page.contains(attribute), "{attribute} in {path}");
        }
    }
}

fn issue(id: &str, summary: &str, fixed_in: Option<&str>) -> Issue {
    Issue {
        ids: [id.to_string()].into(),
        summary: Some(summary.to_string()),
        fixed_in: fixed_in.map(str::to_string),
        severity: None,
    }
}

#[tokio::test]
async fn test_security() {
    let report = Report {
        fixed: vec![issue("CVE-2026-1", "Crash", None)],
        affected: vec![
            issue("CVE-2026-2", "Runs <anything>", None),
            issue("GHSA-3", "Leak", Some("2.1")),
        ],
        unclear: vec![],
    };
    let current = Arc::new(Snapshot {
        security: Some([("foo".to_string(), report)].into()),
        ..Snapshot::clone(&snapshot(debian()).unwrap())
    });
    let (_, text) = get_current("/", Some(current.clone())).await;
    assert_contains(
        &text,
        &[
            "fixes 1 known vulnerability</a>",
            "has 2 known vulnerabilities</a>",
        ],
    );
    let (_, text) = get_current("/packages/python3-foo", Some(current)).await;
    assert_contains(
        &text,
        &[
            r#"<a href="https://security-tracker.debian.org/tracker/CVE-2026-1">CVE-2026-1</a>: Crash"#,
            "Runs &#60;anything&#62;",
            "no upstream release fixes this yet",
            r#"<a href="https://osv.dev/vulnerability/GHSA-3">GHSA-3</a>: Leak"#,
            "fixed in 2.1, which is not here yet",
        ],
    );
}

#[tokio::test]
async fn test_security_page() {
    let report = Report {
        fixed: vec![issue("CVE-2026-1", "Crash", None)],
        affected: vec![issue("GHSA-2", "Leak", Some("2.0"))],
        unclear: vec![],
    };
    let current = Snapshot {
        security: Some([("foo".to_string(), report)].into()),
        ..Arc::unwrap_or_clone(snapshot(debian()).unwrap())
    };
    let (status, text) = get_current("/security/", Some(Arc::new(current))).await;
    assert_eq!(status, StatusCode::OK);
    let row = r##"#security">foo</a></td>"##;
    assert_eq!(2, text.matches(row).count());
    let (fixed, affected) = text.split_once("Known vulnerabilities</h2>").unwrap();
    assert_contains(fixed, &["CVE-2026-1</a>: Crash</li>", r#"href="/osv/""#]);
    assert_contains(
        affected,
        &["GHSA-2</a>: Leak", "fixed in 2.0, which is not here yet"],
    );
    assert!(!text.contains("Possible vulnerabilities"));
    let (_, text) = get_page("/security/", debian()).await;
    assert_contains(&text, &["have not been looked up yet"]);
}

#[tokio::test]
async fn test_security_not_looked_up() {
    let (_, text) = get_page("/packages/python3-foo", debian()).await;
    assert_contains(
        &text,
        &["Known vulnerabilities have not been looked up yet."],
    );
}

#[tokio::test]
async fn test_advisories() {
    let vulnerability = serde_json::from_value(serde_json::json!({
        "id": "GHSA-1",
        "modified": "2026-01-01T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "foo"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2"}]}],
        }],
    }))
    .unwrap();
    let mut advisories = Advisories::default();
    advisories.add("foo", &"1.5-1".parse().unwrap(), "foo", [&vulnerability]);
    let current = Some(Arc::new(Snapshot {
        advisories: Some(Arc::new(advisories)),
        security: Some([("foo".to_string(), Report::default())].into()),
        ..Snapshot::clone(&snapshot(debian()).unwrap())
    }));
    let (_, text) = get_current("/osv/", current.clone()).await;
    assert_contains(&text, &["It has 1 record at the moment."]);
    let (_, text) = get_page("/osv/", debian()).await;
    assert!(!text.contains("at the moment"));
    let (_, text) = get_current("/packages/python3-foo", current.clone()).await;
    assert_contains(&text, &[r#"<a href="/osv/foo.json">foo.json</a>"#]);
    let (_, text) = get_current("/osv/index.json", current.clone()).await;
    assert_eq!(
        r#"[{"package":"foo","records":1,"modified":"2026-01-01T00:00:00+00:00"}]"#,
        text
    );
    let (_, text) = get_current("/osv/foo.json", current.clone()).await;
    assert_contains(
        &text,
        &[
            r#"[{"schema_version""#,
            r#""id":"x_FRESHDEBS-GHSA-1""#,
            r#"{"fixed":"1.2"}"#,
        ],
    );
    let (status, _) = get_current("/osv/bar.json", current).await;
    assert_eq!(StatusCode::NOT_FOUND, status);
    let (status, _) = get_page("/osv/index.json", debian()).await;
    assert_eq!(StatusCode::SERVICE_UNAVAILABLE, status);
}

#[tokio::test]
async fn test_changelog() {
    let (_, text) = get_page("/packages/python3-foo", debian()).await;
    assert_contains(&text, &["<pre>foo (1.10)\n\n  * Fix &#60;b&#62;.</pre>"]);
}

#[tokio::test]
async fn test_registries() {
    let (status, text) = get_page("/registries/", debian()).await;
    assert_eq!(status, StatusCode::OK);
    assert_contains(
        &text,
        &[
            "<td><a href=\"/registries/npm\">npm</a></td>\n<td>0</td>\n<td>0</td>",
            "<td><a href=\"/registries/pypi\">PyPI</a></td>\n<td>0</td>\n<td>2</td>",
        ],
    );
    assert_eq!(
        Registry::ALL.len(),
        text.matches("<td><a href=\"/registries/").count()
    );
}

#[tokio::test]
async fn test_registry() {
    let (status, text) = get_page("/registries/pypi", debian()).await;
    assert_eq!(status, StatusCode::OK);
    assert_contains(
        &text,
        &[
            "<h1>Packages from PyPI</h1>",
            r#"<a href="https://jelmer.uk/">Jelmer Vernooĳ</a></footer>"#,
            "0 of these 2 packages were",
            r#"<a href="/packages/python3-foo">python3-foo</a>"#,
            r#"<td><a href="https://pypi.org/project/foo/">foo</a></td>"#,
            "<title>29 December\nNewly packaged: 0\nUpdated: 1\nNothing to do: 1</title>",
            "<tr><td>2026-12-29</td><td>0</td><td>1</td><td>1</td></tr>",
        ],
    );
    assert_eq!(2, text.matches("<td><a href=\"/packages/").count());
    let (status, text) = get_page("/registries/crates_io", debian()).await;
    assert_eq!(status, StatusCode::OK);
    assert_contains(
        &text,
        &[
            "There are no results for projects from crates.io yet.",
            "There are no packages yet.",
        ],
    );
    let (status, text) = get_page("/registries/other", debian()).await;
    assert_eq!(status, StatusCode::OK);
    assert_contains(
        &text,
        &[
            "<h1>Other packages</h1>",
            "There are no results for other packages yet.",
        ],
    );
    let (status, _) = get_page("/registries/unknown", debian()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let response = get_response("/registries/crates.io", snapshot(debian())).await;
    assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        response.headers()[header::LOCATION],
        "/registries/crates_io"
    );
}

#[tokio::test]
async fn test_dependencies() {
    let (_, text) = get_page("/packages/python3-foo", debian()).await;
    assert_contains(
        &text,
        &[
            r#"<a href="/dependency/python3%3Aany">python3:any</a>, "#,
            r#">bar (&#62;= 1.0)</a> | <a href="/dependency/libbar">libbar</a></dd>"#,
        ],
    );
    let packages = |text: &str| -> Vec<String> {
        let lines = text
            .lines()
            .filter_map(|line| line.strip_prefix("<li><a href=\""));
        lines
            .map(|line| line.split('"').next().unwrap().to_string())
            .collect()
    };
    let unstable = "https://packages.debian.org/unstable";
    let stable = "https://packages.debian.org/stable";
    for (path, expected) in [
        (
            "/dependency/bar%20%28%3E%3D%201.0%29",
            vec!["/packages/bar".to_string()],
        ),
        ("/dependency/bar%20%28%3E%3D%203.0%29", vec![]),
        (
            "/dependency/libbar",
            vec![
                "/packages/bar".to_string(),
                format!("{unstable}/new-bar"),
                format!("{unstable}/any-bar"),
                format!("{stable}/old-bar"),
            ],
        ),
        (
            "/dependency/libbar%20%28%3E%3D%201.2%29",
            vec!["/packages/bar".to_string(), format!("{unstable}/new-bar")],
        ),
    ] {
        let (status, text) = get_page(path, debian()).await;
        assert_eq!(StatusCode::OK, status, "{path}");
        assert_eq!(expected, packages(&text), "{path}");
    }
    for path in ["/dependency/other", "/dependency/bar%20%28"] {
        let (status, _) = get_page(path, debian()).await;
        assert_eq!(StatusCode::NOT_FOUND, status, "{path}");
    }
}

/// Look up foo, of which the codebase has this plan, last attempt and packages.
async fn get_status(plan: Option<Plan>, last: Option<Result<Outcome, &str>>) -> String {
    let mut current = snapshot(debian()).unwrap();
    let snapshot = Arc::make_mut(&mut current);
    let plans = snapshot.plans.as_mut().unwrap();
    plans.plans = plan
        .map(|plan| ("foo".to_string(), plan))
        .into_iter()
        .collect();
    let last = last.map(|result| LastAttempt {
        day: "2026-12-28".parse().unwrap(),
        campaign: "debianize".to_string(),
        result_code: "dist-command-failed".to_string(),
        result: result.map_err(str::to_string),
    });
    let attempts = snapshot.attempts.as_mut().unwrap();
    attempts.last = last
        .map(|last| ("foo".to_string(), last))
        .into_iter()
        .collect();
    let (status, text) = get_current("/status/?q=Foo", Some(current)).await;
    assert_eq!(status, StatusCode::OK);
    text
}

#[tokio::test]
async fn test_status() {
    let plan = |position| {
        Some(Plan {
            version: Some("1.11".to_string()),
            position,
        })
    };
    let text = get_status(plan(Some(7)), None).await;
    assert_contains(
        &text,
        &[
            r#"<a href="https://pypi.org/project/foo/">foo</a> from <a href="/registries/pypi">PyPI</a>"#,
            "<strong>Planned</strong> for version 1.11, number 7 in the queue",
            r#"<a href="/packages/python3-foo">python3-foo</a> 1.10"#,
        ],
    );
    assert!(!text.contains("Last attempt"));
    assert!(!text.contains("Build logs"));

    let failure = "Last attempt on 2026-12-28: Missing file: &#60;foo&#62;";
    let text = get_status(plan(Some(7)), Some(Err("Missing file: <foo>"))).await;
    assert_contains(&text, &["<strong>Planned</strong>", failure]);
    let text = get_status(plan(None), Some(Err("Missing file: <foo>"))).await;
    assert_contains(
        &text,
        &[
            "<strong>Failed</strong> for version 1.11",
            failure,
            r#"<a href="/cupboard/c/foo/">Build logs</a>"#,
        ],
    );
    for (plan, last, expected) in [
        (plan(None), Some(Ok(Outcome::Updated)), "Packaged"),
        (plan(None), Some(Ok(Outcome::NothingToDo)), "Nothing to do"),
        (plan(None), None, "Tried"),
        (None, None, "Not planned"),
    ] {
        let text = get_status(plan, last).await;
        assert_contains(&text, &[&format!("<strong>{expected}</strong>")]);
        assert!(!text.contains("Build logs"), "{expected}");
    }
}

#[tokio::test]
async fn test_status_building() {
    let mut current = snapshot(debian()).unwrap();
    let plans = Arc::make_mut(&mut current).plans.as_mut().unwrap();
    plans.active.insert("foo".to_string());
    let (_, text) = get_current("/status/?q=python3-foo", Some(current)).await;
    assert_contains(&text, &["<strong>Being built now</strong>"]);
}

#[tokio::test]
async fn test_status_without_matches() {
    let (status, text) = get_page("/status/", debian()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!text.contains("We have no plans"));
    let (_, text) = get_page("/status/?q=%3Cnope%3E", debian()).await;
    assert_contains(
        &text,
        &[
            "We have no plans for a project that matches &#60;nope&#62;.",
            r#"value="&#60;nope&#62;""#,
        ],
    );
    let mut current = snapshot(debian()).unwrap();
    Arc::make_mut(&mut current).plans = None;
    let (_, text) = get_current("/status/?q=foo", Some(current)).await;
    assert_contains(&text, &["The status of projects could not be looked up."]);
}

/// The value of a gauge with exactly these labels.
fn gauge(
    metrics: &MetricsExposition<PrometheusType, PrometheusValue>,
    name: &str,
    labels: &[(&str, &str)],
) -> Option<i64> {
    let labels: BTreeMap<&str, &str> = labels.iter().copied().collect();
    let sample = metrics.families.get(name)?.iter_samples().find(|sample| {
        let found = sample.get_labelset().unwrap();
        let found = found
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()));
        found.collect::<BTreeMap<_, _>>() == labels
    })?;
    match &sample.value {
        PrometheusValue::Gauge(value) => value.as_i64(),
        other => panic!("{name} is not a gauge: {other:?}"),
    }
}

#[tokio::test]
async fn test_metrics() {
    let mut current = snapshot(debian()).unwrap();
    let snapshot = Arc::make_mut(&mut current);
    let last = LastAttempt {
        day: "2026-12-28".parse().unwrap(),
        campaign: "debianize".to_string(),
        result_code: "dist-command-failed".to_string(),
        result: Err("No such file".to_string()),
    };
    snapshot.attempts.as_mut().unwrap().last = [("foo".to_string(), last)].into();
    let report = Report {
        fixed: vec![
            issue("CVE-2026-1", "Crash", None),
            Issue {
                severity: Some(Severity::High),
                ..issue("CVE-2026-2", "Leak", Some("1.10"))
            },
        ],
        ..Report::default()
    };
    snapshot.security = Some([("foo".to_string(), report)].into());
    snapshot.repology = None;
    // Make python3-foo (1.10-1~fresh1) superseded by an unstable version.
    snapshot.debian = versions(&[("python3-foo", "unstable", "1.10-1")]);
    let loaded = snapshot.loaded.timestamp();
    let (_sender, receiver) = watch::channel(Some(current));
    let request = Request::get("/metrics").body(Body::empty()).unwrap();
    let response = freshdebs_site::metrics::router(receiver)
        .oneshot(request)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let metrics = parse_prometheus(std::str::from_utf8(&body).unwrap()).unwrap();
    for (name, labels, expected) in [
        ("last_refresh_timestamp_seconds", vec![], Some(loaded)),
        ("source_packages", vec![], Some(1)),
        (
            "binary_packages",
            vec![("registry", "pypi"), ("origin", "debian")],
            Some(2),
        ),
        (
            "binary_packages",
            vec![("registry", "unknown"), ("origin", "new")],
            Some(1),
        ),
        ("superseded_binary_packages", vec![], Some(1)),
        ("data_source_up", vec![("source", "debian")], Some(1)),
        ("data_source_up", vec![("source", "repology")], Some(0)),
        (
            "projects",
            vec![("registry", "pypi"), ("state", "failed")],
            Some(1),
        ),
        (
            "codebases",
            vec![
                ("campaign", "debianize"),
                ("last_result_code", "dist-command-failed"),
            ],
            Some(1),
        ),
        (
            "vulnerability_info",
            vec![
                ("source_package", "foo"),
                ("vulnerability", "CVE-2026-2"),
                ("status", "fixed"),
                ("severity", "high"),
                ("fixed_version", "1.10"),
            ],
            Some(1),
        ),
    ] {
        let value = gauge(&metrics, &format!("freshdebs_{name}"), &labels);
        assert_eq!(value, expected, "{name} {labels:?}");
    }
}

#[tokio::test]
async fn test_metrics_are_not_public() {
    let (status, _) = get_page("/metrics", debian()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
