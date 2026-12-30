use debian_control::lossy::Provided;
use freshdebs_site::archive::{parse_packages, parse_sources, Error, Origin, Package, Source};

#[test]
fn test_no_packages() {
    assert!(parse_packages("").unwrap().is_empty());
}

#[test]
fn test_packages() {
    let packages: Vec<Package> = parse_packages(include_str!("data/Packages"))
        .unwrap()
        .into_values()
        .collect();
    assert_eq!(
        packages,
        [
            Package {
                name: "bar".to_string(),
                version: "2.0-1~fresh1".parse().unwrap(),
                origin: Origin::New,
                codebase: "bar".to_string(),
                source: "bar".to_string(),
                summary: "does bar".to_string(),
                description: vec![],
                homepage: None,
                depends: None,
                provides: vec![Provided {
                    name: "libbar".to_string(),
                    version: Some("1.5".parse().unwrap()),
                }],
                filename: "debianize/pkg/bar/bar_2.0.deb".to_string(),
                debug_symbols: Some("debianize/pkg/bar/bar-dbgsym_2.0.deb".to_string()),
            },
            Package {
                name: "foo-doc".to_string(),
                version: "1.10-1~fresh1".parse().unwrap(),
                origin: Origin::Debian,
                codebase: "foo".to_string(),
                source: "foo".to_string(),
                summary: "documentation for foo".to_string(),
                description: vec![],
                homepage: None,
                depends: None,
                provides: vec![],
                filename: "fresh-releases/pkg/foo/foo-doc_1.10.deb".to_string(),
                debug_symbols: None,
            },
            Package {
                name: "python3-foo".to_string(),
                version: "1.10-1~fresh1".parse().unwrap(),
                origin: Origin::Debian,
                codebase: "foo".to_string(),
                source: "foo".to_string(),
                summary: "does <foo>".to_string(),
                description: vec![
                    "With a longer\ndescription.".to_string(),
                    "In two paragraphs.".to_string(),
                ],
                homepage: Some("https://example.com/foo".parse().unwrap()),
                depends: Some("python3:any, bar (>= 1.0) | libbar".parse().unwrap()),
                provides: vec![],
                filename: "fresh-releases/pkg/foo/python3-foo_1.10.deb".to_string(),
                debug_symbols: None,
            },
        ]
    );
}

#[test]
fn test_package_without_filename() {
    let result = parse_packages("Package: foo\nVersion: 1\nArchitecture: all\n");
    assert!(matches!(result, Err(Error::Paragraph(_))), "{result:?}");
}

#[test]
fn test_package_from_unknown_campaign() {
    let result = parse_packages(
        "Package: foo\nVersion: 1\nArchitecture: all\nFilename: control/pkg/foo/foo_1.deb\n",
    );
    assert!(
        matches!(result, Err(Error::UnexpectedPath(_))),
        "{result:?}"
    );
}

#[test]
fn test_sources() {
    let sources: Vec<Source> = parse_sources(include_str!("data/Sources"))
        .unwrap()
        .into_values()
        .collect();
    assert_eq!(
        sources,
        [Source {
            name: "foo".to_string(),
            version: "1.10-1~fresh1".parse().unwrap(),
            vcs_git: Some("https://git.example.com/foo.git -b main".to_string()),
            dsc: "pool/foo_1.10.dsc".to_string(),
            packaging: Some("pool/foo_1.10-1~fresh1.debian.tar.xz".to_string()),
        }]
    );
}

#[test]
fn test_source_without_dsc() {
    let result = parse_sources("Package: foo\nVersion: 1\nDirectory: pool\n");
    assert!(matches!(result, Err(Error::MissingDsc(name)) if name == "foo"));
}
