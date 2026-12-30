//! The package registries that upstream projects come from.

use osv::schema::Ecosystem;
use url::Url;

/// A place where projects are published.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Registry {
    Bioconductor,
    Cpan,
    Cran,
    CratesIo,
    Go,
    Hackage,
    Npm,
    Octave,
    /// Not a registry; for source packages in Debian and git repositories of projects
    /// that aren't on any of the others.
    Other,
    Packagist,
    PyPI,
    RubyGems,
}

impl Registry {
    pub const ALL: [Registry; 12] = [
        Registry::Bioconductor,
        Registry::Cpan,
        Registry::Cran,
        Registry::CratesIo,
        Registry::Go,
        Registry::Hackage,
        Registry::Npm,
        Registry::Octave,
        Registry::Other,
        Registry::Packagist,
        Registry::PyPI,
        Registry::RubyGems,
    ];

    /// Whether this is for projects that aren't on a registry.
    pub fn is_other(&self) -> bool {
        *self == Registry::Other
    }

    fn name(&self) -> &'static str {
        match self {
            Registry::Bioconductor => "Bioconductor",
            Registry::Cpan => "CPAN",
            Registry::Cran => "CRAN",
            Registry::CratesIo => "crates.io",
            Registry::Go => "Go",
            Registry::Hackage => "Hackage",
            Registry::Npm => "npm",
            Registry::Octave => "Octave",
            Registry::Other => "Other",
            Registry::Packagist => "Packagist",
            Registry::PyPI => "PyPI",
            Registry::RubyGems => "RubyGems",
        }
    }

    /// The one with this name in our URLs and in the database.
    pub fn from_slug(slug: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|registry| registry.slug() == slug)
    }

    /// Its name in our URLs and in the database. For the registries that Repology
    /// has, this is the name of the repository there.
    pub fn slug(&self) -> &'static str {
        match self {
            Registry::Bioconductor => "bioconductor",
            Registry::Cpan => "cpan",
            Registry::Cran => "cran",
            Registry::CratesIo => "crates_io",
            Registry::Go => "go",
            Registry::Hackage => "hackage",
            Registry::Npm => "npm",
            Registry::Octave => "octave",
            Registry::Other => "other",
            Registry::Packagist => "packagist",
            Registry::PyPI => "pypi",
            Registry::RubyGems => "rubygems",
        }
    }

    /// Name of the repository in Repology, if that has it.
    pub fn repology_repository(&self) -> Option<&'static str> {
        match self {
            Registry::Cpan
            | Registry::Cran
            | Registry::CratesIo
            | Registry::Hackage
            | Registry::PyPI
            | Registry::RubyGems => Some(self.slug()),
            Registry::Other => Some("debian_unstable"),
            Registry::Bioconductor
            | Registry::Go
            | Registry::Npm
            | Registry::Octave
            | Registry::Packagist => None,
        }
    }

    /// A name in the form in which the registry compares names.
    pub fn normalize_name(&self, name: &str) -> String {
        let name = name.to_lowercase();
        match self {
            Registry::PyPI => {
                let parts = name.split(['-', '_', '.']).filter(|part| !part.is_empty());
                parts.collect::<Vec<_>>().join("-")
            }
            Registry::CratesIo => name.replace('_', "-"),
            _ => name,
        }
    }

    pub fn url(&self) -> &'static str {
        match self {
            Registry::Bioconductor => "https://bioconductor.org/",
            Registry::Cpan => "https://metacpan.org/",
            Registry::Cran => "https://cran.r-project.org/",
            Registry::CratesIo => "https://crates.io/",
            Registry::Other => "https://www.debian.org/",
            Registry::Go => "https://pkg.go.dev/",
            Registry::Hackage => "https://hackage.haskell.org/",
            Registry::Npm => "https://www.npmjs.com/",
            Registry::Octave => "https://packages.octave.org/",
            Registry::Packagist => "https://packagist.org/",
            Registry::PyPI => "https://pypi.org/",
            Registry::RubyGems => "https://rubygems.org/",
        }
    }

    /// Page about a project.
    pub fn project_url(&self, project: &str) -> String {
        match self {
            Registry::Bioconductor => format!("{}packages/{project}/", self.url()),
            Registry::Cpan => format!("{}dist/{project}", self.url()),
            Registry::Cran => format!("{}package={project}", self.url()),
            Registry::CratesIo => format!("{}crates/{project}", self.url()),
            // Repositories are URLs without the scheme.
            Registry::Other if project.contains('/') => format!("https://{project}"),
            Registry::Other => format!("https://tracker.debian.org/pkg/{project}"),
            Registry::Go => format!("{}{project}", self.url()),
            Registry::Hackage => format!("{}package/{project}", self.url()),
            Registry::Npm => format!("{}package/{project}", self.url()),
            Registry::Octave => format!("{}{project}/", self.url()),
            Registry::Packagist => format!("{}packages/{project}", self.url()),
            Registry::PyPI => format!("{}project/{project}/", self.url()),
            Registry::RubyGems => format!("{}gems/{project}", self.url()),
        }
    }

    /// Its ecosystem in OSV, if that has it.
    pub fn osv_ecosystem(&self) -> Option<Ecosystem> {
        match self {
            Registry::Bioconductor => Some(Ecosystem::Bioconductor),
            // TODO(jelmer): OSV doesn't have CPAN; use the CPAN Security Advisory
            // Database. The tracker of Debian covers what is in Debian.
            Registry::Cpan => None,
            Registry::Cran => Some(Ecosystem::CRAN),
            Registry::CratesIo => Some(Ecosystem::CratesIO),
            // The versions in there are Debian's own.
            Registry::Other => None,
            Registry::Go => Some(Ecosystem::Go),
            Registry::Hackage => Some(Ecosystem::Hackage),
            Registry::Npm => Some(Ecosystem::Npm),
            Registry::Octave => None,
            Registry::Packagist => Some(Ecosystem::Packagist),
            Registry::PyPI => Some(Ecosystem::PyPI),
            Registry::RubyGems => Some(Ecosystem::RubyGems),
        }
    }
}

impl std::fmt::Display for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// A project on a package registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    pub name: String,
    pub registry: Registry,
    pub url: Url,
}

impl Project {
    /// Recognise the page of a project on one of the registries we know.
    pub fn from_url(url: Url) -> Option<Self> {
        let path: Vec<&str> = url.path_segments()?.filter(|s| !s.is_empty()).collect();
        let (registry, name) = match (url.host_str()?, path.as_slice()) {
            ("pypi.org", ["project", name]) => (Registry::PyPI, name.to_string()),
            ("crates.io", ["crates", name]) => (Registry::CratesIo, name.to_string()),
            ("metacpan.org", ["dist", name]) => (Registry::Cpan, name.to_string()),
            ("bioconductor.org", ["packages", name]) => (Registry::Bioconductor, name.to_string()),
            ("hackage.haskell.org", ["package", name]) => (Registry::Hackage, name.to_string()),
            (host @ ("github.com" | "gitlab.com"), [_, _]) => {
                (Registry::Other, format!("{host}/{}", path.join("/")))
            }
            ("tracker.debian.org", ["pkg", name]) => (Registry::Other, name.to_string()),
            ("pkg.go.dev", [_, ..]) => (Registry::Go, path.join("/")),
            // The others are where it used to be.
            (
                "packages.octave.org" | "octave.sourceforge.net" | "octave.sourceforge.io",
                [name],
            )
            | ("gnu-octave.github.io", ["packages", name]) => (Registry::Octave, name.to_string()),
            ("packagist.org", ["packages", vendor, name]) => {
                (Registry::Packagist, format!("{vendor}/{name}"))
            }
            ("rubygems.org", ["gems", name]) => (Registry::RubyGems, name.to_string()),
            ("cran.r-project.org", [path]) => {
                (Registry::Cran, path.strip_prefix("package=")?.to_string())
            }
            ("www.npmjs.com", ["package", name]) => (Registry::Npm, name.to_string()),
            ("www.npmjs.com", ["package", scope, name]) if scope.starts_with('@') => {
                (Registry::Npm, format!("{scope}/{name}"))
            }
            _ => return None,
        };
        Some(Self {
            name,
            registry,
            url,
        })
    }
}
