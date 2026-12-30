//! Queue popular upstream projects for packaging.

use clap::Parser;
use freshdebs_common::registry::Registry;
use freshdebs_discovery::{
    registry::{
        Bioconductor, Cpan, Cran, CratesIo, Go, Hackage, Npm, Octave, Other, Packagist, PyPI,
        RubyGems,
    },
    repology, run, Error,
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about)]
struct Args {
    #[command(subcommand)]
    source: Source,
}

#[derive(clap::Subcommand)]
#[command(rename_all = "lower")]
enum Source {
    /// R packages in Bioconductor
    Bioconductor(run::Options),
    /// Perl distributions on CPAN
    Cpan(run::Options),
    /// R packages on CRAN
    Cran(run::Options),
    /// Crates on crates.io
    #[command(name = "crates_io")]
    CratesIo(run::Options),
    /// Go modules
    Go(run::Options),
    /// Haskell packages on Hackage
    Hackage(run::Options),
    /// JavaScript packages on npm
    Npm(run::Options),
    /// Packages for GNU Octave
    Octave(run::Options),
    /// Packages in Debian that are out of date, and projects that aren't on a registry
    Other(run::Options),
    /// PHP packages on Packagist
    Packagist(run::Options),
    /// Python projects on PyPI
    PyPI {
        #[command(flatten)]
        options: run::Options,

        /// Mapping from PyPI projects to Debian packages, from dh-python
        #[arg(long, default_value = "/usr/share/dh-python/dist/cpython3_fallback")]
        pydist: PathBuf,
    },
    /// Print the names of the registries that there are commands for
    Registries,
    /// Import what other distributions package from Repology
    Repology(repology::Options),
    /// Ruby gems on RubyGems
    RubyGems(run::Options),
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    match Args::parse().source {
        Source::Bioconductor(options) => run::run(&Bioconductor::load().await?, options).await,
        Source::Cpan(options) => run::run(&Cpan::load().await?, options).await,
        Source::Cran(options) => run::run(&Cran::load().await?, options).await,
        Source::CratesIo(options) => run::run(&CratesIo::new()?, options).await,
        Source::Go(options) => run::run(&Go::default(), options).await,
        Source::Hackage(options) => run::run(&Hackage, options).await,
        Source::Npm(options) => run::run(&Npm, options).await,
        Source::Octave(options) => run::run(&Octave::load().await?, options).await,
        Source::Other(options) => run::run(&Other::load().await?, options).await,
        Source::Packagist(options) => run::run(&Packagist, options).await,
        Source::PyPI { options, pydist } => run::run(&PyPI::load(&pydist)?, options).await,
        Source::Registries => {
            for registry in Registry::ALL {
                println!("{}", registry.slug());
            }
            Ok(())
        }
        Source::Repology(options) => repology::run(options).await,
        Source::RubyGems(options) => run::run(&RubyGems, options).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use std::collections::BTreeSet;

    #[test]
    fn test_args() {
        let command = Args::command();
        command.clone().debug_assert();
        let sources: BTreeSet<&str> = command.get_subcommands().map(|c| c.get_name()).collect();
        // The names of the timers and in the database have to match.
        let registries = Registry::ALL.iter().map(Registry::slug);
        assert_eq!(
            registries
                .chain(["registries", "repology"])
                .collect::<BTreeSet<_>>(),
            sources
        );
    }
}
