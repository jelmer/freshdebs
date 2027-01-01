use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use freshdebs_site::archive::Archive;
use freshdebs_site::snapshot::{self, Services};
use freshdebs_site::Setup;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio::sync::watch;
use url::Url;

/// Public web site for freshdebs.org.
#[derive(Debug, Parser)]
struct Args {
    /// Address to listen on
    #[arg(long, default_value = "localhost:8000")]
    listen: String,

    /// Address to serve metrics for Prometheus on
    #[arg(long, default_value = "localhost:8001")]
    metrics_listen: String,

    /// URL of the apt archive to list packages from
    #[arg(long, default_value = "http://localhost:9915/")]
    archive_url: String,

    /// URL that the files in the apt archive are relative to
    #[arg(long, default_value = "http://localhost:8090/")]
    pool_url: String,

    /// URL of the janitor's runner, to look up upstream projects
    #[arg(long, default_value = "http://localhost:9911/")]
    runner_url: Url,

    /// The janitor's database, to look up what projects are called in Repology. This
    /// user can only read that
    #[arg(long, default_value = "postgresql://freshdebs_site@localhost/janitor")]
    database_url: PgConnectOptions,

    /// Number of seconds that browsers and proxies may cache pages for
    #[arg(long, default_value_t = 300)]
    cache_max_age: u32,

    /// Path to the freshdebs-archive package
    #[arg(long)]
    archive_package: PathBuf,

    /// Path to the script that adds the repository to apt
    #[arg(long)]
    install_script: PathBuf,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args = Args::parse();
    let setup = Setup {
        package: std::fs::read(&args.archive_package)?.into(),
        script: std::fs::read(&args.install_script)?.into(),
    };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    log::info!("Listening on {}", listener.local_addr()?);
    let metrics_listener = tokio::net::TcpListener::bind(&args.metrics_listen).await?;
    log::info!("Serving metrics on {}", metrics_listener.local_addr()?);
    let archive = Archive::new(client.clone(), &args.archive_url, &args.pool_url);
    let udd = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(30))
        .connect_lazy_with(udd::public_mirror_options());
    let janitor = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(30))
        .connect_lazy_with(args.database_url);
    let (sender, receiver) = watch::channel(None);
    let services = Services {
        archive,
        udd,
        janitor,
        client,
        runner_url: args.runner_url,
    };
    let metrics = freshdebs_site::metrics::router(receiver.clone());
    let router = freshdebs_site::router(receiver, setup, args.cache_max_age);
    let refresh = tokio::spawn(snapshot::refresh(services, sender));
    // Without the refresh, the site would only have old data.
    tokio::select! {
        served = axum::serve(listener, router) => served?,
        served = axum::serve(metrics_listener, metrics) => served?,
        refreshed = refresh => {
            refreshed?;
            return Err("no longer looking for new packages".into());
        }
    }
    Ok(())
}
