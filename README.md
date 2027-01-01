# freshdebs

This is the code behind [freshdebs.org](https://www.freshdebs.org/), an apt
repository with Debian packages of popular upstream projects that are not in
Debian yet, or that have a newer release than Debian does.

The packages are generated automatically, by rule-based tools like
[debianize and lintian-brush](https://salsa.debian.org/jelmer/debian-codemods),
and nobody reviews them before they are published. The
[janitor](https://github.com/jelmer/janitor) runs those tools, builds the
packages and publishes the archive.

## Using the repository

See [the homepage](https://www.freshdebs.org/) for how to add it to apt.

## Layout

- `discovery/`: finds popular projects on registries such as PyPI, crates.io and
  npm that are missing from Debian or out of date there, and queues them in the
  janitor. The `discover` program has a command for each registry. `rank` updates the
  list of popular projects, and `schedule` creates codebases in the janitor and queues
  those with new versions.
- `site/`: the public web site
- `common/`: code that `discovery/` and `site/` share, such as the list of
  registries
- `archive-package/`: the `freshdebs-archive` package, which adds the repository
  and its signing key to apt
- `deploy/`: configuration of the janitor, and the containers and timers that run
  everything

## Development

`common/`, `discovery/` and `site/` are crates in one workspace:

```sh
cargo test --workspace
```

They currently depend on unreleased versions of some other crates, from branches
of their repositories.

To see what would be queued for a registry, without needing a janitor:

```sh
cargo run --bin discover -- npm --dry-run 100 schedule
```

## Deployment

`deploy/deploy.sh user@host` copies the checkout to a server, builds the images
there and restarts the services. This aborts any run in progress.

## License

GPL, version 3 or later; see [LICENSE](LICENSE). The files in `archive-package/`
are under CC0 1.0 instead.
