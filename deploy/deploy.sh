#!/bin/sh
# Copy this checkout to a server, and rebuild and restart the services.
#
# This restarts the worker too, which aborts any run in progress.
set -e

target=${1:?usage: $0 user@host}
cd "$(dirname "$0")/.."

rsync -a --delete --exclude=__pycache__ --exclude=target \
    Cargo.toml Cargo.lock Containerfile.discovery Containerfile.site archive-package common deploy discovery site "$target:/srv/freshdebs/src/"

ssh "$target" sh -e <<'EOF'
units=~/.config/containers/systemd/freshdebs
mkdir -p "$units" ~/.config/systemd/user /srv/freshdebs/redis /srv/freshdebs/prometheus
rsync -a --delete /srv/freshdebs/src/deploy/quadlet/ "$units/"
cp -r /srv/freshdebs/src/deploy/*.timer /srv/freshdebs/src/deploy/*.timer.d ~/.config/systemd/user/
/srv/freshdebs/src/deploy/build.sh
systemctl --user daemon-reload
systemctl --user restart freshdebs-pod
systemctl --user enable --now freshdebs-repology.timer
registries=$(podman run --rm localhost/freshdebs/discovery:latest discover registries </dev/null)
for registry in $registries; do
    systemctl --user enable --now "freshdebs-rank@$registry.timer" "freshdebs-schedule@$registry.timer"
done
systemctl --user --no-pager list-units 'freshdebs*'
EOF
