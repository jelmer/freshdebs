#!/bin/sh
# Create the tarball that sbuild unpacks for each build, with a link for every
# build_distribution in janitor.conf.
set -e

arch=$(dpkg --print-architecture)
dir=/root/.cache/sbuild
tarball="sid-$arch-sbuild.tar.xz"

mkdir -p "$dir"
new=$(mktemp -d "$dir/new.XXXXXX")
trap 'rm -rf "$new"' EXIT
# Builds fetch dependencies from our own repository over HTTPS.
mmdebstrap --variant=buildd --mode=unshare --arch="$arch" --components=main \
    --include=ca-certificates \
    sid "$new/$tarball" http://deb.debian.org/debian
mv "$new/$tarball" "$dir/$tarball"

for dist in freshdebs control; do
    ln -sfn "$tarball" "$dir/$dist-$arch-sbuild.tar.xz"
done
