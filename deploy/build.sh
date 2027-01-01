#!/bin/sh
# Build the images that the quadlets run, or only the ones that are named.
set -e

src=/srv/freshdebs/src
# TODO(jelmer): Use the published janitor images once the fixes are merged.
staging='http://[2a01:348:125:8::5]:8085/git'
janitor="$staging/janitor.git#_freshdebs"

# The staging server is only reachable over IPv6, so builds that fetch from it
# need the host network.
build() {
    name=$1
    shift
    podman build --tag="localhost/freshdebs/$name:latest" "$@"
}

# The commit that our branch of a repository is at. Used as build argument, since
# cached layers would otherwise keep an old clone.
commit() {
    git ls-remote --exit-code "$staging/$1.git" refs/heads/_freshdebs | cut -f1
}

[ $# -gt 0 ] || set -- postgres site discovery janitor-runner janitor-git-store janitor-cupboard janitor-worker worker

for image; do
    case $image in
        postgres)
            build postgres --file="$src/deploy/quadlet/Containerfile.postgres" "$src/deploy/quadlet" ;;
        worker)
            # Based on janitor-worker.
            debian_codemods=$(commit debian-codemods)
            breezy_debian=$(commit breezy-debian)
            breezy=$(commit breezy)
            upstream_ontologist_py=$(commit upstream-ontologist-py)
            build worker --network=host \
                --build-arg="DEBIAN_CODEMODS=$debian_codemods" \
                --build-arg="BREEZY_DEBIAN=$breezy_debian" \
                --build-arg="BREEZY=$breezy" \
                --build-arg="UPSTREAM_ONTOLOGIST_PY=$upstream_ontologist_py" \
                --file="$src/deploy/quadlet/Containerfile.worker" "$src/deploy/quadlet" ;;
        site)
            build site --network=host --file="$src/Containerfile.site" "$src" ;;
        discovery)
            build discovery --network=host --file="$src/Containerfile.discovery" "$src" ;;
        janitor-runner | janitor-git-store | janitor-cupboard | janitor-worker)
            dockerfile=Dockerfile_$(echo "${image#janitor-}" | tr - _)
            build "$image" --network=host --env=CARGO_BUILD_JOBS=8 --file="$dockerfile" "$janitor" ;;
        *)
            echo "unknown image: $image" >&2
            exit 1 ;;
    esac
done
