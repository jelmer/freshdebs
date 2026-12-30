#!/bin/sh
# Add the freshdebs.org repository to apt, by installing freshdebs-archive.
set -e

url=https://www.freshdebs.org/archive.deb

# All in a function, so that nothing happens if the download is cut off.
main() {
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    # apt reads the package as another user.
    chmod 755 "$tmp"
    if command -v curl >/dev/null; then
        curl -fsSLo "$tmp/archive.deb" "$url"
    else
        wget -qO "$tmp/archive.deb" "$url"
    fi
    apt install --yes "$tmp/archive.deb"
    apt update
}

main
