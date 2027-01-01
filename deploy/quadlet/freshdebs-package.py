#!/usr/bin/python3
"""Run a packaging command, then point the Vcs-* fields at our repository.

Runs in the packaging branch, as the command of a janitor campaign.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from debian.debian_support import Version
from debmutate.changelog import ChangelogEditor
from debmutate.control import ControlEditor
from debmutate.debcargo import DebcargoControlShimEditor

BASE_URL = "https://git.freshdebs.org/"
REPOSITORY = "deb [trusted=yes] https://www.freshdebs.org freshdebs main"
DEBIAN = "https://deb.debian.org/debian sid main"
# Without a tilde, a single letter can also be a release, like 2026b.
PRERELEASE = re.compile(
    r"(~(a|b|c|rc|alpha|beta|dev|pre)|\d\.?(a|b|rc|alpha|beta|dev|pre)\d)[.\d]*$"
)
MESSAGE = f"Point Vcs-* headers at {BASE_URL}"


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], check=True, stdout=subprocess.PIPE, text=True
    ).stdout


def head() -> str | None:
    """Return the current commit, or None if there are no commits yet."""
    result = subprocess.run(
        ["git", "rev-parse", "--quiet", "--verify", "HEAD"],
        check=False,
        stdout=subprocess.PIPE,
        text=True,
    )
    return result.stdout.strip() or None


def upstream_version() -> str | None:
    """Return the upstream version in debian/changelog, if there is one."""
    try:
        with ChangelogEditor() as changelog:
            return changelog[0].version.upstream_version
    except FileNotFoundError:
        return None


def is_prerelease(version: str) -> bool:
    return PRERELEASE.search(version.partition("+")[0]) is not None


def report(result: dict[str, object]) -> None:
    """Report a result, to the janitor as well if that runs this."""
    print(result["description"], file=sys.stderr)
    if path := os.environ.get("SVP_RESULT"):
        Path(path).write_text(json.dumps(result))


def has_version(wanted: str) -> bool:
    """Check whether the packaging already has an upstream version.

    That can be the case without the package being in the archive.
    """
    path = os.environ.get("SVP_RESULT")
    if not path or not Path(path).exists():
        return False
    result = json.loads(Path(path).read_text())
    if result.get("result_code") != "nothing-to-do":
        return False
    version = upstream_version()
    # Upstream versions can have dashes too.
    return version is not None and Version(f"{version}-1") >= Version(f"{wanted}-1")


def import_uploads() -> dict[str, object] | None:
    """Commit uploads to Debian that are missing from the packaging repository.

    Returns the result of this if it failed.
    """
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "result.json"
        # The codemod that runs after this writes the result for the janitor.
        env = {**os.environ, "SVP_API": "1", "SVP_RESULT": str(path)}
        command = ["deb-import-uncommitted", f"--apt-repository={DEBIAN}"]
        returncode = subprocess.call(command, env=env)
        if returncode == 0:
            return None
        if not path.exists():
            raise subprocess.CalledProcessError(returncode, command)
        result: dict[str, object] = json.loads(path.read_text())
    return None if result["result_code"] == "nothing-to-do" else result


def update_control(codebase: str, branch: str) -> bool:
    """Set the Vcs-* fields, and return whether that changed anything."""
    vcs_git = f"{BASE_URL}{codebase}.git -b {branch}"
    subpath = git("rev-parse", "--show-prefix").strip().rstrip("/")
    if subpath:
        vcs_git += f" [{subpath}]"
    editor: ControlEditor | DebcargoControlShimEditor
    if Path("debian/debcargo.toml").exists():
        editor = DebcargoControlShimEditor.from_debian_dir("debian")
    else:
        editor = ControlEditor()
    with editor as control:
        source = control.source
        source["Vcs-Git"] = vcs_git
        source["Vcs-Browser"] = f"{BASE_URL}{codebase}"
    return bool(git("status", "--porcelain", "--untracked-files=no", "--", "debian"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--codebase", required=True)
    parser.add_argument("--branch", required=True, help="branch we publish to")
    parser.add_argument(
        "--changelog", action="store_true", help="mention the change in the changelog"
    )
    parser.add_argument(
        "--version", help="upstream version that is not in the archive yet"
    )
    parser.add_argument("command", nargs="+")
    args = parser.parse_args(argv)

    command = args.command
    if command[0] == "debianize":
        # So that packages can depend on others of ours.
        command = [command[0], f"--extra-repository={REPOSITORY}", *command[1:]]

    # TODO(jelmer): Import these for debcargo packages as well; deb-import-uncommitted
    # doesn't support them.
    if (
        command[0] == "deb-new-upstream"
        and not Path("debian/debcargo.toml").exists()
        and (failure := import_uploads())
    ):
        report(failure)
        return 1

    before = head()
    old_version = upstream_version()
    returncode = subprocess.call(command)
    version = upstream_version()
    changelog_entry = args.changelog
    if returncode != 0:
        if head() != before or not args.version or not has_version(args.version):
            return returncode
        report(
            {
                "description": f"Packaging already has upstream version {version}",
                "context": {"upstream_version": version},
            }
        )
        # Otherwise ours would be newer than the same version in Debian.
        changelog_entry = False
    elif head() == before:
        # Not worth a new version by itself.
        return 0

    # The tools go by debian/watch and the tags, which can have pre-releases.
    if (
        version
        and is_prerelease(version)
        and not (old_version and is_prerelease(old_version))
    ):
        report(
            {
                "result_code": "pre-release",
                "description": f"{version} is a pre-release",
            }
        )
        return 1

    if not update_control(args.codebase, args.branch):
        return 0
    if changelog_entry and os.environ.get("DEB_UPDATE_CHANGELOG") != "leave":
        maintainer = (os.environ["DEBFULLNAME"], os.environ["DEBEMAIL"])
        with ChangelogEditor() as changelog:
            changelog.add_entry([MESSAGE + "."], maintainer=maintainer)
    git("commit", "--quiet", "--message", f"{MESSAGE}.", "--", "debian")
    return 0


if __name__ == "__main__":
    sys.exit(main())
