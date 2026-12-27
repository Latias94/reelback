#!/usr/bin/env python3
"""Plan, publish, and verify the Reelback workspace on crates.io (Python 3.9+ stdlib only)."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import unittest
from dataclasses import dataclass
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]

_NUM = r"(?:0|[1-9][0-9]*)"
_PRE = rf"(?:{_NUM}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_SEMVER_BODY = rf"{_NUM}\.{_NUM}\.{_NUM}(?:-{_PRE}(?:\.{_PRE})*)?"
TAG_RE = re.compile(rf"^v(?P<version>{_SEMVER_BODY})$")


@dataclass(frozen=True)
class ReleasePlan:
    version: str
    order: list
    package_dir: Path


def parse_tag(tag):
    match = TAG_RE.fullmatch(tag)
    if not match:
        raise ValueError(
            f"Invalid release tag {tag!r}; expected vX.Y.Z (with optional SemVer prerelease)"
        )
    return match.group("version")


def resolve_version(tag, expected_version):
    if tag is not None:
        tag_version = parse_tag(tag)
        if expected_version is not None and expected_version != tag_version:
            raise ValueError(
                f"--expected-version {expected_version} conflicts with --tag {tag} (implies {tag_version})"
            )
        return tag_version
    return expected_version


def _toposort(pending):
    order = []
    pending = {name: set(deps) for name, deps in pending.items()}
    while pending:
        ready = min((name for name, deps in pending.items() if not deps), default=None)
        if ready is None:
            raise ValueError(f"Dependency cycle blocks {sorted(pending)}")
        order.append(ready)
        del pending[ready]
        for deps in pending.values():
            deps.discard(ready)
    return order


def plan_from_metadata(metadata, expected_version=None):
    packages = {
        p["name"]: p
        for p in metadata["packages"]
        if p["id"] in metadata["workspace_members"]
        and (p["publish"] is None or "crates-io" in p["publish"])
    }
    if not packages:
        raise ValueError("No publishable Reelback workspace crates found")

    versions = {p["version"] for p in packages.values()}
    if len(versions) != 1:
        raise ValueError(f"Expected one publishable workspace version, found {sorted(versions)}")
    version = versions.pop()

    if expected_version is not None and version != expected_version:
        raise ValueError(f"Expected version {expected_version}, found {version}")

    # Include normal, build, optional, AND versioned dev-dependencies between workspace crates:
    # Cargo validates versioned dev-dependencies against crates.io even with `--no-verify`.
    pending = {}
    for name, package in packages.items():
        pending[name] = set()
        for dep in package["dependencies"]:
            if not dep.get("path"):
                continue
            dep_name = dep["name"]
            is_dev = dep.get("kind") == "dev"
            if dep["req"] == "*":
                if is_dev:
                    continue
                raise ValueError(f"{name} needs a versioned, publishable {dep_name}")
            if dep_name in packages:
                if dep_name != name:
                    pending[name].add(dep_name)
            elif not is_dev:
                raise ValueError(f"{name} depends on unpublishable workspace crate {dep_name}")

    order = _toposort(pending)
    package_dir = Path(metadata["target_directory"]) / "package"
    return ReleasePlan(version=version, order=order, package_dir=package_dir)


def release_plan(expected_version=None):
    result = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
        cwd=ROOT,
        capture_output=True,
        check=True,
        env={k: v for k, v in os.environ.items() if k != "CARGO_REGISTRY_TOKEN"},
    )
    metadata = json.loads(result.stdout)
    return plan_from_metadata(metadata, expected_version=expected_version)


def release_checksums(args, plan):
    """Pin every expected SHA-256 digest before polling the index or uploading anything."""
    archives = {name: f"{name}-{plan.version}.crate" for name in plan.order}
    if args.checksums:
        entries = {}
        for line in args.checksums.read_text(encoding="utf-8").splitlines():
            match = re.fullmatch(r"([0-9a-fA-F]{64})\s+\*?(.+\.crate)", line)
            if not match:
                raise ValueError(f"Malformed checksum in {args.checksums}")
            filename = Path(match[2]).name
            if filename in entries:
                raise ValueError(f"Duplicate checksum for {filename} in {args.checksums}")
            entries[filename] = match[1].lower()
        missing = set(archives.values()) - entries.keys()
        if missing:
            raise ValueError(f"Missing SHA-256 checksums for {sorted(missing)}")
        return {name: entries[filename] for name, filename in archives.items()}

    command = ["cargo", "package", "--locked", "--no-verify"]
    for name in plan.order:
        command.extend(["-p", name])
    subprocess.run(
        command,
        cwd=ROOT,
        check=True,
        timeout=args.publish_timeout,
        env={k: v for k, v in os.environ.items() if k != "CARGO_REGISTRY_TOKEN"},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return {
        name: hashlib.sha256((plan.package_dir / filename).read_bytes()).hexdigest()
        for name, filename in archives.items()
    }


def release_notes(version, *, changelog=None):
    path = changelog if changelog is not None else ROOT / "CHANGELOG.md"
    text = path.read_text(encoding="utf-8")
    sections = re.split(r"^##[ \t]+", text, flags=re.MULTILINE)[1:]
    matches = []
    for section in sections:
        title, _, body = section.partition("\n")
        if re.fullmatch(rf"\[{re.escape(version)}\](?:\s+-\s+.+)?", title.strip()):
            matches.append(body.strip())
    if len(matches) != 1 or not matches[0]:
        raise ValueError(
            f"Expected exactly one non-empty changelog section for {version} in {path}"
        )
    return matches[0] + "\n"


def index_url(name):
    name = name.lower()
    if len(name) <= 2:
        prefix = str(len(name))
    elif len(name) == 3:
        prefix = f"3/{name[0]}"
    else:
        prefix = f"{name[:2]}/{name[2:4]}"
    return f"https://index.crates.io/{prefix}/{name}"


def visible(name, version, timeout, expected):
    request = Request(
        index_url(name),
        headers={"User-Agent": "reelback-release (github.com/Latias94/reelback)"},
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            for line in response:
                record = json.loads(line)
                if record["name"] == name and record["vers"] == version:
                    if record["yanked"]:
                        raise RuntimeError(f"{name} {version} is yanked")
                    if record.get("cksum") != expected:
                        raise RuntimeError(
                            f"{name} {version} SHA-256 checksum mismatch: "
                            f"expected {expected}, crates.io returned a different or missing cksum"
                        )
                    return True
            return False
    except HTTPError as error:
        if error.code == 404:
            return False
        if error.code != 429 and error.code < 500:
            raise RuntimeError(f"Index returned HTTP {error.code} for {name}") from None
        raise


def check_index(name, version, deadline, interval, *, wait, expected):
    while time.monotonic() < deadline:
        try:
            timeout = max(0.1, min(15, deadline - time.monotonic()))
            found = visible(name, version, timeout, expected)
            if found or not wait:
                return found
        except (URLError, OSError, HTTPException):
            print(f"Retrying sparse index for {name}", file=sys.stderr)
        time.sleep(max(0, min(interval, deadline - time.monotonic())))
    raise TimeoutError(f"Timed out checking {name} {version} on crates.io")


def publish(args, plan, checksums):
    version = plan.version
    order = plan.order
    journal = {
        "sha": os.environ.get("GITHUB_SHA"),
        "version": version,
        "dry_run": args.dry_run,
        "crates": {name: "pending" for name in order},
    }

    def record(name, status):
        journal["crates"][name] = status
        print(f"{name} {version}: {status}", flush=True)
        if args.journal:
            args.journal.parent.mkdir(parents=True, exist_ok=True)
            temp = args.journal.with_name(args.journal.name + ".tmp")
            temp.write_text(json.dumps(journal, indent=2) + "\n", encoding="utf-8")
            temp.replace(args.journal)

    def submit(names):
        command = ["cargo", "publish", "--locked"]
        for name in names:
            command.extend(["-p", name])
            record(name, "checking-package" if args.dry_run else "publishing")
        command.extend(["--registry", "crates-io"])
        if args.dry_run:
            command.append("--dry-run")
        if args.no_verify:
            command.append("--no-verify")
        try:
            subprocess.run(
                command,
                cwd=ROOT,
                check=True,
                timeout=args.publish_timeout,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            for name in names:
                record(name, "dry-run-failed" if args.dry_run else "publish-failed")
            raise

    def indexed(name, wait):
        record(name, "awaiting-index" if wait else "checking")
        try:
            return check_index(
                name,
                version,
                time.monotonic() + args.index_timeout,
                args.poll_interval,
                wait=wait,
                expected=checksums[name],
            )
        except (RuntimeError, ValueError, OSError):
            record(name, "visibility-failed" if wait else "check-failed")
            raise

    missing = []
    for name in order:
        if indexed(name, wait=False):
            record(name, "already-published")
        elif args.dry_run:
            missing.append(name)
        else:
            submit([name])
            indexed(name, wait=True)
            record(name, "published")
    if missing:
        submit(missing)
        for name in missing:
            record(name, "dry-run")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan-only", action="store_true")
    mode.add_argument("--package-only", action="store_true")
    mode.add_argument("--check-changelog", metavar="VERSION")
    mode.add_argument("--extract-notes", metavar="VERSION")
    mode.add_argument("--verify-published", action="store_true")
    mode.add_argument("--yes", action="store_true", help="Publish missing versions to crates.io")
    parser.add_argument("--tag", help="Release tag (vX.Y.Z with optional SemVer prerelease)")
    parser.add_argument("--expected-version")
    parser.add_argument(
        "--checksums",
        type=Path,
        help="Use a trusted sha256sum file (SHA256  name-version.crate) instead of packaging",
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--index-timeout", type=int, default=300)
    parser.add_argument("--poll-interval", type=float, default=2)
    parser.add_argument("--publish-timeout", type=int, default=300)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-verify", action="store_true")
    parser.add_argument("--journal", type=Path)
    args = parser.parse_args()

    if args.checksums and not (args.verify_published or args.yes):
        parser.error("--checksums requires --verify-published or --yes")
    if args.output and not args.extract_notes:
        parser.error("--output requires --extract-notes")
    if (args.dry_run or args.no_verify or args.journal) and not args.yes:
        parser.error("--dry-run, --no-verify and --journal require --yes")
    if args.index_timeout <= 0 or args.publish_timeout <= 0 or not args.poll_interval > 0:
        parser.error("timeouts and polling interval must be positive")

    expected_version = resolve_version(args.tag, args.expected_version)

    if args.check_changelog is not None or args.extract_notes is not None:
        target_version = args.check_changelog or args.extract_notes or ""
        if expected_version is not None and target_version != expected_version:
            raise ValueError(
                f"Changelog version {target_version} conflicts with expected version {expected_version}"
            )
        notes = release_notes(target_version)
        if args.output:
            args.output.write_text(notes, encoding="utf-8")
        elif args.extract_notes:
            sys.stdout.write(notes)
        return

    plan = release_plan(expected_version=expected_version)
    if args.plan_only:
        print(json.dumps({"version": plan.version, "crates": plan.order}, indent=2))
        return

    checksums = release_checksums(args, plan)
    if args.package_only:
        for name in plan.order:
            print(f"{checksums[name]}  {name}-{plan.version}.crate")
        return

    if args.verify_published:
        deadline = time.monotonic() + args.index_timeout
        for name in plan.order:
            check_index(
                name,
                plan.version,
                deadline,
                args.poll_interval,
                wait=True,
                expected=checksums[name],
            )
            print(f"Verified {name} {plan.version}")
    else:
        publish(args, plan, checksums)


class PublishTests(unittest.TestCase):
    """Offline regression checks. Run with `python -m unittest tools/publish.py`."""

    @staticmethod
    def _mock_metadata(version="0.1.0"):
        def pkg(name, norm_deps, dev_deps=()):
            deps = [
                {"name": d, "req": f"^{version}", "kind": None, "path": f"/repo/{d}"}
                for d in norm_deps
            ]
            deps.extend(
                {"name": d, "req": f"^{version}", "kind": "dev", "path": f"/repo/{d}"}
                for d in dev_deps
            )
            return {
                "id": f"path+file:///repo/{name}#{version}",
                "name": name,
                "version": version,
                "publish": None,
                "dependencies": deps,
            }

        pkgs = [
            pkg("reelback-wire", ()),
            pkg("reelback-derive", (), dev_deps=("reelback-wire",)),
            pkg("reelback-core", ("reelback-wire",)),
            pkg("reelback-simnet", ("reelback-core", "reelback-wire")),
            pkg("reelback-relay", ("reelback-core", "reelback-wire"), dev_deps=("reelback-simnet",)),
            pkg("reelback", ("reelback-core", "reelback-derive", "reelback-simnet", "reelback-wire"), dev_deps=("reelback-relay",)),
        ]
        return {
            "target_directory": "/repo/target",
            "workspace_members": [p["id"] for p in pkgs],
            "packages": pkgs,
        }

    def test_tag_parsing(self):
        self.assertEqual(resolve_version("v0.1.0", None), "0.1.0")
        self.assertEqual(resolve_version("v0.2.0-rc.1", None), "0.2.0-rc.1")
        with self.assertRaises(ValueError):
            resolve_version("0.1.0", None)
        with self.assertRaises(ValueError):
            resolve_version("v0.1.0", "0.2.0")

    def test_toposort_respects_versioned_dev_dependencies(self):
        plan = plan_from_metadata(self._mock_metadata("0.1.0"), expected_version="0.1.0")
        order = plan.order
        self.assertLess(order.index("reelback-wire"), order.index("reelback-derive"))
        self.assertLess(order.index("reelback-simnet"), order.index("reelback-relay"))
        self.assertLess(order.index("reelback-relay"), order.index("reelback"))

    def test_checksum_mismatch_is_fatal(self):
        from io import BytesIO
        from unittest.mock import patch

        record = {"name": "reelback-wire", "vers": "0.1.0", "yanked": False, "cksum": "0" * 64}
        for wait in (False, True):
            response = BytesIO(json.dumps(record).encode())
            with patch(__name__ + ".urlopen", return_value=response) as request:
                with self.assertRaisesRegex(RuntimeError, "SHA-256 checksum mismatch"):
                    check_index(
                        "reelback-wire",
                        "0.1.0",
                        time.monotonic() + 1,
                        0,
                        wait=wait,
                        expected="1" * 64,
                    )
                request.assert_called_once()

    def test_changelog_extraction(self):
        notes = release_notes("0.1.0")
        self.assertIn("Highlights", notes)
        with self.assertRaises(ValueError):
            release_notes("9.9.9")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        main()
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Release failed: {error}")
