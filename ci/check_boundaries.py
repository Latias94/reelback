#!/usr/bin/env python3
"""Mechanical boundary and invariant gate for the Reelback workspace (ADR-0001..0005).

Uses Python 3.11+ standard library only.
Exits non-zero on any Enforced violation; prints Measured warnings without failing.
"""

from __future__ import annotations

import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent

ALLOWED_INTERNAL_DEPS: dict[str, set[str]] = {
    "reelback-wire": set(),
    "reelback-core": {"reelback-wire"},
    "reelback-simnet": {"reelback-wire", "reelback-core"},
    "reelback-baryx": {"reelback-wire", "reelback-core"},
    "reelback": {"reelback-wire", "reelback-core", "reelback-simnet", "reelback-baryx"},
}

BANNED_EXTERNAL_DEPS: set[str] = {
    "tokio",
    "async-std",
    "smol",
    "web-sys",
    "wasm-bindgen",
    "js-sys",
    "bevy_ecs",
    "wgpu",
    "winit",
    "openssl-sys",
    "zstd-sys",
}

CORE_NO_PHYSICS_CRATES: set[str] = {"reelback-wire", "reelback-core", "reelback-simnet"}

NO_STD_AND_SAFE_LIBS: list[pathlib.Path] = [
    ROOT / "src" / "lib.rs",
    ROOT / "crates" / "reelback-wire" / "src" / "lib.rs",
    ROOT / "crates" / "reelback-core" / "src" / "lib.rs",
    ROOT / "crates" / "reelback-simnet" / "src" / "lib.rs",
    ROOT / "crates" / "reelback-baryx" / "src" / "lib.rs",
]

MAX_FACADE_DAG_DEPTH = 3
MAX_AGENTS_LINES = 150


def parse_toml(path: pathlib.Path) -> dict:
    return tomllib.loads(path.read_bytes().decode("utf-8"))


def rel(path: pathlib.Path) -> str:
    return path.relative_to(ROOT).as_posix()


def strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", src)


def dependency_package(name: str, dependency: str | dict, workspace_deps: dict) -> str:
    if isinstance(dependency, dict) and dependency.get("workspace"):
        dependency = workspace_deps[name]
    return dependency.get("package", name) if isinstance(dependency, dict) else name


def check_crate_dag(errors: list[str]) -> None:
    root_manifest = ROOT / "Cargo.toml"
    root = parse_toml(root_manifest)
    workspace_deps = root["workspace"]["dependencies"]
    manifests = [root_manifest, *sorted((ROOT / "crates").glob("*/Cargo.toml"))]
    graph: dict[str, set[str]] = {}

    for manifest in manifests:
        data = root if manifest == root_manifest else parse_toml(manifest)
        pkg_name = data["package"]["name"]
        publish_deps: set[str] = set()
        dev_deps: set[str] = set()
        for table in [data, *data.get("target", {}).values()]:
            for kind in ("dependencies", "build-dependencies", "dev-dependencies"):
                group = dev_deps if kind == "dev-dependencies" else publish_deps
                for name, dep in table.get(kind, {}).items():
                    group.add(dependency_package(name, dep, workspace_deps))

        all_deps = publish_deps | dev_deps
        internal = {d for d in all_deps if d == "reelback" or d.startswith("reelback-")}
        graph[pkg_name] = internal & publish_deps

        if pkg_name not in ALLOWED_INTERNAL_DEPS:
            errors.append(f"[DAG] unexpected workspace crate `{pkg_name}` in {rel(manifest)}")
            continue

        disallowed = internal - ALLOWED_INTERNAL_DEPS[pkg_name]
        if disallowed:
            errors.append(f"[DAG] `{pkg_name}` has forbidden internal deps: {sorted(disallowed)}")

        banned = all_deps & BANNED_EXTERNAL_DEPS
        if banned:
            errors.append(f"[DEPS] `{pkg_name}` depends on banned crates: {sorted(banned)}")

        if pkg_name in CORE_NO_PHYSICS_CRATES:
            phys = {d for d in publish_deps if d.startswith("baryx") or d.startswith("rapier")}
            if phys:
                errors.append(f"[PHYSICS_PURITY] `{pkg_name}` must not depend on physics crates: {sorted(phys)}")

    def depth(node: str, trail: set[str]) -> int:
        if node in trail:
            errors.append(f"[DAG] dependency cycle detected involving `{node}`")
            return 99
        children = graph.get(node, set())
        return 0 if not children else 1 + max(depth(c, trail | {node}) for c in children)

    for crate in graph:
        d = depth(crate, set())
        if d > MAX_FACADE_DAG_DEPTH:
            errors.append(f"[DAG] `{crate}` depth is {d}, exceeding max {MAX_FACADE_DAG_DEPTH}")


def check_lib_attributes_and_source(errors: list[str]) -> None:
    for path in NO_STD_AND_SAFE_LIBS:
        if not path.exists():
            errors.append(f"[MISSING] expected library root {rel(path)}")
            continue
        code = strip_comments(path.read_text(encoding="utf-8"))
        if "#![no_std]" not in code:
            errors.append(f"[NO_STD] missing `#![no_std]` in {rel(path)}")
        if "#![forbid(unsafe_code)]" not in code:
            errors.append(f"[UNSAFE] missing `#![forbid(unsafe_code)]` in {rel(path)}")

    unsafe_re = re.compile(r"\bunsafe\s*(\{|fn\b|impl\b|trait\b)")
    forbidden: list[tuple[re.Pattern[str], str]] = [
        (re.compile(r"\bprocess::abort\b"), "library code must not call process::abort"),
        (re.compile(r"\bmem::forget\b"), "library code must not call mem::forget"),
        (re.compile(r"\bpub\s+mod\s+__private\b"), "forbidden `pub mod __private` escape hatch"),
    ]
    privacy_re = re.compile(r"(?:_agent-scratch|_repo-ref|100\.\d+\.\d+\.\d+|[A-Z]:\\\\)")

    rs_files = list((ROOT / "src").rglob("*.rs")) + list((ROOT / "crates").rglob("*.rs"))
    for path in sorted(rs_files):
        rpath = rel(path)
        raw = path.read_text(encoding="utf-8")
        code = strip_comments(raw)
        is_src = "/src/" in rpath or rpath.startswith("src/")
        if is_src and unsafe_re.search(code):
            errors.append(f"[UNSAFE] `unsafe` is forbidden in library source {rpath}")
        if is_src:
            for pat, msg in forbidden:
                if pat.search(code):
                    errors.append(f"[HYGIENE] {msg} ({rpath})")
        if privacy_re.search(raw):
            errors.append(f"[PRIVACY] private path/IP pattern detected in {rpath}")


def check_governance(errors: list[str], warnings: list[str]) -> None:
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    if "/repo-ref" not in gitignore:
        errors.append("[PRIVACY] `.gitignore` must ignore `/repo-ref`")

    agents = ROOT / "AGENTS.md"
    if not agents.exists():
        errors.append("[DOCS] missing root AGENTS.md")
    else:
        lines = len(agents.read_text(encoding="utf-8").splitlines())
        if lines > MAX_AGENTS_LINES:
            errors.append(f"[DOCS] AGENTS.md has {lines} lines (max {MAX_AGENTS_LINES})")
        elif lines > 100:
            warnings.append(f"[MEASURED] AGENTS.md has {lines} lines (target <= 100)")

    for doc_path in [agents, ROOT / "ARCHITECTURE.md", *sorted((ROOT / "docs").rglob("*.md"))]:
        if doc_path.exists():
            txt = doc_path.read_text(encoding="utf-8")
            if re.search(r"(?:_agent-scratch|_repo-ref|100\.\d+\.\d+\.\d+|[C-Z]:\\)", txt):
                errors.append(f"[PRIVACY] private host path/IP leaked in {rel(doc_path)}")


def main() -> int:
    errors: list[str] = []
    warnings: list[str] = []
    check_crate_dag(errors)
    check_lib_attributes_and_source(errors)
    check_governance(errors, warnings)

    for w in warnings:
        print(w)
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print("check_boundaries.py: OK (all enforced gates passed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
