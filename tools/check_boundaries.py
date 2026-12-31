#!/usr/bin/env python3
"""Mechanical boundary and invariant gate for the Reelback workspace (ADR-0001..0006).

Uses Python 3.11+ standard library only.
Exits non-zero on any Enforced violation; prints Measured warnings without failing.
"""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent

ALLOWED_INTERNAL_DEPS: dict[str, set[str]] = {
    "reelback-wire": set(),
    "reelback-core": {"reelback-wire"},
    "reelback-simnet": {"reelback-wire", "reelback-core"},
    "reelback-baryx": {"reelback-wire", "reelback-core"},
    "reelback-derive": set(),
    "reelback": {
        "reelback-relay",
        "reelback-wire",
        "reelback-core",
        "reelback-simnet",
        "reelback-baryx",
        "reelback-derive",
    },
    # Isolated M2/M3 transport drivers & Mode C relay server (ADR-0001, ADR-0003, ADR-0004).
    "reelback-webtransport-native": {"reelback-wire", "reelback-core", "reelback-driver-tokio"},
    "reelback-driver-tokio": {"reelback-core"},
    "reelback-ws": {"reelback-wire", "reelback-core", "reelback-driver-tokio"},
    "reelback-webtransport-web": {"reelback-wire", "reelback-core"},
    "reelback-relay": {"reelback-wire", "reelback-core"},
    "reelback-steam": {"reelback-wire", "reelback-core"},
    "reelback-udp": {"reelback-wire", "reelback-core"},
    "reelback-webrtc": {"reelback-wire", "reelback-core"},
    "reelback-trace": {"reelback-wire", "reelback-core"},
    # Non-published stress testing, multi-transport loadgen, and benchmark harness crate.
    "reelback-stress": {
        "reelback",
        "reelback-wire",
        "reelback-core",
        "reelback-simnet",
        "reelback-baryx",
        "reelback-relay",
        "reelback-steam",
        "reelback-udp",
        "reelback-webrtc",
        "reelback-webtransport-native",
        "reelback-ws",
    },
}

STRESS_BENCH_CRATES: set[str] = {
    "reelback-stress",
}

CORE_AND_FACADE_CRATES: set[str] = {
    "reelback-wire",
    "reelback-core",
    "reelback-simnet",
    "reelback-baryx",
    "reelback-derive",
    "reelback-relay",
    "reelback-steam",
    "reelback-trace",
    "reelback",
}

NATIVE_TRANSPORT_CRATES: set[str] = {
    "reelback-webtransport-native",
    "reelback-driver-tokio",
    "reelback-ws",
}

SANS_IO_TRANSPORT_CRATES: set[str] = {
    "reelback-udp",
    "reelback-webrtc",
}

WEB_TRANSPORT_CRATES: set[str] = {
    "reelback-webtransport-web",
}

GLOBAL_BANNED_EXTERNAL_DEPS: set[str] = {
    "bevy_ecs",
    "wgpu",
    "winit",
    "openssl-sys",
    "zstd-sys",
}

CORE_FACADE_BANNED_EXTERNAL_DEPS: set[str] = {
    "tokio",
    "async-std",
    "smol",
    "wtransport",
    "tokio-tungstenite",
    "str0m",
    "web-sys",
    "wasm-bindgen",
    "js-sys",
}

NATIVE_TRANSPORT_BANNED_EXTERNAL_DEPS: set[str] = {
    "web-sys",
    "wasm-bindgen",
    "js-sys",
}

SANS_IO_TRANSPORT_BANNED_EXTERNAL_DEPS: set[str] = {
    "tokio",
    "async-std",
    "smol",
    "wtransport",
    "tokio-tungstenite",
    "web-sys",
    "wasm-bindgen",
    "js-sys",
}

WEB_TRANSPORT_BANNED_EXTERNAL_DEPS: set[str] = {
    "tokio",
    "async-std",
    "smol",
    "wtransport",
    "tokio-tungstenite",
    "str0m",
}

CORE_NO_PHYSICS_CRATES: set[str] = {
    "reelback-wire",
    "reelback-core",
    "reelback-simnet",
    "reelback-derive",
    "reelback-relay",
    "reelback-steam",
    "reelback-trace",
    "reelback-udp",
    "reelback-webrtc",
    "reelback-webtransport-native",
    "reelback-driver-tokio",
    "reelback-ws",
    "reelback-webtransport-web",
}

NO_STD_LIBS: list[pathlib.Path] = [
    ROOT / "src" / "lib.rs",
    ROOT / "crates" / "reelback-wire" / "src" / "lib.rs",
    ROOT / "crates" / "reelback-core" / "src" / "lib.rs",
    ROOT / "crates" / "reelback-simnet" / "src" / "lib.rs",
    ROOT / "crates" / "reelback-baryx" / "src" / "lib.rs",
    ROOT / "crates" / "reelback-relay" / "src" / "lib.rs",
    ROOT / "crates" / "reelback-steam" / "src" / "lib.rs",
    ROOT / "crates" / "reelback-trace" / "src" / "lib.rs",
    ROOT / "crates" / "reelback-udp" / "src" / "lib.rs",
    ROOT / "crates" / "reelback-webtransport-web" / "src" / "lib.rs",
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
    member_manifests = [
        (ROOT / m / "Cargo.toml").resolve() for m in root["workspace"]["members"]
    ]
    disk_manifests = {root_manifest.resolve(), *(p.resolve() for p in (ROOT / "crates").glob("*/Cargo.toml"))}
    unregistered = disk_manifests - set(member_manifests)
    if unregistered:
        errors.append(
            f"[DAG] unregistered crate manifest(s) on disk: {sorted(rel(p) for p in unregistered)}"
        )
    manifests = sorted(set(member_manifests))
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

        # Allow dev-dependencies in integration tests (e.g. testing transport with baryx/simnet)
        # while strictly constraining publish_deps on the crate DAG!
        disallowed = (internal & publish_deps) - ALLOWED_INTERNAL_DEPS[pkg_name]
        if disallowed:
            errors.append(f"[DAG] `{pkg_name}` has forbidden internal deps: {sorted(disallowed)}")

        banned = all_deps & GLOBAL_BANNED_EXTERNAL_DEPS
        if pkg_name in CORE_AND_FACADE_CRATES:
            banned |= all_deps & CORE_FACADE_BANNED_EXTERNAL_DEPS
        elif pkg_name in NATIVE_TRANSPORT_CRATES:
            banned |= publish_deps & NATIVE_TRANSPORT_BANNED_EXTERNAL_DEPS
        elif pkg_name in SANS_IO_TRANSPORT_CRATES:
            banned |= publish_deps & SANS_IO_TRANSPORT_BANNED_EXTERNAL_DEPS
        elif pkg_name in WEB_TRANSPORT_CRATES:
            banned |= publish_deps & WEB_TRANSPORT_BANNED_EXTERNAL_DEPS
        elif pkg_name in STRESS_BENCH_CRATES:
            banned |= publish_deps & NATIVE_TRANSPORT_BANNED_EXTERNAL_DEPS
            if data.get("package", {}).get("publish") is not False:
                errors.append(f"[PUBLISH] `{pkg_name}` stress/bench crate must set `publish = false`")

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
        if crate in STRESS_BENCH_CRATES:
            continue
        d = depth(crate, set())
        if d > MAX_FACADE_DAG_DEPTH:
            errors.append(f"[DAG] `{crate}` depth is {d}, exceeding max {MAX_FACADE_DAG_DEPTH}")

    check_lockfile_transitive_purity(root, workspace_deps, errors)
    check_default_license_purity(errors)


def check_default_license_purity(errors: list[str]) -> None:
    """Ensure default and narrow feature trees honor license and TLS feature boundaries."""
    offline = "--offline" in sys.argv[1:]
    feature_checks: list[tuple[str, list[str], set[str], str]] = [
        ("reelback", [], {"webpki-roots"}, "default features must not pull CDLA-Permissive-2.0"),
        ("reelback-baryx", [], {"webpki-roots"}, "default features must not pull CDLA-Permissive-2.0"),
        ("reelback-ws", [], {"webpki-roots"}, "default features must not pull CDLA-Permissive-2.0"),
        ("reelback-udp", [], {"webpki-roots"}, "default features must not pull CDLA-Permissive-2.0"),
        (
            "reelback-ws",
            ["--no-default-features"],
            {"rustls", "tokio-rustls", "rustls-native-certs", "webpki-roots"},
            "`--no-default-features` must stay free of TLS crates",
        ),
        (
            "reelback-ws",
            ["--no-default-features", "--features", "tls"],
            {"rustls-native-certs", "webpki-roots"},
            "`tls` feature must stay free of root-store crates",
        ),
    ]
    for crate, extra_flags, forbidden, reason in feature_checks:
        cmd = [
            "cargo",
            "tree",
            "--locked",
            "-p",
            crate,
            *extra_flags,
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ]
        if offline:
            cmd.insert(3, "--offline")
        proc = subprocess.run(
            cmd,
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode != 0:
            stderr = (proc.stderr or "").strip()
            errors.append(
                f"[LICENSE] `cargo tree` failed for `{crate}` ({' '.join(extra_flags) or 'default'}): {stderr}"
            )
            continue
        for line in (proc.stdout or "").splitlines():
            pkg = line.strip().split(" ", 1)[0]
            if pkg in forbidden:
                errors.append(f"[LICENSE] `{crate}` ({reason}): forbidden dependency `{pkg}`")
                break


def check_lockfile_transitive_purity(
    root: dict,
    workspace_deps: dict,
    errors: list[str],
) -> None:
    lock_path = ROOT / "Cargo.lock"
    if not lock_path.is_file():
        errors.append("[LOCK] missing checked-in Cargo.lock")
        return

    core_banned = CORE_FACADE_BANNED_EXTERNAL_DEPS | GLOBAL_BANNED_EXTERNAL_DEPS | {
        "quinn",
        "quinn-proto",
        "tokio-rustls",
    }
    sans_io_banned = SANS_IO_TRANSPORT_BANNED_EXTERNAL_DEPS | GLOBAL_BANNED_EXTERNAL_DEPS | {
        "quinn",
        "quinn-proto",
        "tokio-rustls",
    }
    native_banned = NATIVE_TRANSPORT_BANNED_EXTERNAL_DEPS | GLOBAL_BANNED_EXTERNAL_DEPS
    web_banned = WEB_TRANSPORT_BANNED_EXTERNAL_DEPS | GLOBAL_BANNED_EXTERNAL_DEPS | {
        "quinn",
        "quinn-proto",
        "tokio-rustls",
    }

    checks: list[tuple[str, set[str], list[str | None]]] = [
        *((crate, core_banned, [None, "wasm32-unknown-unknown"]) for crate in sorted(CORE_AND_FACADE_CRATES) if crate != "reelback-derive"),
        ("reelback-derive", core_banned, [None]),
        *((crate, sans_io_banned, [None]) for crate in sorted(SANS_IO_TRANSPORT_CRATES)),
        *((crate, native_banned, [None]) for crate in sorted(NATIVE_TRANSPORT_CRATES | STRESS_BENCH_CRATES)),
        *((crate, web_banned, [None, "wasm32-unknown-unknown"]) for crate in sorted(WEB_TRANSPORT_CRATES)),
    ]

    offline = "--offline" in sys.argv[1:]
    for crate, banned_set, targets in checks:
        for target in targets:
            cmd = [
                "cargo",
                "tree",
                "--locked",
                "-p",
                crate,
                "--edges",
                "normal,build",
                "--all-features",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ]
            if offline:
                cmd.insert(3, "--offline")
            if target is not None:
                cmd.extend(["--target", target])
            proc = subprocess.run(
                cmd,
                cwd=ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if proc.returncode != 0:
                stderr = (proc.stderr or "").strip()
                errors.append(
                    f"[TRANSITIVE_DEPS] `cargo tree` failed for `{crate}` (target={target or 'host'}): {stderr}"
                )
                continue
            reached: set[str] = set()
            for line in (proc.stdout or "").splitlines():
                line = line.strip()
                if not line:
                    continue
                pkg_name = line.split(" ", 1)[0]
                if pkg_name != crate:
                    reached.add(pkg_name)
            leaked = reached & banned_set
            if leaked:
                errors.append(
                    f"[TRANSITIVE_DEPS] `{crate}` (target={target or 'host'}) transitively reaches banned crates: {sorted(leaked)}"
                )
            if crate in CORE_NO_PHYSICS_CRATES:
                phys = {d for d in reached if d.startswith("baryx") or d.startswith("rapier")}
                if phys:
                    errors.append(
                        f"[TRANSITIVE_PHYSICS] `{crate}` (target={target or 'host'}) transitively reaches physics crates: {sorted(phys)}"
                    )


def check_lib_attributes_and_source(errors: list[str]) -> None:
    for path in NO_STD_LIBS:
        if not path.exists():
            errors.append(f"[MISSING] expected library root {rel(path)}")
            continue
        code = strip_comments(path.read_text(encoding="utf-8"))
        if "#![no_std]" not in code:
            errors.append(f"[NO_STD] missing `#![no_std]` in {rel(path)}")

    # Cargo resolves explicit paths, implicit src/bin and benches, and custom build scripts.
    metadata = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"],
        cwd=ROOT, capture_output=True, encoding="utf-8", check=False,
    )
    if metadata.returncode:
        errors.append(f"[TARGETS] cargo metadata failed: {metadata.stderr.strip()}")
        return
    production = {
        pathlib.Path(target["src_path"])
        for package in json.loads(metadata.stdout)["packages"]
        for target in package["targets"]
        if not set(target["kind"]) & {"test", "example"}
    }
    for path in sorted(production):
        code = strip_comments(path.read_text(encoding="utf-8"))
        if "#![forbid(unsafe_code)]" not in code:
            errors.append(f"[UNSAFE] missing `#![forbid(unsafe_code)]` in {rel(path)}")

    unsafe_re = re.compile(r"(?:\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)|#\[\s*unsafe\s*\()")
    forbidden: list[tuple[re.Pattern[str], str]] = [
        (re.compile(r"\bprocess::abort\b"), "library code must not call process::abort"),
        (re.compile(r"\bmem::forget\b"), "library code must not call mem::forget"),
        (re.compile(r"\bpub\s+mod\s+__private\b"), "forbidden `pub mod __private` escape hatch"),
    ]
    privacy_re = re.compile(
        r"(?:_agent[-]scratch|_repo[-]ref|\b100\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|"
        r"\b[a-z]:[\\/]|\bssh\s+(?:win|mac(?:book)?)\b)", re.IGNORECASE,
    )
    public = {ROOT / "AGENTS.md", ROOT / "ARCHITECTURE.md", *ROOT.glob("README*")}
    public.update((ROOT / "crates").glob("*/README*"))
    for tree in ("docs", "website/src", "tools", ".github"):
        public.update((ROOT / tree).rglob("*"))
    for path in sorted(public):
        if path.is_file() and privacy_re.search(path.read_text(encoding="utf-8", errors="ignore")):
            errors.append(f"[PRIVACY] private path/IP pattern detected in {rel(path)}")

    rs_files = [
        *(ROOT / "src").rglob("*.rs"),
        *(ROOT / "crates").rglob("*.rs"),
        *(ROOT.glob("build.rs")),
    ]
    for path in sorted(set(rs_files)):
        rpath = rel(path)
        raw = path.read_text(encoding="utf-8")
        code = strip_comments(raw)
        is_src = "/src/" in rpath or rpath.startswith("src/") or rpath.endswith("build.rs")
        if is_src and unsafe_re.search(code):
            errors.append(f"[UNSAFE] `unsafe` is forbidden in library source {rpath}")
        if is_src:
            for pat, msg in forbidden:
                if pat.search(code):
                    errors.append(f"[HYGIENE] {msg} ({rpath})")
        if privacy_re.search(raw):
            errors.append(f"[PRIVACY] private path/IP pattern detected in {rpath}")

    for js_path in sorted((ROOT / "crates").rglob("*.js")):
        raw = js_path.read_text(encoding="utf-8")
        if privacy_re.search(raw):
            errors.append(f"[PRIVACY] private path/IP pattern detected in {rel(js_path)}")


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
