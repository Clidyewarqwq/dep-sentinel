"""Manifest and lockfile parsers for PyPI, npm, Go, crates.io and RubyGems.

Only exact/pinned versions can be queried against OSV reliably. Range specs
are still recorded (``pinned=False``) so reports can flag unpinned risk, and
their lower bound is kept as ``version`` for display only.
"""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from .models import Dependency

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "target", ".tox", "dist", "build"}

_PY_SPEC = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(===|==|~=|>=|<=|!=|>|<)?\s*([^,;\s]+)?"
)


def _py_dep(spec: str, source: str) -> Dependency | None:
    spec = spec.strip()
    if not spec or spec.startswith(("#", "-", "git+", "http://", "https://")):
        return None
    m = _PY_SPEC.match(spec)
    if not m or not m.group(1):
        return None
    name, op, version = m.group(1), m.group(2), m.group(3) or ""
    version = version.rstrip(".*") if version.endswith(".*") else version
    pinned = op in ("==", "===") and bool(version) and "*" not in (m.group(3) or "")
    return Dependency(name=name, version=version, ecosystem="PyPI", source=source,
                      pinned=pinned, spec=spec)


def parse_requirements(text: str, source: str) -> list[Dependency]:
    deps = []
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        dep = _py_dep(line, source)
        if dep:
            deps.append(dep)
    return deps


def parse_pyproject(text: str, source: str) -> list[Dependency]:
    data = tomllib.loads(text)
    deps: list[Dependency] = []
    project = data.get("project", {})
    for spec in project.get("dependencies", []) or []:
        dep = _py_dep(str(spec), source)
        if dep:
            deps.append(dep)
    for group in (project.get("optional-dependencies", {}) or {}).values():
        for spec in group or []:
            dep = _py_dep(str(spec), source)
            if dep:
                deps.append(dep)
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}
    for name, spec in poetry.items():
        if name.lower() == "python":
            continue
        version = spec if isinstance(spec, str) else str(spec.get("version", "")) if isinstance(spec, dict) else ""
        clean = version.lstrip("^~=<> ").split(",")[0].strip()
        deps.append(Dependency(name=name, version=clean, ecosystem="PyPI", source=source,
                               pinned=bool(re.fullmatch(r"[0-9][0-9A-Za-z.\-+]*", version or "")),
                               spec=f"{name} {version}"))
    return deps


def _npm_dep(name: str, spec: str, source: str, direct: bool = True) -> Dependency:
    spec = str(spec).strip()
    pinned = bool(re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.\-]+)?", spec))
    version = re.sub(r"^[\^~>=<\s v]+", "", spec).split(" ")[0].split("||")[0].strip()
    if version in ("*", "latest", ""):
        version = ""
    return Dependency(name=name, version=version, ecosystem="npm", source=source,
                      pinned=pinned, spec=f"{name}@{spec}", direct=direct)


def parse_package_json(text: str, source: str) -> list[Dependency]:
    data = json.loads(text)
    deps = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            deps.append(_npm_dep(name, spec, source))
    return deps


def parse_package_lock(text: str, source: str) -> list[Dependency]:
    data = json.loads(text)
    deps = []
    packages = data.get("packages") or {}
    for path, meta in packages.items():
        if not path or not isinstance(meta, dict) or not meta.get("version"):
            continue
        name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
        deps.append(Dependency(name=name, version=str(meta["version"]), ecosystem="npm",
                               source=source, pinned=True, spec=f"{name}@{meta['version']}",
                               direct=False))
    if not deps:  # lockfile v1
        for name, meta in (data.get("dependencies") or {}).items():
            if isinstance(meta, dict) and meta.get("version"):
                deps.append(Dependency(name=name, version=str(meta["version"]), ecosystem="npm",
                                       source=source, pinned=True,
                                       spec=f"{name}@{meta['version']}", direct=False))
    return deps


def parse_go_mod(text: str, source: str) -> list[Dependency]:
    deps = []
    in_block = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_block:
            continue
        parts = line.split()
        if len(parts) >= 2:
            deps.append(Dependency(name=parts[0], version=parts[1].lstrip("v"),
                                   ecosystem="Go", source=source, pinned=True,
                                   spec=f"{parts[0]} {parts[1]}"))
    return deps


def parse_cargo_toml(text: str, source: str) -> list[Dependency]:
    data = tomllib.loads(text)
    deps = []
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, spec in (data.get(section) or {}).items():
            version = spec if isinstance(spec, str) else str(spec.get("version", "")) if isinstance(spec, dict) else ""
            if not version:
                continue
            clean = version.lstrip("^~=<> ").split(",")[0].strip()
            deps.append(Dependency(name=name, version=clean, ecosystem="crates.io",
                                   source=source, pinned=version.startswith("="),
                                   spec=f"{name} {version}"))
    return deps


def parse_cargo_lock(text: str, source: str) -> list[Dependency]:
    data = tomllib.loads(text)
    return [Dependency(name=p["name"], version=str(p["version"]), ecosystem="crates.io",
                       source=source, pinned=True, spec=f"{p['name']} {p['version']}",
                       direct=False)
            for p in data.get("package", []) if p.get("name") and p.get("version")]


def parse_gemfile_lock(text: str, source: str) -> list[Dependency]:
    deps = []
    in_specs = False
    for raw in text.splitlines():
        if raw.strip() == "specs:":
            in_specs = True
            continue
        if in_specs:
            m = re.match(r"^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)\s*$", raw)
            if m:
                deps.append(Dependency(name=m.group(1), version=m.group(2),
                                       ecosystem="RubyGems", source=source, pinned=True,
                                       spec=f"{m.group(1)} ({m.group(2)})", direct=False))
            elif raw and not raw.startswith(" "):
                in_specs = False
    return deps


PARSERS = {
    "requirements.txt": parse_requirements,
    "pyproject.toml": parse_pyproject,
    "package.json": parse_package_json,
    "package-lock.json": parse_package_lock,
    "go.mod": parse_go_mod,
    "Cargo.toml": parse_cargo_toml,
    "Cargo.lock": parse_cargo_lock,
    "Gemfile.lock": parse_gemfile_lock,
}
# Lockfiles win over manifests for the same ecosystem when both exist in a dir.
LOCKFILES = {"package-lock.json", "Cargo.lock", "Gemfile.lock"}
MANIFEST_OF_LOCK = {"package-lock.json": "package.json", "Cargo.lock": "Cargo.toml"}


def discover(root: Path) -> tuple[list[Dependency], list[str]]:
    """Walk *root*, parse known files, dedupe, prefer lockfile entries."""
    warnings: list[str] = []
    by_dir: dict[Path, dict[str, list[Dependency]]] = {}
    files: list[Path] = []
    if root.is_file():
        files = [root]
    else:
        for path in sorted(root.rglob("*")):
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            if path.is_file() and path.name in PARSERS:
                files.append(path)
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            deps = PARSERS[path.name](text, str(path))
        except Exception as exc:  # malformed manifest: warn, keep scanning
            warnings.append(f"{path}: {type(exc).__name__}: {exc}")
            continue
        by_dir.setdefault(path.parent, {})[path.name] = deps

    merged: dict[str, Dependency] = {}
    for directory, found in by_dir.items():
        skip = {MANIFEST_OF_LOCK[name] for name in found if name in MANIFEST_OF_LOCK}
        for filename, deps in found.items():
            if filename in skip:
                continue
            for dep in deps:
                existing = merged.get(dep.key)
                if existing is None or (dep.pinned and not existing.pinned):
                    merged[dep.key] = dep
    return sorted(merged.values(), key=lambda d: (d.ecosystem, d.name.lower(), d.version)), warnings
