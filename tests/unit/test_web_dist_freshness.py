"""Unit tests for content-fingerprinted checkout frontend bundle freshness."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from pytest import MonkeyPatch

from r2b.web.app import _compute_frontend_fingerprint, _find_stale_checkout_dist


def _write(path: Path, content: str = "x", mtime: float | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if mtime is not None:
        os.utime(path, (mtime, mtime))


def _record_build(frontend: Path, dist: Path) -> None:
    _write(dist / "index.html", "<!doctype html>")
    fp = _compute_frontend_fingerprint(frontend)
    _write(dist / ".build-fingerprint.json", json.dumps({"fingerprint": fp}))


def test_fingerprint_matches_vite_plugin_contract_vector(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    _write(frontend / "package.json", '{"name":"t"}')
    _write(frontend / "tsconfig.json", '{"compilerOptions":{}}')
    _write(frontend / "src" / "App.tsx", "export const v = 1;")
    _write(frontend / "public" / ".svg", '<svg id="pua"/>')
    _write(frontend / "public" / "😀.svg", '<svg id="emoji"/>')

    # Identical fixture & digest asserted in web/frontend/productionBundle.test.ts.
    assert _compute_frontend_fingerprint(frontend) == "b9f29b3ba26e8ba0978d57c48a0783b4db68e68f0ec913d51fc286869faf8127"


def test_fresh_checkout_dist_returns_none(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _write(frontend / "package.json", "{}")
    _write(frontend / "tsconfig.json", "{}")
    _write(frontend / "muiIconRewrite.ts", "export {}")
    _write(frontend / "public" / "favicon.svg", "<svg/>")
    _write(frontend / "src" / "App.tsx", "export default function App() {}")
    _record_build(frontend, dist)

    assert _find_stale_checkout_dist(frontend, dist) is None


def test_unrelated_top_level_file_does_not_trigger_stale_warning(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _write(frontend / "package.json", "{}")
    _record_build(frontend, dist)

    _write(frontend / "notes.txt", "scratch notes")
    assert _find_stale_checkout_dist(frontend, dist) is None


def test_stale_when_content_changes_with_backdated_mtime(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    app_tsx = frontend / "src" / "App.tsx"
    _write(app_tsx, "export const v = 1;", mtime=100.0)
    _record_build(frontend, dist)
    assert _find_stale_checkout_dist(frontend, dist) is None

    _write(app_tsx, "export const v = 2;", mtime=50.0)
    assert _find_stale_checkout_dist(frontend, dist) == "frontend inputs changed since dist was built"


def test_stale_when_tsconfig_changes(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _write(frontend / "tsconfig.json", '{"compilerOptions":{}}')
    _record_build(frontend, dist)

    _write(frontend / "tsconfig.json", '{"compilerOptions":{"useDefineForClassFields":false}}')
    assert _find_stale_checkout_dist(frontend, dist) == "frontend inputs changed since dist was built"


def test_stale_when_build_helper_changes(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _write(frontend / "muiIconRewrite.ts", "export const a = 1;")
    _record_build(frontend, dist)

    _write(frontend / "muiIconRewrite.ts", "export const a = 2;")
    assert _find_stale_checkout_dist(frontend, dist) == "frontend inputs changed since dist was built"


def test_stale_when_public_directory_removed_after_build(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _write(frontend / "public" / "favicon.svg", "<svg/>")
    _record_build(frontend, dist)
    assert _find_stale_checkout_dist(frontend, dist) is None

    shutil.rmtree(frontend / "public")
    assert _find_stale_checkout_dist(frontend, dist) == "frontend inputs changed since dist was built"


def test_stale_when_fingerprint_missing(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _write(frontend / "package.json", "{}")
    _write(dist / "index.html", "<!doctype html>")

    assert _find_stale_checkout_dist(frontend, dist) == "missing build fingerprint"


def test_stale_when_fingerprint_json_malformed(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _write(frontend / "package.json", "{}")
    _write(dist / "index.html", "<!doctype html>")
    _write(dist / ".build-fingerprint.json", '{"fingerprint": ')

    assert _find_stale_checkout_dist(frontend, dist) == "invalid build fingerprint"


def test_missing_dist_index_returns_none(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _write(frontend / "package.json", "{}")

    assert _find_stale_checkout_dist(frontend, dist) is None


def test_permission_error_during_probe_returns_none(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _record_build(frontend, dist)

    def _raise_permission_error(_self: Path) -> bool:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "is_file", _raise_permission_error)
    assert _find_stale_checkout_dist(frontend, dist) is None


def test_stale_when_fingerprint_helper_changes(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _write(frontend / "frontendFingerprint.ts", "export const fp = 1;")
    _record_build(frontend, dist)

    _write(frontend / "frontendFingerprint.ts", "export const fp = 2;")
    assert _find_stale_checkout_dist(frontend, dist) == "frontend inputs changed since dist was built"


def test_stale_when_symlinked_src_target_changes(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    external = tmp_path / "external" / "shared.ts"
    _write(external, "export const shared = 1;")
    (frontend / "src").mkdir(parents=True, exist_ok=True)
    (frontend / "src" / "shared.ts").symlink_to(external)
    _record_build(frontend, dist)
    assert _find_stale_checkout_dist(frontend, dist) is None

    _write(external, "export const shared = 2;")
    assert _find_stale_checkout_dist(frontend, dist) == "frontend inputs changed since dist was built"
