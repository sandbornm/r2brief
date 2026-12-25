"""Unit tests for stale checkout frontend bundle detection."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from pytest import MonkeyPatch

from r2b.web.app import _find_stale_checkout_dist


def _touch(path: Path, mtime: float) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x", encoding="utf-8")
    os.utime(path, (mtime, mtime))


def _set_tree_mtime(root: Path, mtime: float) -> None:
    for entry in sorted(root.rglob("*"), reverse=True):
        os.utime(entry, (mtime, mtime))
    os.utime(root, (mtime, mtime))


def test_fresh_checkout_dist_returns_none(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _touch(frontend / "package.json", 100.0)
    _touch(frontend / "muiIconRewrite.ts", 110.0)
    _touch(frontend / "public" / "favicon.svg", 115.0)
    _touch(frontend / "src" / "App.tsx", 120.0)
    _set_tree_mtime(frontend / "src", 120.0)
    _set_tree_mtime(frontend / "public", 115.0)
    _touch(dist / "index.html", 200.0)
    os.utime(frontend, (120.0, 120.0))

    assert _find_stale_checkout_dist(frontend, dist) is None


def test_stale_when_manifest_newer_than_dist(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _touch(dist / "index.html", 100.0)
    pkg = frontend / "package.json"
    _touch(pkg, 200.0)
    os.utime(frontend, (100.0, 100.0))

    assert _find_stale_checkout_dist(frontend, dist) == pkg


def test_stale_when_build_helper_newer_than_dist(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _touch(dist / "index.html", 100.0)
    helper = frontend / "muiIconRewrite.ts"
    _touch(helper, 200.0)
    os.utime(frontend, (100.0, 100.0))

    assert _find_stale_checkout_dist(frontend, dist) == helper


def test_stale_when_public_asset_newer_than_dist(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _touch(dist / "index.html", 100.0)
    icon = frontend / "public" / "favicon.svg"
    _touch(icon, 200.0)
    os.utime(frontend / "public", (100.0, 100.0))
    os.utime(frontend, (100.0, 100.0))

    assert _find_stale_checkout_dist(frontend, dist) == icon


def test_stale_when_public_asset_deleted_after_build(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    icon = frontend / "public" / "favicon.svg"
    _touch(icon, 100.0)
    _set_tree_mtime(frontend / "public", 100.0)
    _touch(dist / "index.html", 150.0)
    os.utime(frontend, (100.0, 100.0))
    assert _find_stale_checkout_dist(frontend, dist) is None

    icon.unlink()
    os.utime(frontend / "public", (250.0, 250.0))

    assert _find_stale_checkout_dist(frontend, dist) == frontend / "public"


def test_stale_when_public_directory_removed_after_build(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _touch(frontend / "public" / "favicon.svg", 100.0)
    _set_tree_mtime(frontend / "public", 100.0)
    _touch(dist / "index.html", 150.0)
    os.utime(frontend, (100.0, 100.0))
    assert _find_stale_checkout_dist(frontend, dist) is None

    shutil.rmtree(frontend / "public")
    os.utime(frontend, (250.0, 250.0))

    assert _find_stale_checkout_dist(frontend, dist) == frontend


def test_stale_when_source_file_newer_than_dist(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _touch(frontend / "package.json", 100.0)
    _touch(dist / "index.html", 150.0)
    app_tsx = frontend / "src" / "components" / "ToolStatusBar.tsx"
    _touch(app_tsx, 250.0)
    os.utime(frontend / "src", (100.0, 100.0))
    os.utime(frontend / "src" / "components", (100.0, 100.0))
    os.utime(frontend, (100.0, 100.0))

    assert _find_stale_checkout_dist(frontend, dist) == app_tsx


def test_missing_dist_index_returns_none(tmp_path: Path) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _touch(frontend / "package.json", 200.0)

    assert _find_stale_checkout_dist(frontend, dist) is None


def test_permission_error_during_probe_returns_none(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    frontend = tmp_path / "web" / "frontend"
    dist = frontend / "dist"
    _touch(dist / "index.html", 100.0)

    def _raise_permission_error(_self: Path) -> bool:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "is_file", _raise_permission_error)
    assert _find_stale_checkout_dist(frontend, dist) is None
