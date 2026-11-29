import hashlib
import json
import os
from pathlib import Path
from unittest.mock import patch
import zipfile

import pytest

from fixtures.mcp_bundles import make_pair
from r2b.bundle import create_bundle
from r2b.mcp_server import verified_report

pytestmark = pytest.mark.skipif(os.name != "posix", reason="MCP reader requires POSIX")


@pytest.fixture
def directory(tmp_path):
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield fd
    finally:
        os.close(fd)


def test_verified_report_and_tampered_copy(tmp_path: Path):
    files = tmp_path / "fixtures"
    subject_hash = make_pair(files)
    fd = os.open(files, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert json.loads(verified_report(fd, "valid.r2br")) == {
            "subject_sha256": subject_hash,
            "bundle_sha256": hashlib.sha256((files / "valid.r2br").read_bytes()).hexdigest(),
            "briefing": {"schema_version": "r2b.briefing.v1", "summary": "Synthetic report."},
            "provenance": {"profile": "fixture"},
        }
        with pytest.raises(ValueError, match="failed hash validation: briefing.json"):
            verified_report(fd, "tampered.r2br")
    finally:
        os.close(fd)


def test_only_direct_regular_files_are_read(tmp_path: Path, directory: int):
    (tmp_path / "alias.r2br").symlink_to(tmp_path.parent / "other.r2br")
    os.mkfifo(tmp_path / "pipe.r2br")
    (tmp_path / "folder.r2br").mkdir()
    for name in (
        "../other.r2br",
        "/root/other.r2br",
        "alias.r2br",
        "pipe.r2br",
        "folder.r2br",
        "other.txt",
    ):
        with pytest.raises(ValueError, match="regular|filename"):
            verified_report(directory, name)


def test_report_size_limit(tmp_path: Path, directory: int):
    bundle = tmp_path / "long.r2br"
    create_bundle(
        bundle, briefing={"schema_version": "r2b.briefing.v1", "summary": "X" * 65536}, analysis={}
    )
    with pytest.raises(ValueError, match="response limit"):
        verified_report(directory, bundle.name)


def test_uncompressed_limit_precedes_member_reads(tmp_path: Path, directory: int):
    bundle = tmp_path / "evidence.r2br"
    create_bundle(bundle, briefing={"schema_version": "r2b.briefing.v1"}, analysis={"summary": "Ordinary evidence."})
    with patch("r2b.mcp_server._MAX_UNCOMPRESSED", 64), patch.object(zipfile.ZipFile, "open") as open_member:
        with pytest.raises(ValueError, match="total uncompressed size limit"):
            verified_report(directory, bundle.name)
        open_member.assert_not_called()
