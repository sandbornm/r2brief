"""Create synthetic good and tampered bundles for MCP client acceptance."""

import hashlib
from pathlib import Path
import sys
import zipfile

from r2b.bundle import create_bundle


def make_pair(directory: Path) -> str:
    directory.mkdir()
    target = directory / "subject.txt"
    target.write_bytes(b"synthetic bundle test\n")
    valid = directory / "valid.r2br"
    create_bundle(
        valid,
        briefing={"schema_version": "r2b.briefing.v1", "summary": "Synthetic report."},
        analysis={"provenance": {"profile": "fixture"}},
        target=target,
    )
    with zipfile.ZipFile(valid) as src, zipfile.ZipFile(directory / "tampered.r2br", "w") as dst:
        for info in src.infolist():
            data = src.read(info)
            if info.filename == "briefing.json":
                data = data.replace(b"Synthetic", b"Different")
            dst.writestr(info, data)
    return hashlib.sha256(target.read_bytes()).hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python tests/fixtures/mcp_bundles.py NEW_DIRECTORY")
    print(make_pair(Path(sys.argv[1])))
