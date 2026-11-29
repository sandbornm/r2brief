import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import zipfile

import pytest
from typer.testing import CliRunner

from r2b.adapters.radare2 import Radare2Adapter
from r2b.cli import app


pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not Radare2Adapter().is_available(), reason="radare2 is required"),
]


@pytest.fixture(autouse=True)
def scratch_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))


def _next_step(binary: Path) -> dict:
    result = CliRunner().invoke(app, ["brief", str(binary), "--quick", "--no-save", "--json"])
    assert result.exit_code == 0, result.output
    briefing = json.loads(result.stdout)
    assert briefing["handoff"]["next_argv"] == []
    step = briefing["handoff"]["next_step"]
    assert step["kind"] == "inspect_direct_target"
    assert step["result_ref"] == "/quick_scan/radare2/entry_transfer"
    assert any(len(ref["output_sha256"]) == 64 for ref in step["evidence_refs"])
    assert any(region["id"] == step["region_id"] for region in briefing["regions"])
    return step


@pytest.mark.skipif(platform.system() != "Darwin" or platform.machine() != "arm64", reason="Requires arm64 macOS")
def test_macho_pair_names_the_same_direct_call(tmp_path: Path) -> None:
    source = tmp_path / "sample.c"
    source.write_text(
        '#include <stdio.h>\n'
        'static __attribute__((noinline)) unsigned summarize(const unsigned char *text) {\n'
        '    unsigned total = 0;\n'
        '    for (; *text; ++text) { total += *text; }\n'
        '    return total;\n'
        '}\n'
        'int main(int argc, char **argv) {\n'
        '    const unsigned char *text = (const unsigned char *)(argc > 1 ? argv[1] : "");\n'
        '    printf("%u\\n", summarize(text));\n'
        '    return 0;\n'
        '}\n',
        encoding="utf-8",
    )
    with_symbols = tmp_path / "with-symbols"
    stripped = tmp_path / "locals-stripped"
    subprocess.run(["/usr/bin/clang", "-arch", "arm64", "-O2", "-g", "-o", with_symbols, source], check=True)
    shutil.copyfile(with_symbols, stripped)
    subprocess.run(["/usr/bin/strip", "-S", "-x", stripped], check=True)
    symbols = subprocess.check_output(["/usr/bin/nm", with_symbols], text=True)
    helper = next(int(line.split()[0], 16) for line in symbols.splitlines() if line.endswith(" _summarize"))
    assert " _summarize" not in subprocess.check_output(["/usr/bin/nm", stripped], text=True)

    steps = [_next_step(binary) for binary in (with_symbols, stripped)]
    assert steps[0]["instruction_addr"] == steps[1]["instruction_addr"]
    for step in steps:
        assert step["transfer"] == "call"
        assert int(step["target_addr"], 16) == helper


def test_pinned_windows_fzf_names_the_entry_jump(tmp_path: Path) -> None:
    archive_arg = os.environ.get("R2B_FZF_ARCHIVE")
    if not archive_arg:
        pytest.skip("Set R2B_FZF_ARCHIVE to the pinned Windows fzf ZIP")
    archive_path = Path(archive_arg)
    manifest = json.loads((Path(__file__).resolve().parents[2] / "corpora/manifest.json").read_text())
    pin = next(item for item in manifest["datasets"] if item["id"] == "fzf-0.75.0-windows-amd64")
    with archive_path.open("rb") as file:
        archive_bytes = file.read(pin["max_bytes"] + 1)
    assert len(archive_bytes) <= pin["max_bytes"]
    assert hashlib.sha256(archive_bytes).hexdigest() == pin["sha256"]
    binary = tmp_path / "fzf.exe"
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        binary.write_bytes(archive.read("fzf.exe"))

    step = _next_step(binary)
    assert step["transfer"] == "jump"
    assert int(step["entry_addr"], 16) == int(step["instruction_addr"], 16) == 0x14008A200
    assert int(step["target_addr"], 16) == 0x140087020
