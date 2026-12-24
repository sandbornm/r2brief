# Cutting a release

Version lives in `pyproject.toml` `[project].version`. The git tag is
`v` plus that number (`v0.1.0`).

```mermaid
flowchart LR
  bump["bump pyproject version"]
  tag["git tag vX.Y.Z"]
  ci["CI: test + uv build"]
  rel["Release: artifacts + GH release"]
  bump --> tag --> ci
  tag --> rel
```

## Steps

1. Update `CHANGELOG.md` (move Unreleased into `X.Y.Z`).
2. Set `version` in `pyproject.toml`. Keep `web/frontend/package.json` in sync if you care.
3. Merge the version bump into `main` and verify the Package CI job.
4. Run the [wheel smoke test](#local-package-smoke) from that revision.
5. Tag the tested commit and push the tag:

```bash
git tag v0.1.0
git push origin v0.1.0
```

6. GitHub Actions `Release` builds:
   - `r2b-X.Y.Z-py3-none-any.whl`
   - `r2b-X.Y.Z.tar.gz`
   - `r2b-frontend-vX.Y.Z.tar.gz`
   - `r2b-contracts-vX.Y.Z.tar.gz` (schemas + docs + LICENSE)
   - `install.sh`, `SHA256SUMS`
   - SLSA provenance attestation

Dry-run packaging without a tag: **Actions → Release → Run workflow**.

## Install a published build

Until the first release is published, use the [clone installer](install.md).
After publishing, check that the [release page](https://github.com/sandbornm/r2brief/releases)
lists the wheel for the tag. Copy its download URL and use it in the install command.

```bash
uv pip install "r2b[r2] @ <wheel download URL>"
r2b --version
r2b brief /bin/ls --quick --json
```

The `ghidra` extra is PyPI `ghidra-bridge`, not a git URL. GitHub Releases are the package channel until a PyPI project exists. Default wheel is CLI-only; analysis/web/LLM SDKs are extras.

## Local package smoke

```bash
SKIP_FRONTEND=1 ./scripts/package_release.sh
wheel="$PWD/dist/r2b-0.1.0-py3-none-any.whl" # Use the version under test.
smoke_dir=$(mktemp -d)
uv venv "$smoke_dir/venv"
uv pip install --python "$smoke_dir/venv/bin/python" "$wheel"
(cd "$smoke_dir" && "$smoke_dir/venv/bin/r2b" --version)
```
