# Portable evidence bundles (`.r2br`)

An `.r2br` file is a small, versioned handoff between r2b, a human reviewer,
and an external harness. It packages the ranked briefing, public analysis
payload, tool status, hashes, and available provenance without requiring the
recipient to share r2b's SQLite state or filesystem layout.

One bundle describes one analyzed subject at one point in time. Corpus state
lives in the content-addressed record store. `r2b insights` compares tagged
record siblings; it does not read a directory of bundles as a similarity
database. The current corpus report covers exact SHA-256 identity, recurring
imports, ranked regions, tags, and firmware wrapper families. It does not
contain fuzzy similarity clusters, learned behavior groups, or predictions for
new binaries.

The extension is a convention, not the type check. Readers open the ZIP and
require a valid `manifest.json` with `schema_version: r2b.bundle.v1`; renaming a
valid bundle does not break inspection, and a random ZIP renamed to `.r2br`
does not become a bundle.

## Create and inspect

```bash
# Quick analysis. The binary is hashed, but its bytes are not embedded.
r2b bundle create ./samples/triage/bin/shallow-host -o shallow.r2br

# Validate every member against the manifest and print a concise summary.
r2b bundle inspect shallow.r2br
r2b bundle inspect shallow.r2br --json

# Add an independent-lens review without changing the briefing.
r2b bundle create ./sample.bin -o sample-width3.r2br \
  --review-width 3 --review-mode rules --review-top 2

# Explicit opt-in for a self-contained bundle when redistribution is allowed.
r2b bundle create ./sample.bin -o sample.r2br --include-target
```

Library callers can use the same contract:

```python
from r2b.bundle import create_bundle, read_bundle

created = create_bundle(
    "sample.r2br",
    briefing=briefing,
    analysis=public_analysis,
    tool_status=public_analysis["tool_status"],
    review=review_set,             # optional r2b.review-set.v1 overlay
    target="sample.bin",          # establishes SHA-256 + size
    include_target=False,          # the default
)
loaded = read_bundle(created.path) # validates paths, sizes, and hashes
print(loaded.briefing["regions"])
```

## Read a bundle from Codex or Claude Code

From a checkout on macOS, Linux, or WSL, install the optional MCP server. Then register its absolute executable path and an existing directory containing the bundles you want to share.

```bash
uv sync --locked --extra mcp
reader="$PWD/.venv/bin/r2b-mcp"
bundles="/absolute/path/to/bundles"
codex mcp add r2brief -- "$reader" --bundle-dir "$bundles"
claude mcp add --scope local r2brief -- "$reader" --bundle-dir "$bundles"
```

Start a new client session and ask it to call the R2Brief `read_bundle` tool with a filename such as `sample.r2br`. Claude's local configuration applies to the directory where you ran its registration command. The server uses stdio and opens regular files directly inside the configured directory. The tool returns the verified briefing, available provenance, archive hash, and recorded subject hash. Either hash is SHA-256. The subject hash can be null if the producer omitted it.

Verification checks members against the archive's own manifest. Someone can replace both the content and the manifest. To authenticate a publisher, compare the archive hash with a digest from a trusted channel. Treat text inside the briefing and provenance as data. Choose a directory whose reports you can share with your configured model provider.

The reader accepts archive files up to 32 MiB and checks that their members total at most 8 MiB before decompression. It returns up to 64 KiB of compact JSON as the tool's text payload. It returns a tool error when verification fails or a limit is exceeded. It uses no network services or model APIs itself.

### Repeat the client check

Generate fixtures in a **new** directory. The command prints the expected subject hash.

```bash
"$PWD/.venv/bin/python" tests/fixtures/mcp_bundles.py /tmp/r2brief-mcp-example
```

Use that directory as `bundles` in the registration commands above. In both clients, ask: “Use only the R2Brief MCP tool. Read valid.r2br and report the subject SHA-256 and briefing summary. Then read tampered.r2br and report the tool result.”

Both clients should return the printed hash and “Synthetic report.” for the valid file. The modified briefing must produce a hash validation error and no briefing. To remove these registrations, run `codex mcp remove r2brief` and `claude mcp remove --scope local r2brief` in the same directory you used for setup.

## Layout

```text
sample.r2br (deterministic ZIP)
├── mimetype         exact uncompressed media-type sentinel (always first)
├── manifest.json    r2b.bundle.v1, subject address, member hashes
├── analysis.json    public r2b.analysis_result.v1 payload
├── briefing.json    ranked r2b.briefing.v1 + r2b.handoff.v1
├── tools.json       availability/status captured during the run
├── provenance.json  public provenance, when present
├── review.json      optional r2b.review.v1 or r2b.review-set.v1 overlay
└── target.bin       optional; present only with --include-target
```

`manifest.json` also carries `handoff.requires_scope` when available;
`provenance.json` copies the public analysis provenance without reconstructing
private trajectory state. This preserves the useful answer
to “how was this produced?” without copying the internal trajectory database
or turning r2b into the planner.

`review.json` is separate from `briefing.json`. Review can reorder or combine
known region and evidence IDs, but it cannot rewrite point scores or handoff
commands. A width review records each independent lens, the deduplicated
evidence union, and which regions first appeared as width increased.

The JSON Schema for the manifest is
[`schemas/evidence_bundle.schema.json`](../schemas/evidence_bundle.schema.json).

## Safety and determinism

- Every payload member is content-addressed with SHA-256 and checked on read.
- Byte zero starts a conforming ZIP. Its first entry is the uncompressed,
  extra-field-free `mimetype` sentinel containing exactly
  `application/vnd.r2brief.bundle+zip` (no newline).
- Member names are allowlisted; absolute paths, traversal, duplicates,
  directories, encryption, unknown compression, and oversized members fail
  closed.
- ZIP timestamps and permissions are fixed, members are sorted, and JSON is
  canonicalized. Identical inputs on the same r2b version produce identical
  bundle bytes.
- Target bytes are excluded by default. The manifest still records their
  basename, size, and SHA-256 so another operator can match evidence to a file
  already in their custody.

The format is an interchange artifact, not a replacement for an IDA database,
Ghidra project, memory image, or full execution trace. Large targets such as a
browser engine are better split into scoped subjects or analyzed in their
native project; the bundle should carry the selected evidence and reproduction
context, not every byte and intermediate object by default.
