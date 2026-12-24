"""Rank important binary regions and emit Qwen-sized snippet asks.

The live analysis dump is an adapter-shaped bag. This module is the
orchestrator that turns that bag into a small number of concrete regions,
each with a compact dis/asm (or inventory) excerpt and a four-bullet ask
whose answers should sum to a next action.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import asdict, dataclass, field
from pathlib import Path
from collections.abc import Iterable, Mapping
from typing import Any

from ..llm.citations import evidence_block
from ..llm.prompts import PROMPT_ID, overall_ask_header, overall_ask_tail, region_ask_tail
from .rust import ElfReadBudgetExceeded, analyze_rust
from .rustdemangle import pretty_symbol

BRIEFING_SCHEMA_VERSION = "r2b.briefing.v1"
HANDOFF_SCHEMA_VERSION = "r2b.handoff.v1"
_HANDOFF_SNIPPET_LINES = 12
_VERIFY_IMPORTS = ("system", "popen", "execve", "execl", "execvp", "execv")
_BUFFER_IMPORTS = ("strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "sscanf")
_BRIEF_CHILD_RE = re.compile(r"r2b brief\s+(\S+)")
_PLACEHOLDER_PATHS = frozenset({"BIN", "<child", "<carve>", "<carve"})
MAX_REGIONS = 6
MAX_ASM_LINES = 18
MAX_SNIPPET_CHARS = 1400
MAX_ASK_CHARS = 1200

_DANGEROUS_IMPORTS = {
    "system",
    "popen",
    "execve",
    "execl",
    "execlp",
    "execvp",
    "execv",
    "execlpe",
    "execvpe",
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "gets",
    "scanf",
    "sscanf",
    "memcpy",
    "memmove",
    "realpath",
    "tmpnam",
}
_INTERESTING_IMPORTS = {
    "socket",
    "bind",
    "listen",
    "accept",
    "connect",
    "send",
    "recv",
    "sendto",
    "recvfrom",
    "dlopen",
    "dlsym",
    "prctl",
    "ioctl",
    "mmap",
    "mprotect",
    "setuid",
    "setgid",
    "fork",
    "clone",
    "ptrace",
    "system",
}
_IMPORT_GROUPS = (
    (
        "process",
        "Process launch / child control",
        frozenset(
            {
                "system",
                "popen",
                "execve",
                "execl",
                "execlp",
                "execvp",
                "execv",
                "execlpe",
                "execvpe",
                "fork",
                "clone",
            }
        ),
        93,
        "These imports cross from the current process into a child or another program.",
    ),
    (
        "network",
        "Network ingress / egress",
        frozenset(
            {
                "socket",
                "bind",
                "listen",
                "accept",
                "connect",
                "send",
                "recv",
                "sendto",
                "recvfrom",
            }
        ),
        90,
        "These imports mark code that accepts or sends data across a network boundary.",
    ),
    (
        "runtime",
        "Runtime loading / memory mapping",
        frozenset({"dlopen", "dlsym", "mmap", "mprotect", "ptrace"}),
        87,
        "These imports mark runtime code loading, mapped memory, or process inspection.",
    ),
    (
        "memory",
        "Memory and path handling",
        frozenset(
            {
                "strcpy",
                "strcat",
                "sprintf",
                "vsprintf",
                "gets",
                "scanf",
                "sscanf",
                "memcpy",
                "memmove",
                "realpath",
                "tmpnam",
            }
        ),
        84,
        "These imports are useful caller pivots, but an import alone says nothing about data flow.",
    ),
    (
        "control",
        "Kernel and identity controls",
        frozenset({"setuid", "setgid", "prctl", "ioctl"}),
        81,
        "These imports mark identity changes or program-specific kernel control paths.",
    ),
)
_NAME_HINTS = (
    "main",
    "entry",
    "http",
    "cgi",
    "login",
    "auth",
    "passwd",
    "password",
    "decrypt",
    "encrypt",
    "aes",
    "md5",
    "sha",
    "nvram",
    "tdp",
    "upgrade",
    "upload",
    "download",
    "cmd",
    "exec",
    "parse",
    "handler",
    "socket",
    "subghz",
    "nfc_",
    "lfrfid",
    "ibutton",
    "infrared",
    "keeloq",
    "princeton",
    "protocol",
    "decoder",
    "poller",
)
_SYMBOL_HINTS = (
    "subghz",
    "nfc_",
    "lfrfid",
    "ibutton",
    "infrared",
    "keeloq",
    "princeton",
    "protocol",
    "httpd",
    "tdpserver",
    "decoder_feed",
)
_CODE_SUBJECT_CLASSES = frozenset({"linux_elf", "baremetal_elf", "windows_pe", "macho"})
_CONTAINER_SUBJECT_CLASSES = frozenset({"firmware_container", "uimage"})
_FIRMWARE_KIND_SCORE = {
    "vendor_wrapper": 96,
    "elf_binary": 94,
    "squashfs_filesystem": 93,
    "uimage": 88,
    "credential_material": 92,
    "device_tree": 78,
    "compressed_stream": 70,
    "firmware_marker": 68,
    "jffs2_marker": 35,
}
_NOISY_FIRMWARE_KINDS = {"jffs2_marker", "firmware_marker"}
_WEAK_STRINGS = {
    "rootpath",
    "rootfs",
    "root",
    "login",
    "auth",
    "tftp",
    "bootcmd=tftp",
    "acceptallpasswords",
    "password read",
    "password write",
    "password privacy",
    "passwords are optional",
    "/app:u2f/u2f token",
    "u2f token",
}


@dataclass(slots=True)
class RegionSnippet:
    source: str
    kind: str
    text: str
    address: str | None = None
    function: str | None = None
    artifact_id: str | None = None
    xref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "kind": self.kind,
            "text": self.text,
            "address": self.address,
            "function": self.function,
            "artifact_id": self.artifact_id,
            "xref": self.xref,
        }


@dataclass(slots=True)
class RegionAsk:
    id: str
    title: str
    why: str
    score: float
    tags: list[str] = field(default_factory=list)
    snippet: RegionSnippet | None = None
    ask: str = ""
    next_actions: list[str] = field(default_factory=list)
    entry_transfer: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        result = {
            "id": self.id,
            "title": self.title,
            "why": self.why,
            "score": self.score,
            "tags": list(self.tags),
            "snippet": self.snippet.to_dict() if self.snippet else None,
            "ask": self.ask,
            "next_actions": list(self.next_actions),
        }
        if self.entry_transfer:
            result["entry_transfer"] = self.entry_transfer
        return result


@dataclass(slots=True)
class AnalysisBriefing:
    binary: str
    summary: str
    overall_ask: str
    regions: list[RegionAsk] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    subject: dict[str, Any] = field(default_factory=dict)
    schema_version: str = BRIEFING_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "prompt_id": PROMPT_ID,
            "binary": self.binary,
            "subject": dict(self.subject),
            "summary": self.summary,
            "regions": [region.to_dict() for region in self.regions],
            "overall_ask": self.overall_ask,
            "next_steps": list(self.next_steps),
        }


def build_briefing(
    source: Any,
    *,
    max_regions: int = MAX_REGIONS,
    record_id: str | None = None,
) -> dict[str, Any]:
    """Build a ranked briefing from an AnalysisResult or public analysis dict."""
    analysis = _as_analysis_dict(source)
    binary = str(analysis.get("binary") or "unknown")
    name = Path(binary).name
    quick = _dict(analysis.get("quick_scan"))
    deep = _dict(analysis.get("deep_scan"))
    firmware = _dict(quick.get("firmware"))
    artifact_dag = _dict(quick.get("artifact_dag"))
    profile = _profile_from_quick(quick)
    r2_quick = _dict(quick.get("radare2"))
    r2_deep = _dict(deep.get("radare2"))
    ghidra = _dict(deep.get("ghidra"))
    children = _dict(deep.get("firmware_children"))

    subject = _subject(name, binary, firmware, profile, r2_quick, r2_deep, analysis)
    rust_info = _rust_triage(binary)
    candidates = _collect_regions(
        name=name,
        firmware=firmware,
        artifact_dag=artifact_dag,
        profile=profile,
        r2_quick=r2_quick,
        r2_deep=r2_deep,
        ghidra=ghidra,
        children=children,
        graph=_dict(analysis.get("analysis_graph")),
        issues=list(analysis.get("issues") or []),
        subject_class=str(subject.get("subject_class") or ""),
    )
    if rust_info and rust_info.get("is_rust"):
        _demangle_region_names(candidates)
        candidates.extend(_rust_regions(rust_info))
    candidates.sort(key=lambda region: (-region.score, region.id))
    regions = _dedupe_regions(candidates)[: max(1, max_regions)]
    for index, region in enumerate(regions, start=1):
        region.ask = _region_ask(region, index=index, total=len(regions), subject=subject)
        if not region.next_actions:
            region.next_actions = _default_next_actions(region)

    next_steps = _overall_next_steps(subject, regions, firmware, children, binary=binary)
    summary = _summary_line(subject, regions, rust_info)
    overall_ask = _overall_ask(subject, regions, next_steps)
    payload = AnalysisBriefing(
        binary=binary,
        subject=subject,
        summary=summary,
        regions=regions,
        overall_ask=overall_ask,
        next_steps=next_steps,
    ).to_dict()
    provenance = _dict(analysis.get("provenance"))
    if provenance:
        payload["provenance"] = provenance
        _link_region_evidence(payload, provenance)
    if rust_info and rust_info.get("is_rust"):
        payload["rust"] = _rust_public(rust_info)
    rust_notes = list(rust_info.get("notes") or []) if rust_info else []
    if rust_notes:
        payload["notes"] = rust_notes
    payload["handoff"] = build_handoff(payload, record_id=record_id)
    # Supplemental tool evidence does not change the fixed region point table.
    triage_tools = {}
    statuses = _dict(analysis.get("tool_status"))
    for name, stage in (("die", quick), ("capa", deep)):
        evidence = _dict(stage.get(name))
        status = _dict(statuses.get(name))
        if evidence or status:
            triage_tools[name] = {
                "status": evidence.get("status") or status.get("status"),
                "reason": evidence.get("reason") or status.get("reason") or status.get("error"),
                "evidence_kind": evidence.get("evidence_kind"),
                "warnings": evidence.get("warnings", []),
                "results": evidence.get("detections", evidence.get("capabilities", [])),
                "total": evidence.get("detection_count", evidence.get("capability_count", 0)),
                "result_ref": f"/{'quick_scan' if name == 'die' else 'deep_scan'}/{name}",
            }
    if triage_tools:
        payload["triage_tools"] = triage_tools
    return payload


def _link_region_evidence(briefing: dict[str, Any], provenance: dict[str, Any]) -> None:
    """Attach compact provenance pointers to each region's evidence capsule."""
    actions = [item for item in _list(provenance.get("actions")) if isinstance(item, dict)]
    aliases = {"r2": "radare2"}
    for region in _list(briefing.get("regions")):
        if not isinstance(region, dict):
            continue
        snippet = _dict(region.get("snippet"))
        source = aliases.get(str(snippet.get("source") or ""), str(snippet.get("source") or ""))
        refs = [
            {
                "action": item.get("sequence"),
                "result_ref": item.get("result_ref"),
                "output_sha256": item.get("output_sha256"),
            }
            for item in actions
            if source and item.get("adapter") == source and item.get("result_ref")
        ]
        if refs:
            region["evidence_refs"] = refs


def build_handoff(
    briefing: dict[str, Any],
    *,
    record_id: str | None = None,
) -> dict[str, Any]:
    """Compact, deterministic view for a planner. No model, no ask templates."""
    binary = str(briefing.get("binary") or "")
    quoted = shlex.quote(binary) if binary else "BIN"
    subject = _dict(briefing.get("subject"))
    subject_class = str(subject.get("subject_class") or "")
    is_container = subject_class in _CONTAINER_SUBJECT_CLASSES
    requires_scope = subject.get("triage_scope") == "broad"
    already_verified = bool(briefing.get("verified_imports"))
    regions_out: list[dict[str, Any]] = []
    child_cmds: list[str] = []
    entry_region = None
    for region in briefing.get("regions") or []:
        if not isinstance(region, dict):
            continue
        snippet = _dict(region.get("snippet"))
        text = str(snippet.get("text") or "")
        snippet_text = "\n".join(text.splitlines()[:_HANDOFF_SNIPPET_LINES])
        addr = snippet.get("address")
        if _dict(region.get("entry_transfer")) and region.get("id"):
            entry_region = region
        regions_out.append(
            {
                "id": region.get("id"),
                "title": region.get("title"),
                "addr": addr,
                "why": region.get("why"),
                "tags": list(region.get("tags") or []),
                "snippet": snippet_text,
            }
        )
        for action in region.get("next_actions") or []:
            cmd = _child_brief_cmd(str(action))
            if cmd and cmd not in child_cmds:
                child_cmds.append(cmd)
    next_argv: list[str] = []
    if requires_scope:
        next_argv = []
    elif is_container:
        next_argv.extend(child_cmds[:4])
        if not child_cmds:
            next_argv.append(f"r2b brief {quoted} --extract --json")
    else:
        if not already_verified:
            for name in list(subject.get("dangerous_imports") or []):
                base = _basename(str(name))
                if base in _VERIFY_IMPORTS and sum(" verify " in cmd for cmd in next_argv) < 4:
                    next_argv.append(
                        f"r2b verify {quoted} --import {_r2_import_name(str(name))} --json"
                    )
    entry_step = None
    if entry_region and subject_class in {"macho", "windows_pe"} and not (requires_scope or already_verified or next_argv):
        entry_step = {
            **entry_region["entry_transfer"],
            "kind": "inspect_direct_target",
            "region_id": entry_region["id"],
            "result_ref": "/quick_scan/radare2/entry_transfer",
            "evidence_refs": [
                ref
                for ref in _list(entry_region.get("evidence_refs"))
                if _dict(ref).get("result_ref") == "/quick_scan/radare2"
            ],
        }
    if record_id:
        next_argv.append(f"r2b records show {record_id[:16]} --json")
    dangerous = list(subject.get("dangerous_imports") or [])[:8]
    named_imports = [
        name for name in dangerous if _basename(str(name)) not in _VERIFY_IMPORTS
    ]
    verified_sites, decompile_addrs = _verified_handoff_sites(briefing)
    handoff = {
        "schema_version": HANDOFF_SCHEMA_VERSION,
        "binary": binary,
        "record_id": record_id,
        "summary": briefing.get("summary"),
        "subject": {
            "name": subject.get("name"),
            "format": subject.get("format"),
            "arch": subject.get("arch"),
            "stripped": subject.get("stripped"),
            "dangerous_imports": dangerous,
            "risk_level": subject.get("risk_level"),
            "subject_class": subject.get("subject_class"),
            "size_bytes": subject.get("size_bytes"),
            "triage_scope": subject.get("triage_scope"),
            "scope_warnings": list(subject.get("scope_warnings") or []),
        },
        "regions": regions_out,
        "next_argv": next_argv[:8],
        "named_imports": named_imports,
        "verified_sites": verified_sites,
        "decompile_addrs": decompile_addrs,
        "requires_scope": requires_scope,
        "scope_options": (
            ["dependency", "crash_address", "export", "subsystem", "version_diff"]
            if requires_scope
            else []
        ),
    }
    if entry_step:
        handoff["next_step"] = entry_step
    return handoff


def _verified_handoff_sites(
    briefing: Mapping[str, Any] | dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    sites: list[dict[str, Any]] = []
    addrs: list[str] = []
    seen: set[str] = set()
    for item in briefing.get("verified_imports") or []:
        if not isinstance(item, dict):
            continue
        import_name = str(item.get("import") or "")
        for raw in item.get("call_sites") or []:
            if not isinstance(raw, dict):
                continue
            function_addr = raw.get("function_addr")
            sites.append(
                {
                    "import": import_name,
                    "address": raw.get("address"),
                    "function_addr": function_addr,
                    "argument": raw.get("argument"),
                    "constant": raw.get("constant"),
                }
            )
            if isinstance(function_addr, str) and function_addr and function_addr not in seen:
                seen.add(function_addr)
                addrs.append(function_addr)
            if len(sites) >= 12:
                return sites, addrs[:4]
    return sites, addrs[:4]


def _child_brief_cmd(action: str) -> str | None:
    match = _BRIEF_CHILD_RE.search(action)
    if not match:
        return None
    path = match.group(1).strip("`'\"")
    if not path or path in _PLACEHOLDER_PATHS or path.startswith("<"):
        return None
    return f"r2b brief {shlex.quote(path)} --quick --json"


def render_briefing_markdown(
    briefing: dict[str, Any] | AnalysisBriefing,
    *,
    max_regions: int | None = None,
    include_asks: bool = True,
) -> str:
    data = briefing.to_dict() if isinstance(briefing, AnalysisBriefing) else briefing
    regions = list(data.get("regions") or [])
    if max_regions is not None:
        regions = regions[:max_regions]
    subject = _dict(data.get("subject"))
    lines = [
        f"# Briefing: {subject.get('name') or Path(str(data.get('binary') or 'binary')).name}",
        "",
        str(data.get("summary") or "").strip(),
        "",
        "Facts: "
        + ", ".join(
            part
            for part in (
                subject.get("format"),
                subject.get("arch"),
                f"{subject.get('function_count')} functions" if subject.get("function_count") else None,
                f"{subject.get('import_count')} imports" if subject.get("import_count") else None,
                f"risk={subject.get('risk_level')}" if subject.get("risk_level") else None,
            )
            if part
        ),
    ]
    if subject.get("dangerous_imports"):
        lines.append("Dangerous imports: " + ", ".join(subject["dangerous_imports"][:8]))
    verified = data.get("verified_imports") or []
    if verified:
        lines.append("Verified imports:")
        for item in verified:
            if not isinstance(item, dict):
                continue
            sites = item.get("call_sites") or []
            args = ", ".join(
                (
                    f"{site.get('function_addr') or site.get('address')}={site.get('argument')!r}"
                    for site in sites
                    if isinstance(site, dict)
                )
            ) or "no callers"
            lines.append(f"- {item.get('import')}: {item.get('status')} ({args})")
    if data.get("triage_tools"):
        lines.extend(["", "## Supplemental triage evidence"])
        for name, tool in data["triage_tools"].items():
            lines.append(f"- {name}: {tool.get('status')} ({tool.get('total', 0)} results)")
            if tool.get("reason"):
                lines.append(f"  {tool['reason']}")
            for warning in tool.get("warnings", []):
                lines.append(f"  {warning}")
            for item in tool.get("results", [])[:12]:
                lines.append(f"  - {item.get('name')} ({item.get('type') or item.get('namespace') or 'rule match'})")
        lines.append("Identification and capability matches are tool evidence, not observed behavior or vulnerability verdicts.")
    if data.get("next_steps"):
        lines.extend(["", "## Next steps"])
        for step in data["next_steps"][:6]:
            lines.append(f"- {step}")
    if regions:
        lines.extend(["", "## Regions"])
    for index, region in enumerate(regions, start=1):
        if not isinstance(region, dict):
            continue
        tags = ", ".join(str(tag) for tag in (region.get("tags") or [])[:5])
        snippet = _dict(region.get("snippet"))
        addr = snippet.get("address") or ""
        func = snippet.get("function") or ""
        loc = " ".join(part for part in (func, addr) if part)
        lines.append(f"\n### {index}. {region.get('title')} ({loc or 'no addr'})")
        if tags:
            lines.append(f"Tags: {tags}")
        if region.get("why"):
            lines.append(f"Why: {region['why']}")
        text = str(snippet.get("text") or "").strip()
        if text:
            fence = "asm" if snippet.get("kind") in {"disasm", "decompile"} else "text"
            lines.append(f"```{fence}")
            lines.append(_clamp(text, MAX_SNIPPET_CHARS))
            lines.append("```")
        if include_asks and region.get("ask"):
            lines.append("Ask:")
            lines.append(_clamp(str(region["ask"]), MAX_ASK_CHARS))
        for action in (region.get("next_actions") or [])[:4]:
            lines.append(f"- {action}")
    if include_asks and data.get("overall_ask"):
        lines.extend(["", "## Overall ask", str(data["overall_ask"]).strip()])
    argv = list((_dict(data.get("handoff")).get("next_argv")) or [])
    if argv:
        lines.extend(["", "## Next argv"])
        for cmd in argv:
            lines.append(f"- `{cmd}`")
    return "\n".join(lines).strip() + "\n"


def extract_code_snippets(deep_scan: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Flatten adapter snippet bags into a stable list for session persistence."""
    snippets: list[dict[str, Any]] = []
    if not isinstance(deep_scan, dict):
        return snippets

    angr_data = _dict(deep_scan.get("angr"))
    for snippet in _list(angr_data.get("snippets"))[:100]:
        if isinstance(snippet, dict) and snippet.get("instructions"):
            snippets.append(
                {
                    "source": "angr",
                    "address": snippet.get("addr", "0x0"),
                    "function": snippet.get("function_name") or snippet.get("function"),
                    "instructions": list(snippet.get("instructions") or [])[:20],
                }
            )

    r2_data = _dict(deep_scan.get("radare2"))
    for snippet in _list(r2_data.get("snippets"))[:100]:
        if not isinstance(snippet, dict):
            continue
        for block in _list(snippet.get("blocks"))[:10]:
            if isinstance(block, dict) and block.get("disassembly"):
                snippets.append(
                    {
                        "source": "radare2",
                        "address": block.get("offset", "0x0"),
                        "function": snippet.get("function"),
                        "instructions": list(block.get("disassembly") or [])[:20],
                    }
                )
    return snippets[:200]


def _as_analysis_dict(source: Any) -> dict[str, Any]:
    if isinstance(source, dict):
        return source
    plan = getattr(source, "plan", None)
    return {
        "type": "analysis_result",
        "binary": str(getattr(source, "binary", "")),
        "plan": asdict(plan) if plan is not None and hasattr(plan, "__dataclass_fields__") else {},
        "quick_scan": dict(getattr(source, "quick_scan", {}) or {}),
        "deep_scan": dict(getattr(source, "deep_scan", {}) or {}),
        "notes": list(getattr(source, "notes", []) or []),
        "issues": list(getattr(source, "issues", []) or []),
        "trajectory_id": getattr(source, "trajectory_id", None),
        "tool_availability": dict(getattr(source, "tool_availability", {}) or {}),
        "tool_status": dict(getattr(source, "tool_status", {}) or {}),
        "evidence_coverage": dict(getattr(source, "evidence_coverage", {}) or {}),
        "analysis_graph": dict(getattr(source, "analysis_graph", {}) or {}),
        "provenance": dict(getattr(source, "provenance", {}) or {}),
    }


def _subject(
    name: str,
    binary: str,
    firmware: dict[str, Any],
    profile: dict[str, Any],
    r2_quick: dict[str, Any],
    r2_deep: dict[str, Any],
    analysis: dict[str, Any],
) -> dict[str, Any]:
    info = _dict(_dict(r2_quick.get("info")).get("bin"))
    core = _dict(_dict(r2_quick.get("info")).get("core"))
    format_info = _dict(_dict(analysis.get("quick_scan")).get("binary_format"))
    normalized_info = dict(info)
    for key in ("format", "arch", "bits"):
        if format_info.get(key) not in {None, ""}:
            normalized_info[key] = format_info[key]
    imports = [_import_name(item) for item in _list(r2_quick.get("imports"))]
    dangerous = sorted({item for item in imports if _basename(item) in _DANGEROUS_IMPORTS})
    interesting = sorted({item for item in imports if _basename(item) in _INTERESTING_IMPORTS})
    functions = _list(r2_deep.get("functions"))
    symbols = _list(r2_quick.get("interesting_symbols")) or _list(r2_quick.get("symbols"))
    function_count = r2_deep.get("function_count") or len(functions)
    if not function_count:
        function_count = sum(
            1
            for item in symbols
            if isinstance(item, dict)
            and str(item.get("type") or item.get("kind") or "").lower() in {"func", "fcn", "function"}
        ) or len(symbols)
    subject_class = _classify_subject(firmware, normalized_info, profile)
    try:
        size_bytes = Path(binary).stat().st_size
    except OSError:
        size_bytes = 0
    broad_target = subject_class in _CODE_SUBJECT_CLASSES and (
        size_bytes >= 32 * 1024 * 1024 or len(imports) >= 1000 or function_count >= 5000
    )
    scope_warnings: list[str] = []
    if broad_target:
        scope_warnings.append(
            "Large or high-cardinality code target: generic import/string ranking has high base-rate noise."
        )
        scope_warnings.append(
            "Narrow by dependency, crash address, export, subsystem, or version diff before trusting rank order."
        )
    return {
        "name": name,
        "binary": binary,
        "format": format_info.get("format") or firmware.get("top_level_format") or core.get("format") or profile.get("file_type"),
        "arch": _arch_label(normalized_info, profile),
        "os": info.get("os") or firmware.get("container_type"),
        "subject_class": subject_class,
        "function_count": function_count,
        "import_count": len(imports),
        "dangerous_imports": dangerous,
        "interesting_imports": interesting,
        "risk_level": "unscored" if broad_target else profile.get("risk_level"),
        "risk_factors": list(profile.get("risk_factors") or [])[:6],
        "size_bytes": size_bytes,
        "triage_scope": "broad" if broad_target else "focused",
        "scope_warnings": scope_warnings,
        "stripped": profile.get("is_stripped"),
        "issues": list(analysis.get("issues") or [])[:6],
        "firmware_kind": firmware.get("container_type") or firmware.get("top_level_format"),
        "wrapper_family": firmware.get("wrapper_family"),
        "carved_count": len(_list(firmware.get("carved_targets"))),
    }


def _classify_subject(
    firmware: dict[str, Any],
    info: dict[str, Any],
    profile: dict[str, Any],
) -> str:
    top = str(firmware.get("top_level_format") or info.get("format") or "").lower()
    is_elf = bool(firmware.get("is_elf")) or top == "elf"
    if is_elf:
        os_name = str(info.get("os") or profile.get("os") or "").strip().lower()
        baremetal_os = os_name in {"none", "baremetal", "bare-metal", "unknown"}
        if baremetal_os:
            return "baremetal_elf"
        return "linux_elf"
    if top == "pe":
        return "windows_pe"
    if top in {"macho", "fat_macho"}:
        return "macho"
    if top in {"uimage", "fit_or_dtb"} or firmware.get("container_type") == "boot_firmware":
        return "uimage"
    if top in {"firmware_container", "binary_blob_with_embedded_artifacts", "squashfs", "ubi", "gzip"}:
        return "firmware_container"
    if firmware.get("container_type") in {"filesystem_image", "opaque_blob", "compressed_container"}:
        return "firmware_container"
    return "unknown"


def _collect_regions(
    *,
    name: str,
    firmware: dict[str, Any],
    artifact_dag: dict[str, Any],
    profile: dict[str, Any],
    r2_quick: dict[str, Any],
    r2_deep: dict[str, Any],
    ghidra: dict[str, Any],
    children: dict[str, Any],
    graph: dict[str, Any],
    issues: list[Any],
    subject_class: str = "",
) -> list[RegionAsk]:
    regions: list[RegionAsk] = []
    if subject_class not in _CODE_SUBJECT_CLASSES:
        regions.extend(_firmware_regions(firmware))
        regions.extend(_dag_regions(artifact_dag))
        regions.extend(_signal_regions(firmware, profile))
    regions.extend(_import_regions(r2_quick))
    regions.extend(_symbol_regions(r2_quick))
    regions.extend(_entry_regions(r2_deep, name, r2_quick=r2_quick))
    regions.extend(_function_regions(r2_deep, r2_quick))
    regions.extend(_ghidra_regions(ghidra))
    regions.extend(_child_regions(children))
    regions.extend(_issue_regions(issues, graph))
    if not regions:
        regions.append(
            RegionAsk(
                id="overview",
                title=f"Characterize {name}",
                why="No high-signal region was isolated; start from file identity and imports.",
                score=40,
                tags=["overview"],
                snippet=RegionSnippet(
                    source="r2b",
                    kind="inventory",
                    text=_overview_snippet(firmware, profile, r2_quick, r2_deep),
                ),
                next_actions=[
                    "Run a deep radare2 scan (`aaa; afl`) if this was triage-only.",
                    "If this is a vendor wrapper, unpack and re-run on the carved ELF."
                    if subject_class in _CONTAINER_SUBJECT_CLASSES
                    else "List symbols (`is~protocol`) before treating this as a container.",
                ],
            )
        )
    return regions


def _symbol_regions(r2_quick: dict[str, Any]) -> list[RegionAsk]:
    symbols = [
        item
        for item in (
            _list(r2_quick.get("interesting_symbols")) or _list(r2_quick.get("symbols"))
        )
        if isinstance(item, dict)
    ]
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in symbols:
        name = str(item.get("name") or item.get("flagname") or item.get("realname") or "")
        lowered = name.lower()
        if not name or name in seen:
            continue
        kind = str(item.get("type") or item.get("kind") or "").lower()
        if kind in {"file", "sect", "section"}:
            continue
        try:
            vaddr = item.get("vaddr") if item.get("vaddr") is not None else item.get("offset")
            if vaddr is not None and int(vaddr) < 0:
                continue
        except (TypeError, ValueError):
            continue
        if not any(hint in lowered for hint in _SYMBOL_HINTS):
            continue
        seen.add(name)
        hits.append(item)
        if len(hits) >= 10:
            break
    if not hits:
        return []
    lines = []
    for item in hits:
        name = str(item.get("name") or "?")
        addr = _hex(item.get("vaddr") or item.get("offset") or item.get("paddr"))
        lines.append(f"{addr or '?'}  {name}")
    first = hits[0]
    return [
        RegionAsk(
            id="symbols:protocol",
            title="Named protocol / service symbols",
            why="Unstripped names beat wrapper inventory on a program ELF.",
            score=97,
            tags=["symbols", "protocol"],
            snippet=RegionSnippet(
                source="radare2",
                kind="inventory",
                text="\n".join(lines),
                address=_hex(first.get("vaddr") or first.get("offset")),
                function=str(first.get("name") or ""),
            ),
            next_actions=[
                f"r2: `pdf @ {hits[0].get('name')}` (or `is~{hits[0].get('name')}`).",
                "Treat these as vtables/registries, not files in a squashfs.",
            ],
        )
    ]


def _firmware_regions(firmware: dict[str, Any]) -> list[RegionAsk]:
    regions: list[RegionAsk] = []
    artifacts = _list(firmware.get("embedded_artifacts")) or _list(firmware.get("recommended_targets"))
    seen_wrappers: set[str] = set()
    for artifact in artifacts[:12]:
        if not isinstance(artifact, dict):
            continue
        kind = str(artifact.get("kind") or "artifact")
        if kind in _NOISY_FIRMWARE_KINDS:
            continue
        if kind == "vendor_wrapper":
            wrapper_key = str(artifact.get("name") or kind)
            if wrapper_key in seen_wrappers:
                continue
            seen_wrappers.add(wrapper_key)
        score = _FIRMWARE_KIND_SCORE.get(kind, 62)
        if artifact.get("recommended"):
            score += 4
        offset = _hex(artifact.get("offset_hex") or artifact.get("offset"))
        title = str(artifact.get("name") or kind)
        why = str(artifact.get("description") or f"{kind} at {offset or 'unknown offset'}")
        lines = [
            f"kind={kind}",
            f"offset={offset or '?'}",
            f"role={artifact.get('analysis_role') or 'unknown'}",
        ]
        if artifact.get("carved_path"):
            lines.append(f"carved={artifact['carved_path']}")
        if artifact.get("carved_sha256"):
            lines.append(f"sha256={artifact['carved_sha256']}")
        if artifact.get("fanout_tools"):
            lines.append("fanout=" + ",".join(str(tool) for tool in artifact["fanout_tools"][:6]))
        regions.append(
            RegionAsk(
                id=f"fw:{kind}:{offset or title}",
                title=f"Firmware region: {title}",
                why=why,
                score=score,
                tags=["firmware", kind],
                snippet=RegionSnippet(
                    source="firmware",
                    kind="inventory",
                    text="\n".join(lines),
                    address=offset,
                    artifact_id=f"fw:{kind}:{offset or title}",
                    xref=str(artifact.get("name") or kind),
                ),
                next_actions=_firmware_next_actions(kind, artifact),
            )
        )
    return regions


def _dag_regions(dag: dict[str, Any]) -> list[RegionAsk]:
    if not dag or not dag.get("nodes"):
        return []
    preferred = {"elf", "filesystem", "partition", "script"}
    hits: list[dict[str, Any]] = []
    for node in dag.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        if node.get("properties", {}).get("root"):
            continue
        if node.get("kind") not in preferred:
            continue
        hits.append(node)
        if len(hits) >= 6:
            break
    if not hits:
        return []
    lines = []
    for node in hits:
        offset = node.get("parent_offset")
        tools = ",".join(str(t) for t in (node.get("source_tools") or [])[:3]) or "?"
        sha = str(node.get("sha256") or "")[:16]
        lines.append(f"{node.get('kind')} @ {offset} sha={sha or '-'} via {tools}  {node.get('label')}")
    first = hits[0]
    return [
        RegionAsk(
            id="dag:children",
            title="Extracted artifact map",
            why="Sandboxed extractors plus inventory, content-addressed; pick an ELF/fs child, not the wrapper.",
            score=94,
            tags=["artifact_dag", str(first.get("kind") or "file")],
            snippet=RegionSnippet(
                source="artifact_dag",
                kind="inventory",
                text="\n".join(lines),
                address=_hex(first.get("parent_offset")),
                artifact_id=str(first.get("id") or "dag:children"),
                xref=str(first.get("label") or first.get("kind") or ""),
            ),
            next_actions=[
                f"r2b brief <child ELF> --quick  # sha {str(first.get('sha256') or '')[:16] or 'from DAG'}",
                "Nukable store: artifacts_dir/extract plus records/",
            ],
        )
    ]


def _signal_regions(firmware: dict[str, Any], profile: dict[str, Any]) -> list[RegionAsk]:
    regions: list[RegionAsk] = []
    signals = _dict(firmware.get("string_signals"))
    top = _list(signals.get("top_signals"))
    if not top:
        for key, bucket in (
            ("credential", profile.get("suspicious_strings") or profile.get("network_strings")),
            ("crypto", profile.get("crypto_strings")),
            ("network", profile.get("network_strings")),
        ):
            for value in _list(bucket)[:3]:
                top.append({"category": key, "value": value, "label": key})
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for signal in top:
        if not isinstance(signal, dict):
            continue
        by_cat.setdefault(str(signal.get("category") or "string"), []).append(signal)
    for category, items in by_cat.items():
        if category not in {"credential", "crypto", "network", "command"}:
            continue
        items = [
            item for item in items
            if str(item.get("value") or "").strip().lower() not in _WEAK_STRINGS
            and "tftp" not in str(item.get("value") or "").lower()
        ]
        if not items:
            continue
        score = {"credential": 91, "crypto": 84, "network": 80, "command": 82}.get(category, 70)
        lines = []
        for item in items[:6]:
            offset = _hex(item.get("offset_hex") or item.get("offset"))
            value = _clamp(str(item.get("value") or ""), 80)
            lines.append(f"{offset or '?'}  {value}")
        first = items[0]
        regions.append(
            RegionAsk(
                id=f"signal:{category}",
                title=f"{category.title()} strings",
                why=str(first.get("label") or f"{category} material in the image"),
                score=score,
                tags=["string", category],
                snippet=RegionSnippet(
                    source="firmware",
                    kind="strings",
                    text="\n".join(lines),
                    address=_hex(first.get("offset_hex") or first.get("offset")),
                    artifact_id=f"signal:{category}",
                    xref=_clamp(str(first.get("value") or category), 40),
                ),
                next_actions=[
                    f"In r2: `iz~{category}` then `axt` on the first hit.",
                    "Name the function that references the string before going wider.",
                ],
            )
        )
    return regions


def _import_regions(r2_quick: dict[str, Any]) -> list[RegionAsk]:
    imports = [_import_name(item) for item in _list(r2_quick.get("imports"))]
    names_by_base: dict[str, str] = {}
    for name in imports:
        base = _basename(name)
        if base in _DANGEROUS_IMPORTS | _INTERESTING_IMPORTS:
            names_by_base.setdefault(base, name)

    regions: list[RegionAsk] = []
    for group_id, title, members, score, why in _IMPORT_GROUPS:
        bases = sorted(set(names_by_base) & members)
        if not bases:
            continue
        hits = [names_by_base[base] for base in bases]
        dangerous = any(base in _DANGEROUS_IMPORTS for base in bases)
        artifact_id = f"imports:{group_id}"
        first_import = _r2_import_name(names_by_base[bases[0]])
        regions.append(
            RegionAsk(
                id=artifact_id,
                title=title,
                why=why,
                score=score,
                tags=["imports", "plt", group_id] + (["dangerous"] if dangerous else []),
                snippet=RegionSnippet(
                    source="radare2",
                    kind="inventory",
                    text="\n".join(hits[:16]),
                    xref=first_import,
                    artifact_id=artifact_id,
                ),
                next_actions=[
                    f"r2b verify BIN --import {first_import} --json",
                    "Treat the import as a pivot; confirm the caller and arguments before making a behavior claim.",
                ],
            )
        )
    return regions


def _entry_regions(
    r2_deep: dict[str, Any],
    name: str,
    *,
    r2_quick: dict[str, Any] | None = None,
) -> list[RegionAsk]:
    entry_fn = _dict(r2_deep.get("entry_function")) or _dict((r2_quick or {}).get("entry_function"))
    disasm = r2_deep.get("entry_disassembly")
    if not isinstance(disasm, str) or not disasm.strip():
        disasm = r2_deep.get("disassembly")
    if not isinstance(disasm, str) or not disasm.strip():
        disasm = (r2_quick or {}).get("entry_disassembly")
    if not isinstance(disasm, str) or not disasm.strip():
        return []
    func_name = str(entry_fn.get("name") or "entry")
    offset = _hex(entry_fn.get("offset"))
    transfer = _dict((r2_quick or {}).get("entry_transfer"))
    return [
        RegionAsk(
            id=f"entry:{func_name}",
            title=f"Entry / {func_name}",
            why=f"Start of {name}; establish calling convention and first callees before hunting bugs.",
            score=89,
            tags=["entry", "disasm"],
            snippet=RegionSnippet(
                source="radare2",
                kind="disasm",
                text=_trim_asm(disasm),
                address=offset,
                function=func_name,
            ),
            next_actions=[
                f"r2: `pdf @ {offset or func_name}` and list calls (`agc`).",
                "If stripped, rename this function after the first identified callee.",
            ],
            entry_transfer=transfer if offset and transfer.get("entry_addr") == offset else None,
        )
    ]


def _function_regions(r2_deep: dict[str, Any], r2_quick: dict[str, Any] | None = None) -> list[RegionAsk]:
    regions: list[RegionAsk] = []
    snippets_by_name: dict[str, dict[str, Any]] = {}
    for snippet in _list(r2_deep.get("snippets")):
        if isinstance(snippet, dict) and snippet.get("function"):
            snippets_by_name[str(snippet["function"])] = snippet

    functions = [item for item in _list(r2_deep.get("functions")) if isinstance(item, dict)]
    if not functions and r2_quick:
        functions = [
            {
                "name": item.get("name") or item.get("flagname"),
                "offset": item.get("vaddr") or item.get("offset"),
                "size": item.get("size") or 0,
            }
            for item in _list(r2_quick.get("interesting_symbols"))
            if isinstance(item, dict)
        ]
    ranked: list[tuple[float, dict[str, Any]]] = []
    for func in functions:
        name = str(func.get("name") or "")
        size = int(func.get("size") or 0)
        score = min(size / 32.0, 40.0)
        lowered = name.lower()
        if any(hint in lowered for hint in _NAME_HINTS):
            score += 40
        if name in {"main", "entry0", "sym.main", "_main", "entry"}:
            score += 20
        if score >= 36:
            ranked.append((score, func))
    ranked.sort(key=lambda item: -item[0])

    for score, func in ranked[:8]:
        name = str(func.get("name") or "fcn")
        if name in {"main", "entry0", "sym.main", "_main", "entry"}:
            continue
        offset = _hex(func.get("offset"))
        snippet = snippets_by_name.get(name)
        text = _snippet_to_asm(snippet) if snippet else f"{name} @ {offset or '?'} size={func.get('size')}"
        regions.append(
            RegionAsk(
                id=f"func:{name}:{offset or 'unk'}",
                title=f"Function {name}",
                why=f"Name/size heuristic ({func.get('size') or 0} bytes) makes this worth a first look.",
                score=min(88, 50 + score / 2),
                tags=["function", "disasm"],
                snippet=RegionSnippet(
                    source="radare2",
                    kind="disasm" if snippet else "inventory",
                    text=text,
                    address=offset,
                    function=name,
                ),
                next_actions=[
                    f"r2b decompile BIN {offset or name} --json",
                    "If this takes a buffer, track the source with one xref hop only.",
                ],
            )
        )
    return regions


def _ghidra_regions(ghidra: dict[str, Any]) -> list[RegionAsk]:
    regions: list[RegionAsk] = []
    for func in _list(ghidra.get("decompiled"))[:4]:
        if not isinstance(func, dict):
            continue
        name = str(func.get("name") or "ghidra_fn")
        addr = _hex(func.get("address"))
        body = str(func.get("decompiled_c") or func.get("signature") or "").strip()
        if not body:
            continue
        regions.append(
            RegionAsk(
                id=f"ghidra:{name}:{addr or 'unk'}",
                title=f"Decompiled {name}",
                why="Ghidra C is the cheapest way to name args and see libc calls.",
                score=87,
                tags=["ghidra", "decompile"],
                snippet=RegionSnippet(
                    source="ghidra",
                    kind="decompile",
                    text=_clamp(body, MAX_SNIPPET_CHARS),
                    address=addr,
                    function=name,
                ),
                next_actions=[
                    "Confirm each libc call against the r2 listing before trusting types.",
                    f"Next: xrefs to {addr or name}, then rename from the decompiler signature.",
                ],
            )
        )
    return regions


def _child_regions(children: dict[str, Any]) -> list[RegionAsk]:
    regions: list[RegionAsk] = []
    for analysis in _list(children.get("analyses"))[:6]:
        if not isinstance(analysis, dict):
            continue
        target = str(analysis.get("target") or "child")
        tool = str(analysis.get("tool") or "child")
        deep = _dict(analysis.get("deep"))
        quick = _dict(analysis.get("quick"))
        disasm = deep.get("entry_disassembly") or deep.get("disassembly")
        func_count = deep.get("function_count") or len(_list(deep.get("functions")))
        info = _dict(_dict(quick.get("info")).get("bin"))
        text_parts = [
            f"child={Path(target).name}",
            f"tool={tool} status={analysis.get('status')}",
            f"offset={_hex(analysis.get('offset')) or '?'}",
            f"arch={info.get('arch') or '?'} bits={info.get('bits') or '?'}",
            f"functions={func_count}",
        ]
        kind = "inventory"
        if isinstance(disasm, str) and disasm.strip():
            text_parts.append(_trim_asm(disasm))
            kind = "disasm"
        regions.append(
            RegionAsk(
                id=f"child:{Path(target).name}:{tool}",
                title=f"Carved child {Path(target).name}",
                why="This ELF was carved out of the firmware wrapper and is a better Qwen target than the blob.",
                score=95,
                tags=["firmware-child", tool],
                snippet=RegionSnippet(
                    source=tool,
                    kind=kind,
                    text="\n".join(text_parts),
                    address=_hex(analysis.get("offset")),
                    function=Path(target).name,
                ),
                next_actions=[
                    f"r2b brief {shlex.quote(target)} --quick --json",
                    "Prefer httpd/tdpServer/busybox children over kernel or squashfs here.",
                ],
            )
        )
    for skipped in _list(children.get("skipped"))[:2]:
        if not isinstance(skipped, dict):
            continue
        reason = str(skipped.get("reason") or "child fanout skipped")
        regions.append(
            RegionAsk(
                id=f"child-skip:{reason[:24]}",
                title="Firmware child fanout skipped",
                why=reason,
                score=60,
                tags=["firmware-child", "gap"],
                snippet=RegionSnippet(source="firmware", kind="inventory", text=reason),
                next_actions=["Unpack with the firmware skill, then brief an extracted ELF."],
            )
        )
    return regions


def _issue_regions(issues: list[Any], graph: dict[str, Any]) -> list[RegionAsk]:
    regions: list[RegionAsk] = []
    for issue in issues[:3]:
        text = str(issue)
        regions.append(
            RegionAsk(
                id=f"issue:{text[:32]}",
                title="Analysis issue",
                why=text,
                score=72,
                tags=["issue"],
                snippet=RegionSnippet(source="r2b", kind="inventory", text=text),
                next_actions=["Fix the tooling gap named in the issue before asking the model to guess."],
            )
        )
    for node in _list(graph.get("nodes")):
        if not isinstance(node, dict) or node.get("kind") != "issue":
            continue
        label = str(node.get("label") or "graph issue")
        regions.append(
            RegionAsk(
                id=f"graph-issue:{label[:32]}",
                title=label,
                why="Marked as an issue node on the analysis graph.",
                score=74,
                tags=["issue", "graph"],
                snippet=RegionSnippet(
                    source=str(node.get("source") or "graph"),
                    kind="inventory",
                    text=label,
                    address=_hex(node.get("address")),
                ),
            )
        )
    return regions


def _region_ask(region: RegionAsk, *, index: int, total: int, subject: dict[str, Any]) -> str:
    snippet = region.snippet
    loc = ""
    excerpt = ""
    if snippet:
        loc = " ".join(part for part in (snippet.function, snippet.address) if part)
        excerpt = _clamp(snippet.text, 700)
    lines = [
        f"REGION {index}/{total}: {region.title}" + (f" ({loc})" if loc else ""),
        f"Binary: {subject.get('name')} {subject.get('arch') or ''} {subject.get('format') or ''}".strip(),
        f"Why this region: {region.why}",
    ]
    if excerpt:
        fence = "asm" if snippet and snippet.kind in {"disasm", "decompile"} else "text"
        lines.extend(["", f"```{fence}", excerpt, "```", ""])
    if snippet:
        lines.append(
            evidence_block(
                tool=snippet.source,
                addr=snippet.address,
                artifact=snippet.artifact_id or region.id,
                xref=snippet.xref or snippet.function,
            )
        )
    else:
        lines.append(evidence_block(tool="r2b", artifact=region.id))
    lines.extend(region_ask_tail())
    return _clamp("\n".join(lines), MAX_ASK_CHARS)


def _overall_ask(subject: dict[str, Any], regions: list[RegionAsk], next_steps: list[str]) -> str:
    region_lines = []
    for index, region in enumerate(regions, start=1):
        loc = ""
        if region.snippet:
            loc = " ".join(part for part in (region.snippet.function, region.snippet.address) if part)
        region_lines.append(f"{index}. {region.title}" + (f" @ {loc}" if loc else "") + f" — {region.why}")
    facts = [
        f"Binary: {subject.get('name')}",
        f"Format/arch: {subject.get('format') or '?'} {subject.get('arch') or '?'}",
        f"Functions: {subject.get('function_count') or 0}; imports: {subject.get('import_count') or 0}",
    ]
    if subject.get("dangerous_imports"):
        facts.append("Dangerous imports: " + ", ".join(subject["dangerous_imports"][:8]))
    if subject.get("subject_class") in _CONTAINER_SUBJECT_CLASSES and subject.get("firmware_kind"):
        facts.append(f"Firmware container: {subject['firmware_kind']} ({subject.get('carved_count') or 0} carved)")
    if subject.get("risk_level"):
        facts.append(f"Autoprofile risk: {subject['risk_level']}")
    if subject.get("subject_class"):
        facts.append(f"subject_class: {subject['subject_class']}")
    if subject.get("wrapper_family"):
        facts.append(f"wrapper_family: {subject['wrapper_family']}")
    lines = [
        overall_ask_header(),
        *facts,
        "",
        "Ranked regions:",
        *region_lines,
        "",
        *overall_ask_tail(),
    ]
    if next_steps:
        lines.extend(["", "Analyst next steps already queued:"] + [f"- {step}" for step in next_steps[:4]])
    return _clamp("\n".join(lines), 1600)


def _overall_next_steps(
    subject: dict[str, Any],
    regions: list[RegionAsk],
    firmware: dict[str, Any],
    children: dict[str, Any],
    *,
    binary: str = "BIN",
) -> list[str]:
    steps: list[str] = []
    subject_class = str(subject.get("subject_class") or "")
    quoted = shlex.quote(binary) if binary and binary != "unknown" else "BIN"
    if subject.get("triage_scope") == "broad":
        return [
            "Narrow this target by dependency, crash address, export, subsystem, or version diff first.",
            "Treat aggregate imports, strings, and generic region scores as inventory, not a vulnerability verdict.",
        ]
    if subject_class == "firmware_container" and not _list(children.get("analyses")):
        steps.append("Unpack the vendor wrapper and brief a carved ELF (httpd/tdpServer), not the .bin.")
    elif subject_class == "uimage" and not _list(children.get("analyses")):
        steps.append("Extract the uImage payload (kernel/rootfs); do not treat this header as a userspace ELF.")
    elif subject_class in {"linux_elf", "baremetal_elf"}:
        steps.append("This is already an ELF. Rank named symbols / entry; do not unsquash it.")
    elif subject_class in _CODE_SUBJECT_CLASSES:
        steps.append("This is already an executable. Rank named symbols / entry; do not unpack it as firmware.")
    if subject.get("dangerous_imports"):
        first = _r2_import_name(str(subject["dangerous_imports"][0]))
        steps.append(f"r2b verify {quoted} --import {first} --json")
    if regions:
        top = regions[0]
        addr = top.snippet.address if top.snippet else None
        if addr:
            steps.append(f"Open {top.title} at {addr} and send that region ask first.")
        else:
            steps.append(f"Send region ask #1 ({top.title}) before a whole-binary question.")
    if subject.get("stripped"):
        steps.append("Binary looks stripped: rename from Ghidra signatures before asking about 'unknown functions'.")
    if not steps:
        steps.append("Ask the overall briefing question, then one region, then stop.")
    return steps[:6]


def _default_next_actions(region: RegionAsk) -> list[str]:
    addr = region.snippet.address if region.snippet else None
    if addr:
        return [f"r2b decompile BIN {addr} --json"]
    return ["Rank named symbols / entry; do not expand without a caller."]


def _firmware_next_actions(kind: str, artifact: dict[str, Any]) -> list[str]:
    carved = artifact.get("carved_path")
    if kind in {"vendor_wrapper", "firmware_marker"}:
        return [
            "Identify the wrapper (ver. 2.0 / Cloud / IMG0 / fwup-ptn) and carve kernel + rootfs.",
            "Do not send the wrapper blob to the model; brief the extracted ELF instead.",
        ]
    if kind == "uimage":
        return [
            "Dump the uImage header (OS/arch/load/payload size) then extract the payload.",
            "Do not brief this header as httpd; look for squashfs after the kernel.",
        ]
    if kind == "squashfs_filesystem":
        return [
            "unsquashfs/sasquatch the filesystem, then brief usr/bin/httpd or tdpServer.",
            f"Carve offset {artifact.get('offset_hex') or artifact.get('offset')} if not already extracted.",
        ]
    if kind == "elf_binary" and carved:
        return [
            f"r2b brief {shlex.quote(str(carved))} --quick --json",
            "Prefer this child over the container for Qwen asks.",
        ]
    if carved:
        return [
            f"r2b brief {shlex.quote(str(carved))} --quick --json",
            "Inspect with file(1) if this is not yet an ELF.",
        ]
    return [f"Carve at {artifact.get('offset_hex') or artifact.get('offset')} and identify the payload."]


def _rust_triage(binary: str) -> dict[str, Any] | None:
    if not binary or binary == "unknown":
        return None
    try:
        return analyze_rust(binary)
    except ElfReadBudgetExceeded:
        return {
            "is_rust": False,
            "notes": ["triage skipped: read budget exceeded"],
        }
    except Exception:
        return None


def _rust_public(info: dict[str, Any]) -> dict[str, Any]:
    functions = []
    for func in info.get("functions") or []:
        if not isinstance(func, dict):
            continue
        functions.append({"addr": func.get("addr"), "role": func.get("role")})
    return {
        "is_rust": True,
        "rustc_version": info.get("rustc_version"),
        "rustc_commit": info.get("rustc_commit"),
        "user_crates": list(info.get("user_crates") or []),
        "user_main": info.get("user_main"),
        "entry_chain": list(info.get("entry_chain") or []),
        "functions": functions,
    }


def _rust_regions(info: dict[str, Any]) -> list[RegionAsk]:
    regions: list[RegionAsk] = []
    for func in info.get("functions") or []:
        if not isinstance(func, dict):
            continue
        addr = func.get("addr")
        if not isinstance(addr, str) or not addr:
            continue
        role = str(func.get("role") or "user")
        regions.append(
            RegionAsk(
                id=f"rust:{role}:{addr}",
                title=str(func.get("title") or "Rust user function"),
                why=str(func.get("why") or "Rust user code."),
                score=float(func.get("score") or 0),
                tags=["rust", "user", role],
                snippet=RegionSnippet(
                    source="r2b",
                    kind="disasm",
                    text=str(func.get("snippet") or addr),
                    address=addr,
                    function=role,
                ),
                next_actions=[
                    f"r2b decompile BIN {addr} --json",
                    "Read this as user code. Std and registry frames rank below it.",
                ],
            )
        )
    return regions


def _demangle_region_names(regions: list[RegionAsk]) -> None:
    for region in regions:
        snippet = region.snippet
        if snippet is None or not snippet.function:
            continue
        old = snippet.function
        pretty = pretty_symbol(old)
        if pretty == old:
            continue
        snippet.function = pretty
        region.title = region.title.replace(old, pretty)
        if snippet.text:
            snippet.text = snippet.text.replace(old, pretty)


def _summary_line(
    subject: dict[str, Any],
    regions: list[RegionAsk],
    rust: dict[str, Any] | None = None,
) -> str:
    parts = [
        f"{subject.get('name')} looks like {subject.get('format') or 'an unidentified image'}",
        f"{subject.get('arch') or 'unknown arch'}",
    ]
    if subject.get("function_count"):
        parts.append(f"{subject['function_count']} functions")
    if subject.get("dangerous_imports"):
        parts.append("imports " + ", ".join(subject["dangerous_imports"][:4]))
    top = regions[0].title if regions else "no ranked region"
    warning = (
        " Broad target: treat generic rank order as inventory until scope is narrowed."
        if subject.get("triage_scope") == "broad"
        else ""
    )
    line = f"{'; '.join(parts)}. First region: {top}.{warning}"
    if rust and rust.get("is_rust"):
        bits: list[str] = []
        if rust.get("rustc_version"):
            bits.append(f"rustc {rust['rustc_version']}")
        crates = [str(crate) for crate in (rust.get("user_crates") or [])[:4]]
        if crates:
            bits.append("crates " + ", ".join(crates))
        if rust.get("user_main"):
            bits.append(f"user main {rust['user_main']}")
        if bits:
            line = f"{line} Rust {'; '.join(bits)}."
    return line


def _overview_snippet(
    firmware: dict[str, Any],
    profile: dict[str, Any],
    r2_quick: dict[str, Any],
    r2_deep: dict[str, Any],
) -> str:
    info = _dict(_dict(r2_quick.get("info")).get("bin"))
    lines = [
        f"file_type={profile.get('file_type') or firmware.get('top_level_format') or '?'}",
        f"arch={info.get('arch') or profile.get('architecture') or '?'}",
        f"functions={r2_deep.get('function_count') or len(_list(r2_deep.get('functions')))}",
        f"imports={len(_list(r2_quick.get('imports')))}",
    ]
    if firmware.get("top_level_format"):
        lines.append(f"firmware={firmware.get('top_level_format')} / {firmware.get('container_type')}")
    return "\n".join(lines)


def _profile_from_quick(quick: dict[str, Any]) -> dict[str, Any]:
    raw = quick.get("autoprofile")
    if not isinstance(raw, dict):
        return {}
    profile = raw.get("profile")
    return profile if isinstance(profile, dict) else raw


def _snippet_to_asm(snippet: dict[str, Any] | None) -> str:
    if not snippet:
        return ""
    lines: list[str] = []
    for block in _list(snippet.get("blocks"))[:4]:
        if not isinstance(block, dict):
            continue
        for op in _list(block.get("disassembly"))[:MAX_ASM_LINES]:
            if not isinstance(op, dict):
                continue
            addr = op.get("addr") or ""
            opcode = op.get("opcode") or " ".join(
                part for part in (op.get("mnemonic"), op.get("op_str")) if part
            )
            raw = op.get("bytes") or ""
            lines.append(f"{addr}  {raw}  {opcode}".rstrip())
        if len(lines) >= MAX_ASM_LINES:
            break
    return "\n".join(lines[:MAX_ASM_LINES])


def _trim_asm(text: str) -> str:
    cleaned = []
    for line in text.splitlines():
        stripped = line.rstrip()
        if stripped:
            cleaned.append(stripped)
        if len(cleaned) >= MAX_ASM_LINES:
            break
    return "\n".join(cleaned)


def _dedupe_regions(regions: Iterable[RegionAsk]) -> list[RegionAsk]:
    seen: set[str] = set()
    unique: list[RegionAsk] = []
    for region in regions:
        key = region.id
        if region.snippet and region.snippet.address and region.snippet.function:
            key = f"{region.snippet.function}:{region.snippet.address}"
        if key in seen:
            continue
        seen.add(key)
        unique.append(region)
    return unique


def _import_name(item: Any) -> str:
    if isinstance(item, dict):
        return str(item.get("name") or item.get("plt") or "")
    return str(item or "")


def _basename(symbol: str) -> str:
    name = re.sub(r"^(sym\.imp\.|imp\.|sym\.)", "", symbol).split("@", 1)[0]
    name = re.sub(r"^_+imp_", "", name, flags=re.IGNORECASE)
    name = name.lstrip("_")
    if re.match(r"^[^_]+\.dll_", name, flags=re.IGNORECASE):
        name = name.split("_", 1)[1]
    name = re.sub(r"_chk$", "", name)
    return name


def _r2_import_name(symbol: str) -> str:
    """Preserve the importer-visible symbol spelling used by radare2 flags."""
    return re.sub(r"^(sym\.imp\.|imp\.|sym\.)", "", symbol).split("@", 1)[0]


def _arch_label(info: dict[str, Any], profile: dict[str, Any]) -> str | None:
    arch = info.get("arch") or profile.get("architecture")
    bits = info.get("bits") or profile.get("bits")
    if arch and bits:
        return f"{arch}/{bits}"
    if arch:
        return str(arch)
    return None


def _hex(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("0x") or text.startswith("0X"):
            return text.lower()
        if text.isdigit():
            return hex(int(text))
        return text
    if isinstance(value, int):
        return hex(value)
    return str(value)


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _clamp(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 16)].rstrip() + "\n...[truncated]"


__all__ = [
    "BRIEFING_SCHEMA_VERSION",
    "HANDOFF_SCHEMA_VERSION",
    "AnalysisBriefing",
    "RegionAsk",
    "RegionSnippet",
    "build_briefing",
    "build_handoff",
    "extract_code_snippets",
    "render_briefing_markdown",
]
