"""radare2 integration via r2pipe with enhanced CFG and snippet extraction."""

from __future__ import annotations

import json
import logging
import re
import shutil
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .base import AdapterUnavailable

_LOGGER = logging.getLogger(__name__)
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_LISTING_LINE_CAP = 160
_PD_FALLBACK_OPS = 24
_SYMBOL_HINTS = (
    "subghz",
    "nfc_",
    "lfrfid",
    "ibutton",
    "infrared",
    "protocol",
    "httpd",
    "tdpserver",
    "keeloq",
    "princeton",
    "decoder",
    "poller",
)


@dataclass(frozen=True, slots=True)
class DecompilerBackends:
    backends: tuple[str, ...]
    r2ghidra: bool
    r2dec: bool
    pdc: bool


def parse_decompiler_backends(ld_output: str, core_plugins: str = "") -> DecompilerBackends:
    """Parse `LD` (and optional `Lc`) without treating builtin `pdc` as r2ghidra."""
    backends = _plugin_names(ld_output)
    cores = _plugin_names(core_plugins)
    names = set(backends) | set(cores)
    return DecompilerBackends(
        backends=tuple(backends),
        r2ghidra=any(name in {"pdg", "r2ghidra"} for name in backends),
        r2dec=any(name in {"pdd", "r2dec"} for name in names),
        pdc="pdc" in names,
    )


def _plugin_names(raw: str) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for line in _ANSI_RE.sub("", raw or "").splitlines():
        token = line.strip().split()[0] if line.strip() else ""
        if not token:
            continue
        key = token.lower().strip(",")
        if key in {"usage:", "ld", "lc", "|", "---"} or key.startswith("r2b_"):
            continue
        if key not in seen:
            seen.add(key)
            names.append(key)
    return names


@dataclass(slots=True)
class Radare2Adapter:
    name: str = "radare2"

    @staticmethod
    def _r2pipe() -> types.ModuleType:
        try:
            import r2pipe
        except ModuleNotFoundError as exc:  # pragma: no cover - import guard
            raise AdapterUnavailable("r2pipe module is not installed") from exc
        return r2pipe  # type: ignore[no-any-return]

    def is_available(self) -> bool:
        return shutil.which("radare2") is not None and self._module_available()

    @staticmethod
    def _module_available() -> bool:
        try:
            import r2pipe  # noqa: F401
        except ModuleNotFoundError:
            return False
        return True

    def _open(self, binary: Path) -> Any:
        r2pipe = self._r2pipe()
        session = r2pipe.open(
            str(binary),
            flags=["-2", "-e", "bin.relocs.apply=true", "-e", "scr.interactive=false"],
        )
        try:
            session.cmd("e scr.color=false")
            session.cmd("e scr.interactive=false")
            session.cmd("e bin.relocs.apply=true")
        except Exception:
            session.quit()
            raise
        return session

    @staticmethod
    def _cmdj(session: Any, command: str) -> Any:
        """Parse a JSON command without letting r2pipe pollute CLI stderr."""
        # r2pipe.cmdj prints JSON decoder failures directly to stderr on some
        # radare2 builds. session.cmd returns the same wire payload, so parse it
        # locally and treat version-specific non-JSON output as unavailable.
        raw = session.cmd(command) or ""
        return Radare2Adapter._parse_json_output(raw)

    @staticmethod
    def _parse_json_output(raw: str) -> Any:
        cleaned = _ANSI_RE.sub("", raw).strip()
        if not cleaned:
            return None
        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            start, end = cleaned.find("{"), cleaned.rfind("}")
            if start >= 0 and end > start:
                try:
                    return json.loads(cleaned[start : end + 1])
                except json.JSONDecodeError:
                    return None
            start, end = cleaned.find("["), cleaned.rfind("]")
            if start >= 0 and end > start:
                try:
                    return json.loads(cleaned[start : end + 1])
                except json.JSONDecodeError:
                    return None
            return None

    @staticmethod
    def _interesting_symbols(symbols: list[Any]) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in symbols:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or item.get("flagname") or item.get("realname") or "")
            kind = str(item.get("type") or item.get("kind") or "").lower()
            if kind in {"file", "sect", "section"}:
                continue
            lowered = name.lower()
            if not name or name in seen:
                continue
            if not any(hint in lowered for hint in _SYMBOL_HINTS):
                continue
            vaddr = item.get("vaddr") if item.get("vaddr") is not None else item.get("offset")
            try:
                if vaddr is not None and int(vaddr) < 0:
                    continue
            except (TypeError, ValueError):
                continue
            seen.add(name)
            hits.append(item)
            if len(hits) >= 48:
                break
        return hits

    @staticmethod
    def _clean_listing(raw: str | None) -> str:
        return _ANSI_RE.sub("", raw or "").strip()

    @staticmethod
    def _listing_is_useful(listing: str) -> bool:
        if not listing.strip():
            return False
        for line in reversed(listing.splitlines()):
            stripped = line.strip()
            if not stripped or "0x" not in stripped:
                continue
            return "invalid" not in stripped.lower()
        return "invalid" not in listing.lower()

    @classmethod
    def _cap_listing(cls, listing: str) -> str:
        lines = listing.splitlines()
        if len(lines) <= _LISTING_LINE_CAP:
            return listing
        return "\n".join(lines[:_LISTING_LINE_CAP])

    @classmethod
    def _decompiler_caps(cls, session: Any) -> DecompilerBackends:
        ld = cls._clean_listing(session.cmd("LD") or "")
        lc = cls._clean_listing(session.cmd("Lc") or "")
        return parse_decompiler_backends(ld, lc)

    @classmethod
    def _try_decompile(
        cls,
        session: Any,
        addr: int,
        caps: DecompilerBackends,
    ) -> dict[str, str] | None:
        commands: list[str] = []
        if caps.r2ghidra:
            commands.append("pdg")
        if caps.r2dec:
            commands.append("pdd")
        if not commands:
            return None
        try:
            session.cmd(f"s {addr:#x}")
        except Exception:
            return None
        for command in commands:
            try:
                text = cls._clean_listing(session.cmd(command))
            except Exception:
                continue
            if text and len(text) > 8 and "invalid command" not in text.lower()[:80]:
                return {"command": command, "text": text[:8000]}
        return None

    @classmethod
    def _pdj_listing(cls, session: Any, addr: int) -> str | None:
        ops = cls._cmdj(session, f"pdj {_PD_FALLBACK_OPS} @ {addr:#x}")
        if not isinstance(ops, list) or not ops:
            return None
        lines: list[str] = []
        for op in ops:
            if not isinstance(op, dict):
                continue
            opcode = str(op.get("opcode") or op.get("disasm") or "")
            if not opcode or opcode.lower() == "invalid":
                continue
            offset = op.get("offset")
            addr_s = hex(offset) if isinstance(offset, int) else str(offset or "")
            raw = op.get("bytes") or ""
            lines.append(f"{addr_s}  {raw}  {opcode}".rstrip())
        return "\n".join(lines) if lines else None

    @classmethod
    def _function_listing(cls, session: Any, addr: int) -> str | None:
        """Function-aware listing. `pD N` can tear an instruction (CGC `c7 invalid`)."""
        try:
            session.cmd(f"s {addr:#x}")
            session.cmd(f"af @ {addr:#x}")
        except Exception:
            _LOGGER.debug("af @ %s failed; trying listing anyway", hex(addr))
        for command in (f"pdf @ {addr:#x}", f"pd {_PD_FALLBACK_OPS} @ {addr:#x}"):
            try:
                listing = cls._clean_listing(session.cmd(command))
            except Exception:
                listing = ""
            if listing and cls._listing_is_useful(listing):
                return cls._cap_listing(listing)
        structured = cls._pdj_listing(session, addr)
        if structured:
            return cls._cap_listing(structured)
        return None

    @classmethod
    def _quick_entry(
        cls,
        session: Any,
        symbols: list[Any],
        entry_points: list[Any],
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Cheap entry listing without `aaa` so --quick ELFs are not overview-only."""
        preferred = ("main", "sym.main", "entry0", "_start", "start")
        chosen: dict[str, Any] | None = None
        for item in symbols:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")
            if name in preferred:
                chosen = item
                if name in {"main", "sym.main"}:
                    break
        offset = None
        name = "entry"
        if chosen is not None:
            offset = chosen.get("vaddr")
            if offset is None:
                offset = chosen.get("offset")
            name = str(chosen.get("name") or name)
        elif entry_points:
            first = entry_points[0] if isinstance(entry_points[0], dict) else {}
            offset = first.get("vaddr")
            if offset is None:
                offset = first.get("paddr")
            name = str(first.get("name") or name)
        if offset is None:
            return None, None
        try:
            addr = int(offset)
        except (TypeError, ValueError):
            return {"name": name, "offset": offset}, None
        if addr < 0:
            return None, None
        listing = cls._function_listing(session, addr)
        return {"name": name, "offset": addr}, listing or None

    @classmethod
    def _entry_transfer(cls, session: Any, entry: int, sections: list[Any]) -> dict[str, str] | None:
        for section in sections:
            if not isinstance(section, dict) or "x" not in str(section.get("perm") or ""):
                continue
            start = section.get("vaddr")
            size = section.get("size")
            virtual_size = section.get("vsize", size)
            if not all(type(value) is int for value in (start, size, virtual_size)):
                continue
            end = start + min(size, virtual_size)
            if start <= entry < end:
                break
        else:
            return None

        try:
            ops = cls._cmdj(session, f"pdj 16 @ {entry:#x}")
        except Exception:
            _LOGGER.debug("Could not read entry instructions at %#x", entry, exc_info=True)
            return None
        if not isinstance(ops, list):
            return None
        for op in ops[:16]:
            if not isinstance(op, dict) or op.get("fcn_addr") != entry or op.get("reloc"):
                continue
            address = op.get("addr", op.get("offset"))
            target = op.get("jump")
            kind = op.get("type")
            if kind != "call" and not (kind == "jmp" and address == entry):
                continue
            if type(address) is not int or type(target) is not int:
                continue
            if not (start <= address < end and start <= target < end) or target in (entry, address):
                continue
            return {
                "entry_addr": hex(entry),
                "instruction_addr": hex(address),
                "target_addr": hex(target),
                "transfer": "call" if kind == "call" else "jump",
            }
        return None

    def quick_scan(self, binary: Path) -> dict[str, object]:
        if not self.is_available():
            raise AdapterUnavailable("radare2 is not available on this system")

        session = self._open(binary)
        commands = ["ij", "iHj", "iij", "izj", "iSj", "isj", "iej", "af", "pdf"]
        entry_transfer = None
        try:
            info = self._cmdj(session, "ij") or {}
            headers = self._cmdj(session, "iHj") or []
            imports = self._cmdj(session, "iij") or []
            strings = self._cmdj(session, "izj") or []
            sections = self._cmdj(session, "iSj") or []
            symbols = self._cmdj(session, "isj") or []
            entry_points = self._cmdj(session, "iej") or []
            entry_function, entry_disassembly = self._quick_entry(
                session,
                symbols if isinstance(symbols, list) else [],
                entry_points if isinstance(entry_points, list) else [],
            )
            bin_info = info.get("bin") if isinstance(info, dict) else None
            entry = entry_function and entry_function.get("offset")
            if (
                isinstance(bin_info, dict)
                and bin_info.get("bintype") in ("mach0", "pe")
                and type(entry) is int
                and entry > 0
                and isinstance(sections, list)
            ):
                commands.append("pdj")
                entry_transfer = self._entry_transfer(session, entry, sections)
            try:
                decompilers = self._decompiler_caps(session)
            except Exception:
                decompilers = parse_decompiler_backends("")
        except Exception as exc:  # pragma: no cover - runtime guard
            _LOGGER.exception("radare2 quick scan failed: %s", exc)
            raise AdapterUnavailable(f"radare2 quick scan failed: {exc}") from exc
        finally:
            session.quit()

        symbol_list = symbols if isinstance(symbols, list) else []
        string_list = strings if isinstance(strings, list) else []
        result: dict[str, object] = {
            "info": info,
            "headers": headers,
            "imports": imports if isinstance(imports, list) else [],
            "strings": string_list[:200],
            "sections": sections if isinstance(sections, list) else [],
            "symbols": symbol_list[:400],
            "interesting_symbols": self._interesting_symbols(symbol_list),
            "entry_points": entry_points if isinstance(entry_points, list) else [],
            "entry_function": entry_function,
            "entry_disassembly": entry_disassembly,
            "capabilities": {
                "decompilers": list(decompilers.backends),
                "r2ghidra": decompilers.r2ghidra,
                "r2dec": decompilers.r2dec,
            },
            "commands": commands,
        }
        if entry_transfer:
            result["entry_transfer"] = entry_transfer
        return result

    def verify_scan(self, binary: Path, imports: list[str]) -> list[dict[str, Any]]:
        """Resolve the first argument at every call site of ``imports``.

        Returns one verdict dict per import (see analysis.verify). Uses `aa`
        analysis so the pass stays cheap next to a quick scan.
        """
        from ..analysis.verify import verify_imports

        if not self.is_available():
            raise AdapterUnavailable("radare2 is not available on this system")

        session = self._open(binary)
        try:
            session.cmd("aaa")  # aa leaves GOT-indirect calls without xrefs
            info = self._cmdj(session, "ij") or {}
            arch = ""
            if isinstance(info, dict):
                bin_info = info.get("bin") or {}
                arch = str(bin_info.get("arch") or "")
                if arch.lower() == "arm" and bin_info.get("bits") == 64:
                    arch = "aarch64"
            xref_lines: dict[str, list[str]] = {}
            for name in imports:
                sites: list[str] = []
                seen_sites: set[str] = set()
                for target in (f"sym.imp.{name}", f"reloc.{name}"):
                    refs = session.cmd(f"axt @ {target}") or ""
                    for raw_line in refs.splitlines():
                        line = raw_line.strip()
                        if not any(kind in line for kind in ("CALL", "ICOD", "DATA")):
                            continue
                        if line in seen_sites:
                            continue
                        seen_sites.add(line)
                        sites.append(line)
                lines: list[str] = []
                for site in sites:
                    parts = site.split()
                    addr = parts[1] if len(parts) > 1 else ""
                    if not addr.startswith("0x"):
                        continue
                    caller = parts[0] if parts else "unknown"
                    # Anchor the window at the xref'd instruction (the GOT
                    # load or direct jal) and include setup instructions
                    # before it: pd -N walks back, then a forward read keeps
                    # the call itself in frame.
                    back = session.cmd(f"pd -16 @ {addr}") or ""
                    fwd = session.cmd(f"pd 8 @ {addr}") or ""
                    lines.extend(back.splitlines())
                    lines.append(f"; r2b-caller: {caller}")
                    lines.extend(fwd.splitlines())
                if lines:
                    xref_lines[name] = lines
            verdicts = verify_imports(xref_lines, arch)
            payload = [v.to_dict() for v in verdicts]
            for item in payload:
                for site in item.get("call_sites") or []:
                    if not isinstance(site, dict):
                        continue
                    found = self._containing_function_va(session, str(site.get("address") or ""))
                    if found:
                        site["function_addr"] = found
            return payload
        finally:
            session.quit()

    def containing_function_va(self, binary: Path, address: str) -> str | None:
        """Return the radare2 function start containing ``address``, if any."""
        if not self.is_available():
            raise AdapterUnavailable("radare2 is not available on this system")
        session = self._open(binary)
        try:
            session.cmd("aaa")
            return self._containing_function_va(session, address)
        finally:
            session.quit()

    @classmethod
    def _containing_function_va(cls, session: Any, address: str) -> str | None:
        from ..analysis.verify import parse_function_va

        if not address or address == "?":
            return None
        raw = cls._clean_listing(session.cmd(f"afo @ {address}") or "")
        first = raw.splitlines()[0].strip() if raw else ""
        parsed = parse_function_va(first)
        if parsed:
            return parsed
        info = cls._cmdj(session, f"afij @ {address}")
        if isinstance(info, list) and info:
            info = info[0]
        if isinstance(info, dict):
            offset = info.get("offset", info.get("addr"))
            if isinstance(offset, (int, str)):
                return parse_function_va(offset)
        return None

    def deep_scan(self, binary: Path) -> dict[str, object]:

        session = self._open(binary)
        
        try:
            session.cmd("aaa")  # Full analysis
            
            # Basic analysis data
            functions = self._cmdj(session, "aflj") or []
            if not isinstance(functions, list):
                functions = []
            xrefs = self._cmdj(session, "axj") or []
            if not isinstance(xrefs, list):
                xrefs = []
            cfg = self._cmdj(session, "agj") or []
            if not isinstance(cfg, list):
                cfg = []
            disassembly = session.cmd("pd 256")

            # Enhanced function-level data with CFG blocks
            function_cfgs: list[dict[str, Any]] = []
            function_snippets: list[dict[str, Any]] = []
            
            # Get detailed info for top functions by size
            sorted_functions = sorted(
                [f for f in functions if isinstance(f, dict)],
                key=lambda f: f.get("size", 0),
                reverse=True
            )[:30]  # Top 30 functions by size

            for func in sorted_functions:
                func_offset = func.get("offset")
                func_name = func.get("name")
                if not func_name:
                    func_name = f"fcn_{func_offset:x}" if isinstance(func_offset, int) else "unknown"

                if func_offset is None:
                    continue
                    
                try:
                    # Get function CFG blocks using agfj (graph JSON format)
                    func_cfg = self._cmdj(session, f"agfj @ {func_offset}")
                    if not func_cfg:
                        _LOGGER.debug("No CFG data from agfj for %s at %s", func_name, hex(func_offset))
                        continue
                        
                    blocks = []
                    graphs = func_cfg if isinstance(func_cfg, list) else [func_cfg]
                    
                    for graph in graphs:
                        if not isinstance(graph, dict) or "blocks" not in graph:
                            continue
                            
                        for block in graph.get("blocks", []):
                            block_offset = block.get("offset")
                            block_size = block.get("size", 0)
                            
                            if not block_offset:
                                continue

                            # Get block disassembly - use ops from agfj directly (no fallback chain)
                            raw_ops = block.get("ops", [])
                            block_disasm = []
                            for op in raw_ops[:50]:
                                if isinstance(op, dict):
                                    op_offset = op.get("offset")
                                    block_disasm.append({
                                        "addr": hex(op_offset) if op_offset else "?",
                                        "bytes": op.get("bytes", ""),
                                        "opcode": op.get("opcode", ""),
                                        "type": op.get("type", ""),
                                    })

                            blocks.append({
                                "offset": hex(block_offset),
                                "size": block_size,
                                "ops": raw_ops[:50],
                                "jump": hex(block.get("jump")) if block.get("jump") else None,
                                "fail": hex(block.get("fail")) if block.get("fail") else None,
                                "disassembly": block_disasm,
                            })

                    # Only add function if we extracted blocks
                    if blocks:
                        function_cfgs.append({
                            "name": func_name,
                            "offset": hex(func_offset),
                            "size": func.get("size", 0),
                            "nargs": func.get("nargs", 0),
                            "nlocals": func.get("nlocals", 0),
                            "blocks": blocks,
                            "block_count": len(blocks),
                        })

                        # Store snippets for this function
                        function_snippets.append({
                            "function": func_name,
                            "offset": hex(func_offset),
                            "blocks": [{
                                "offset": b["offset"],
                                "disassembly": b["disassembly"][:10],
                            } for b in blocks[:10]],
                        })

                except Exception as exc:
                    _LOGGER.debug("Failed to get CFG for %s: %s", func_name, exc)

            # Entry function disassembly
            entry_disassembly = None
            entry_function = None
            entry_decompile = None
            try:
                decompilers = self._decompiler_caps(session)
            except Exception:
                decompilers = parse_decompiler_backends("")
            if functions:
                preferred_names = {"main", "entry0", "sym.main", "_main", "entry"}
                entry_function = next(
                    (fn for fn in functions if fn.get("name") in preferred_names),
                    functions[0] if functions else None,
                )
                if entry_function:
                    entry_offset = entry_function.get("offset")
                    if entry_offset is not None:
                        try:
                            entry_disassembly = self._clean_listing(
                                session.cmd(f"pdf @ {entry_offset}")
                            )
                        except Exception:  # pragma: no cover - best effort
                            entry_disassembly = None
                        if isinstance(entry_offset, int):
                            entry_decompile = self._try_decompile(
                                session, entry_offset, decompilers
                            )
                            
            # Get cross-references for main functions
            xref_map: dict[str, list[dict[str, Any]]] = {}
            for func in sorted_functions[:10]:
                func_offset = func.get("offset")
                if func_offset:
                    try:
                        func_xrefs = self._cmdj(session, f"axtj @ {func_offset}")
                        if func_xrefs:
                            xref_map[hex(func_offset)] = [
                                {
                                    "from": hex(x.get("from", 0)),
                                    "type": x.get("type", ""),
                                    "opcode": x.get("opcode", ""),
                                }
                                for x in func_xrefs[:20]
                            ]
                    except Exception as exc:
                        _LOGGER.debug("xrefs for %s failed: %s", func_offset, exc)
                        
        except Exception as exc:  # pragma: no cover - runtime guard
            _LOGGER.exception("radare2 deep scan failed: %s", exc)
            raise AdapterUnavailable(f"radare2 deep scan failed: {exc}") from exc
        finally:
            session.quit()

        return {
            "functions": functions,
            "function_count": len(functions),
            "xrefs": xrefs,
            "xref_map": xref_map,
            "cfg": cfg,
            "function_cfgs": function_cfgs,
            "disassembly": disassembly,
            "entry_disassembly": entry_disassembly,
            "entry_function": entry_function,
            "entry_decompile": entry_decompile,
            "capabilities": {
                "decompilers": list(decompilers.backends),
                "r2ghidra": decompilers.r2ghidra,
                "r2dec": decompilers.r2dec,
            },
            "snippets": function_snippets,
            "commands": ["aaa", "aflj", "axj", "agj", "pd 256", "agfj", "pDj", "axtj", "afbj"],
        }
