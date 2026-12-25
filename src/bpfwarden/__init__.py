"""bpfwarden - static security audit of eBPF C programs.

Zero dependencies. Scans eBPF C source for dangerous helper calls, overly broad
map permissions, unbounded reads and unprivileged-load risks. Every finding
carries file:line and the raw evidence line. Text and JSON share one Report.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: re.Pattern
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("BW001", re.compile(r"\bbpf_probe_read(_user)?\s*\("), "unbounded probe read", "high",
         "bpf_probe_read lacks verifier bounds guarantees; prefer bpf_probe_read_kernel with size checks"),
    Rule("BW002", re.compile(r"BPF_ANY"), "map update with BPF_ANY", "medium",
         "BPF_ANY overwrites existing keys; use BPF_NOEXIST/BPF_EXIST to make intent explicit"),
    Rule("BW003", re.compile(r"bpf_trace_printk\s*\("), "trace printk in production", "low",
         "bpf_trace_printk writes to trace pipe; noisy and leaks data"),
    Rule("BW004", re.compile(r"SEC\s*\(\s*\"(kprobe|kretprobe|raw_tracepoint)/?"), "dynamic kprobe attach", "medium",
         "attaching to arbitrary kernel symbols is fragile and needs privileges"),
    Rule("BW005", re.compile(r"#define\s+\w*(UNPRIV|UNPRIVILEGED)\w*\s+1"), "unprivileged load enabled", "high",
         "unprivileged BPF loads widen attack surface considerably"),
    Rule("BW006", re.compile(r"bpf_skb_load_bytes\s*\([^)]*,\s*0\s*,\s*[^)]*,\s*0\s*\)"), "zero-length packet read", "medium",
         "reading zero bytes is often a logic error"),
    Rule("BW007", re.compile(r"(get_user|put_user|copy_from_user)\s*\("), "user memory access helper", "high",
         "direct user-memory helpers in BPF need strict validation"),
    Rule("BW008", re.compile(r"bpf_override_return\s*\("), "return override", "critical",
         "bpf_override_return can alter kernel function results; requires CAP_BPF and CONFIG_BPF_KPROBE_OVERRIDE"),
)

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {"source": self.source, "line": self.line, "rule": self.rule,
                "title": self.title, "severity": self.severity, "why": self.why,
                "evidence": self.evidence}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {"findings": [f.as_dict() for f in self.sorted()],
                "finding_count": len(self.findings), "counts": self.counts(),
                "files_scanned": self.files_scanned, "notes": self.notes, "errors": self.errors}


def scan_text(text: str, source: str) -> list[Finding]:
    out: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for rule in RULES:
            if rule.pattern.search(line):
                out.append(Finding(source=source, line=lineno, rule=rule.id,
                                   title=rule.title, severity=rule.severity,
                                   why=rule.why, evidence=line.strip()[:200]))
    return out


def scan_path(root: str) -> Report:
    rep = Report()
    if not os.path.exists(root):
        rep.errors.append(f"{root}: path does not exist")
        return rep
    if os.path.isfile(root):
        files, base = [root], os.path.dirname(root) or "."
    else:
        files, base = [], root
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                if name.lower().endswith((".c", ".h")):
                    files.append(os.path.join(dirpath, name))
    for path in sorted(files):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            rep.errors.append(f"{path}: {exc}")
            continue
        rep.files_scanned += 1
        rel = os.path.relpath(path, base).replace("\\", "/")
        rep.findings.extend(scan_text(text, rel))
    if not rep.findings:
        rep.notes.append("no risky helper matched; verifier acceptance is not checked (compile with -Wall)")
    else:
        rep.notes.append("heuristic source scan; verifier may reject or accept regardless of these findings")
    return rep


def render_text(rep: Report) -> str:
    lines = ["bpfwarden report", f"  files scanned : {rep.files_scanned}",
             f"  findings      : {len(rep.findings)}  {rep.counts()}"]
    for f in rep.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    for n in rep.notes:
        lines.append(f"  note: {n}")
    for e in rep.errors:
        lines.append(f"  error: {e}")
    return "\n".join(lines)
