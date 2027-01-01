"""Turns results into text, JSON or SARIF."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass, field

from .rules import RULES, SECRET_RULES, SEVERITIES, Finding


@dataclass
class Result:
    path: str
    findings: list[Finding] = field(default_factory=list)
    summary: str = ""
    dropped: int = 0


def as_text(results: list[Result]) -> str:
    out = []
    for result in results:
        out.append(result.path)
        if result.summary:
            out.append(f"  Grok's summary: {result.summary}")
        if not result.findings:
            out.append("  No problems found by these checks")
        for f in result.findings:
            name = f" ({f.resource})" if f.resource else ""
            out += [f"  {f.severity.upper():6} line {f.line}  {f.title}{name} [{f.rule}]",
                    f"         Why: {f.why}", f"         Fix: {f.fix}"]
        if result.dropped:
            out.append(f"  Left out {result.dropped} AI findings that did not match the file")
        out.append("")
    counts = Counter(f.severity for r in results for f in r.findings)
    out.append("Total: " + ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES)))
    return "\n".join(out)


def as_json(results: list[Result]) -> str:
    return json.dumps([asdict(result) for result in results], indent=2)


def as_sarif(results: list[Result]) -> str:
    """SARIF 2.1.0, which GitHub shows as code scanning alerts."""
    level = {"high": "error", "medium": "warning", "low": "note"}
    rules = {r.id: r.title for r in RULES} | {k: v[0] for k, v in SECRET_RULES.items()}
    rules["GROK"] = "Finding from the AI review"
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "azure-architecture-reviewer",
                "informationUri": "https://github.com/dezz26/azure-architecture-reviewer",
                "rules": [{"id": key, "shortDescription": {"text": title}} for key, title in rules.items()],
            }},
            "results": [{
                "ruleId": f.rule,
                "level": level[f.severity],
                "message": {"text": f"{f.title}. {f.why} {f.fix}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": result.path.replace("\\", "/")},
                    "region": {"startLine": f.line},
                }}],
            } for result in results for f in result.findings],
        }],
    }, indent=2)
