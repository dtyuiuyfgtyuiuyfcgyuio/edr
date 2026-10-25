#!/usr/bin/env python3
"""Validate parity and metadata for Cursor Markdown and Codex TOML agents."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

ROLE_EFFORT = {
    "edr-response-wire-contract-reviewer": "xhigh",
    "edr-response-target-identity-reviewer": "xhigh",
    "edr-console-ledger-scalability-specialist": "high",
    "edr-transport-reliability-specialist": "xhigh",
    "edr-rule-validation-gate-specialist": "high",
    "edr-telemetry-replay-specialist": "xhigh",
    "edr-agent-config-verifier": "high",
    "edr-behavior-baseline-specialist": "high",
    "edr-baseline-persistence-integrity-reviewer": "xhigh",
    "edr-rule-lint-gate-specialist": "high",
    "edr-console-query-streaming-specialist": "high",
}


def _normalise(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").replace("\r", "\n").strip().split("\n"))


def _cursor_agent(path: Path) -> tuple[dict, str]:
    text = path.read_text(encoding="utf-8-sig")
    match = re.match(r"\A---\s*\n(.*?)\n---\s*\n?(.*)\Z", text, re.S)
    if not match:
        raise ValueError("missing or malformed YAML frontmatter")
    front = match.group(1)
    name_match = re.search(r"(?m)^name:\s*([^\n#]+?)\s*$", front)
    desc_match = re.search(r'(?m)^description:\s*(?:"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'|([^\n#]+))\s*$', front)
    if not name_match or not desc_match:
        raise ValueError("frontmatter must define name and description")
    desc = next((part for part in desc_match.groups() if part is not None), "").strip()
    return {"name": name_match.group(1).strip(), "description": desc}, _normalise(match.group(2))


def scan_agents(root: Path) -> dict:
    root = Path(root)
    cursor_dir, codex_dir = root / ".cursor" / "agents", root / ".codex" / "agents"
    cursor_files = sorted(cursor_dir.glob("*.md"))
    codex_files = sorted(codex_dir.glob("*.toml"))
    result = {
        "cursorCount": len(cursor_files), "codexCount": len(codex_files),
        "missingInCodex": [], "missingInCursor": [], "modelEffortIssues": [],
        "metadataDrift": [], "parseErrors": [],
    }
    for directory, files in ((cursor_dir, cursor_files), (codex_dir, codex_files)):
        if not directory.is_dir() or not files:
            result["parseErrors"].append({
                "file": str(directory.relative_to(root)),
                "error": "agent directory is missing or empty",
            })
    cursors, codex = {}, {}
    for path in cursor_files:
        key = path.stem
        try:
            meta, body = _cursor_agent(path)
            if meta["name"] != key:
                result["metadataDrift"].append({"agent": key, "field": "name", "cursor": meta["name"], "codex": key})
            cursors[key] = (meta, body)
        except Exception as exc:
            result["parseErrors"].append({"file": str(path.relative_to(root)), "error": str(exc)})
    for path in codex_files:
        key = path.stem
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
            for field in ("name", "description", "developer_instructions", "model", "model_reasoning_effort"):
                if not isinstance(data.get(field), str) or not data[field].strip():
                    raise ValueError(f"required key {field} must be a nonempty string")
            codex[key] = data
            effort = data["model_reasoning_effort"]
            if (data["model"] != "gpt-6-luna" or effort not in {"high", "xhigh"}
                    or (key in ROLE_EFFORT and effort != ROLE_EFFORT[key])):
                result["modelEffortIssues"].append({"agent": key, "model": data["model"], "effort": data["model_reasoning_effort"]})
        except Exception as exc:
            result["parseErrors"].append({"file": str(path.relative_to(root)), "error": str(exc)})
    result["missingInCodex"] = sorted(set(cursors) - set(codex))
    result["missingInCursor"] = sorted(set(codex) - set(cursors))
    for key in sorted(set(cursors) & set(codex)):
        cm, body = cursors[key]
        tm = codex[key]
        for field, left, right in (
            ("name", cm["name"], tm["name"]),
            ("description", cm["description"], tm["description"]),
            ("developer_instructions", body, _normalise(tm["developer_instructions"])),
        ):
            if _normalise(left) != _normalise(right):
                result["metadataDrift"].append({"agent": key, "field": field, "cursor": left, "codex": right})
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = scan_agents(args.root)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    has_issues = any(result[key] for key in ("missingInCodex", "missingInCursor", "modelEffortIssues", "metadataDrift", "parseErrors"))
    return 1 if has_issues else 0


if __name__ == "__main__":
    sys.exit(main())
