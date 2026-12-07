"""Machine-readable output.

* ``write_report``: one JSON document per scan, for people and scripts.
* ``append_jsonl``: one line per finding, appended, for log shippers and
  SIEMs (a Wazuh decoder and rules for this format come in v0.2).
"""

from __future__ import annotations

import json
from pathlib import Path

from pantheran import __version__
from pantheran.core.models import Finding, ScanContext, utc_now


def build_report(ctx: ScanContext, findings: list[Finding], modules: list[str]) -> dict:
    return {
        "tool": "pantheran",
        "version": __version__,
        "domain": ctx.domain,
        "started": ctx.started,
        "finished": utc_now(),
        "modules": modules,
        "subdomains": sorted(ctx.subdomains),
        "findings": [f.to_dict() for f in findings],
        "errors": ctx.errors,
    }


def write_report(path: str | Path, report: dict) -> None:
    Path(path).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")


def append_jsonl(path: str | Path, findings: list[Finding]) -> None:
    with Path(path).open("a", encoding="utf-8") as fh:
        for f in findings:
            line = {"tool": "pantheran", **f.to_dict()}
            fh.write(json.dumps(line, ensure_ascii=False) + "\n")
