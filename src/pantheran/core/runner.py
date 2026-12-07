"""Runs modules in order and collects their findings."""

from __future__ import annotations

import time
from typing import Any, Callable, Iterable, Optional

from pantheran.core.models import Finding, ScanContext
from pantheran.core.module import Module

#: Called as on_event(event, module, detail) with event "start", "done" or "error".
EventHook = Callable[[str, Module, Any], None]


def run_scan(
    ctx: ScanContext,
    modules: Iterable[Module],
    on_event: Optional[EventHook] = None,
) -> list[Finding]:
    def emit(event: str, module: Module, detail: Any = None) -> None:
        if on_event:
            on_event(event, module, detail)

    findings: list[Finding] = []
    for module in modules:
        emit("start", module)
        started = time.monotonic()
        try:
            results = module.run(ctx) or []
        except Exception as exc:  # one broken module must not stop the scan
            message = f"{module.name}: {exc}"
            ctx.errors.append(message)
            emit("error", module, message)
            continue
        findings.extend(results)
        emit("done", module, {"findings": len(results), "seconds": time.monotonic() - started})

    findings.sort(key=lambda f: f.severity.rank)
    return findings
