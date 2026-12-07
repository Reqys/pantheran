"""Human-readable terminal output."""

from __future__ import annotations

import os
import sys
from typing import Any, TextIO

from pantheran.core.models import Finding, ScanContext, Severity

COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;91m",
    Severity.MEDIUM: "\033[1;93m",
    Severity.LOW: "\033[1;96m",
    Severity.INFO: "\033[1;37m",
}
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"
PREVIEW = 10  # list items shown per evidence field


def _enable_windows_ansi() -> bool:
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def use_color(stream: TextIO, disabled: bool = False) -> bool:
    if disabled or os.environ.get("NO_COLOR") or not stream.isatty():
        return False
    return _enable_windows_ansi()


class ConsoleReporter:
    def __init__(self, stream: TextIO = sys.stdout, color: bool = True, quiet: bool = False):
        self.out = stream
        self.color = color
        self.quiet = quiet

    def _c(self, code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if self.color else text

    def write(self, text: str = "") -> None:
        print(text, file=self.out)

    # progress -------------------------------------------------------------
    def on_event(self, event: str, module: Any, detail: Any) -> None:
        if self.quiet:
            return
        if event == "start":
            self.write(self._c(DIM, f"[*] {module.name}: {module.description}"))
        elif event == "done":
            self.write(self._c(DIM, f"    done: {detail['findings']} finding(s) in {detail['seconds']:.1f}s"))
        elif event == "error":
            self.write(self._c(COLORS[Severity.HIGH], f"    error: {detail}"))

    # report ---------------------------------------------------------------
    def report(self, ctx: ScanContext, findings: list[Finding]) -> None:
        self.write()
        self.write(self._c(BOLD, f"Pantheran report for {ctx.domain}"))
        counts = {s: sum(f.severity is s for f in findings) for s in Severity}
        self.write("  " + "  ".join(f"{s.value}: {n}" for s, n in counts.items()))
        self.write()

        for f in findings:
            label = self._c(COLORS[f.severity], f"[{f.severity.value.upper()}]")
            self.write(f"{label} {self._c(BOLD, f.title)}  {self._c(DIM, '(' + f.module + ')')}")
            if f.description:
                self.write(f"  {f.description}")
            if f.recommendation:
                self.write(f"  -> {f.recommendation}")
            for key, value in f.evidence.items():
                self._evidence(key, value)
            self.write()

        if ctx.errors:
            self.write(self._c(COLORS[Severity.HIGH], "Some modules failed:"))
            for err in ctx.errors:
                self.write(f"  - {err}")

    def _evidence(self, key: str, value: Any) -> None:
        if isinstance(value, dict) and "items" in value and "total" in value:
            items, total = value["items"], value["total"]
        elif isinstance(value, dict):
            items = [f"{k}  [{', '.join(v) if isinstance(v, list) else v}]" for k, v in value.items()]
            total = len(items)
        elif isinstance(value, list):
            items, total = value, len(value)
        else:
            self.write(self._c(DIM, f"  {key}: {value}"))
            return
        if not items:
            return
        self.write(self._c(DIM, f"  {key} ({total}):"))
        for item in items[:PREVIEW]:
            self.write(f"    {item}")
        if total > PREVIEW:
            self.write(self._c(DIM, f"    ... and {total - PREVIEW} more (see --json output)"))
