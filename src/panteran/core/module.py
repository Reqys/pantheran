"""Base class every recon module inherits from."""

from __future__ import annotations

from typing import Any

from panteran.core.models import Finding, ScanContext, Severity


class Module:
    #: Short id used on the command line, e.g. ``panteran scan x.com -m crtsh``.
    name: str = ""
    #: One line shown by ``panteran modules``.
    description: str = ""
    #: Passive modules never send traffic to the target itself.
    passive: bool = True

    def run(self, ctx: ScanContext) -> list[Finding]:
        raise NotImplementedError

    def finding(
        self,
        ctx: ScanContext,
        severity: Severity,
        title: str,
        *,
        description: str = "",
        recommendation: str = "",
        evidence: dict[str, Any] | None = None,
    ) -> Finding:
        return Finding(
            module=self.name,
            severity=severity,
            title=title,
            target=ctx.domain,
            description=description,
            recommendation=recommendation,
            evidence=evidence or {},
        )
