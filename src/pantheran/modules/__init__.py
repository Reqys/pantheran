"""Registry of available modules, in the order a full scan runs them."""

from __future__ import annotations

from pantheran.core.module import Module
from pantheran.modules.crtsh import CrtShModule

MODULES: dict[str, type[Module]] = {
    cls.name: cls
    for cls in (
        CrtShModule,
    )
}


def load_modules(names: list[str] | None = None) -> list[Module]:
    """Instantiate the named modules (all of them when names is empty)."""
    if not names:
        return [cls() for cls in MODULES.values()]
    unknown = [n for n in names if n not in MODULES]
    if unknown:
        raise ValueError(
            f"unknown module(s): {', '.join(unknown)}. "
            f"Available: {', '.join(MODULES)}"
        )
    return [MODULES[n]() for n in names]
