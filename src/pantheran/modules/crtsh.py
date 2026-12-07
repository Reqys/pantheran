"""Subdomain discovery from Certificate Transparency logs via crt.sh.

Every publicly trusted TLS certificate is written to public CT logs, and
the hostnames it covers are listed in it. crt.sh indexes those logs, so a
search for ``%.example.com`` returns every hostname that ever had a
certificate, including old test and internal hosts people forgot about.
The target never sees a single packet from this module.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from pantheran.core.http import DEFAULT_TIMEOUT, make_session
from pantheran.core.models import Finding, ScanContext, Severity
from pantheran.core.module import Module

CRTSH_URL = "https://crt.sh/"
HOSTNAME_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$")

# Name tokens that usually mean "not meant for the public".
NON_PRODUCTION = {
    "dev", "develop", "development", "test", "testing", "tst", "staging",
    "stage", "stg", "uat", "qa", "beta", "demo", "sandbox", "preprod",
    "pre", "old", "backup", "bak", "temp", "tmp", "legacy",
}
ADMIN_AND_TOOLING = {
    "admin", "administrator", "internal", "intranet", "vpn", "remote",
    "jenkins", "gitlab", "git", "jira", "confluence", "grafana", "kibana",
    "prometheus", "phpmyadmin", "db", "sql", "mysql", "postgres", "redis",
    "ftp", "sftp", "webmail", "owa", "exchange", "cpanel", "plesk",
    "portainer", "vault", "argocd", "sonar", "nexus", "zabbix", "wazuh",
}

MAX_LISTED = 50  # keep the evidence of a single finding readable


def parse_entries(entries: Iterable[dict[str, Any]], domain: str) -> tuple[set[str], set[str]]:
    """Return (hostnames, wildcard bases) under ``domain`` from crt.sh JSON rows.

    ``name_value`` holds one hostname per line; it can also contain
    wildcards (``*.example.com``), other domains on the same certificate
    and the odd e-mail address, which are all filtered here.
    """
    hosts: set[str] = set()
    wildcards: set[str] = set()
    for entry in entries:
        for raw in str(entry.get("name_value") or "").splitlines():
            name = raw.strip().lower().rstrip(".")
            is_wildcard = name.startswith("*.")
            if is_wildcard:
                name = name[2:]
            if not HOSTNAME_RE.match(name):
                continue
            if name != domain and not name.endswith("." + domain):
                continue
            (wildcards if is_wildcard else hosts).add(name)
    return hosts, wildcards


def name_tokens(host: str, domain: str) -> set[str]:
    """``api-dev.eu.example.com`` -> {"api", "dev", "eu", "api-dev"}."""
    prefix = host[: -len(domain)].rstrip(".")
    tokens: set[str] = set()
    for label in prefix.split("."):
        if label:
            tokens.add(label)
            tokens.update(t for t in re.split(r"[-_]", label) if t)
    return tokens


def flag_hosts(hosts: Iterable[str], domain: str, keywords: set[str]) -> dict[str, list[str]]:
    """Map each matching host to the keywords it contains."""
    flagged: dict[str, list[str]] = {}
    for host in sorted(hosts):
        hits = sorted(name_tokens(host, domain) & keywords)
        if hits:
            flagged[host] = hits
    return flagged


def _listed(items: list[str]) -> dict[str, Any]:
    shown = items[:MAX_LISTED]
    return {"items": shown, "total": len(items), "truncated": len(items) > len(shown)}


class CrtShModule(Module):
    name = "crtsh"
    description = "Subdomains from Certificate Transparency logs (crt.sh)"
    passive = True

    def __init__(self, session=None) -> None:
        self.session = session or make_session()

    def fetch(self, domain: str) -> list[dict[str, Any]]:
        response = self.session.get(
            CRTSH_URL,
            params={"q": f"%.{domain}", "output": "json"},
            timeout=DEFAULT_TIMEOUT,
        )
        response.raise_for_status()
        if not response.text.strip():
            return []
        try:
            data = response.json()
        except ValueError as exc:
            raise RuntimeError(
                "crt.sh returned a non-JSON response (it is often overloaded); try again later"
            ) from exc
        return data if isinstance(data, list) else []

    def run(self, ctx: ScanContext) -> list[Finding]:
        entries = self.fetch(ctx.domain)
        hosts, wildcards = parse_entries(entries, ctx.domain)
        ctx.subdomains.update(hosts)
        wildcard_names = [f"*.{base}" for base in sorted(wildcards)]
        ctx.data["crtsh"] = {"certificates": len(entries), "wildcards": wildcard_names}

        if not hosts:
            return [
                self.finding(
                    ctx,
                    Severity.INFO,
                    "No hostnames found in Certificate Transparency logs",
                    description=(
                        f"crt.sh returned {len(entries)} certificate(s) and none of them "
                        f"named a host under {ctx.domain}."
                    ),
                )
            ]

        findings = [
            self.finding(
                ctx,
                Severity.INFO,
                f"{len(hosts)} hostnames found in Certificate Transparency logs",
                description=(
                    "Every public TLS certificate is logged, so these names are visible "
                    "to anyone. Some may be old and no longer resolve; later modules "
                    "check which ones are still alive."
                ),
                evidence={
                    "hostnames": _listed(sorted(hosts)),
                    "wildcards": wildcard_names,
                    "certificates": len(entries),
                },
            )
        ]

        non_prod = flag_hosts(hosts, ctx.domain, NON_PRODUCTION)
        if non_prod:
            findings.append(
                self.finding(
                    ctx,
                    Severity.LOW,
                    f"{len(non_prod)} non-production hostnames are publicly listed",
                    description=(
                        "Test, staging and old environments often run outdated software, "
                        "weaker authentication or copies of real data."
                    ),
                    recommendation=(
                        "Check whether these hosts are still reachable from the internet. "
                        "Retire unused ones and put the rest behind a VPN or IP allow-list."
                    ),
                    evidence={"hosts": non_prod},
                )
            )

        tooling = flag_hosts(hosts, ctx.domain, ADMIN_AND_TOOLING)
        if tooling:
            findings.append(
                self.finding(
                    ctx,
                    Severity.LOW,
                    f"{len(tooling)} admin or internal tool hostnames are publicly listed",
                    description=(
                        "Names like vpn, jenkins or phpmyadmin tell an attacker which "
                        "products you run and where to aim password and exploit attempts."
                    ),
                    recommendation=(
                        "Make sure each of these login pages is not reachable from the "
                        "internet, or is protected by MFA and kept patched."
                    ),
                    evidence={"hosts": tooling},
                )
            )

        return findings
