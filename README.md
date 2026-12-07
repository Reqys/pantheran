# Pantheran

Attack surface recon that tells you what to look at first.

Give Pantheran a domain and it collects what an attacker can learn about it
from public sources, then sorts the results by what deserves your attention.
Instead of a list of 300 subdomains, you get findings like *"these 4
hostnames look like test environments, check whether they are reachable."*

> Status: early development (v0.1). Only the `crtsh` module is available yet.

## Install

```bash
pip install git+https://github.com/Reqys/pantheran
```

## Usage

```bash
pantheran scan example.com                      # run all passive modules
pantheran scan example.com -m crtsh             # run selected modules
pantheran scan example.com --json report.json   # full report as JSON
pantheran scan example.com --jsonl findings.jsonl  # one line per finding, for SIEMs
pantheran modules                               # list modules
```

## Modules

| Module  | Type    | What it does |
|---------|---------|--------------|
| `crtsh` | passive | Finds hostnames in Certificate Transparency logs and flags test environments and admin tools |

Passive modules only query third-party sources. The target never receives
traffic from them.

## Findings

Every module reports findings in the same shape, so the console report, the
JSON output and SIEM rules all work the same way for every module:

```json
{
  "module": "crtsh",
  "severity": "low",
  "title": "3 non-production hostnames are publicly listed",
  "target": "example.com",
  "description": "...",
  "recommendation": "...",
  "evidence": { "hosts": { "dev.example.com": ["dev"] } },
  "timestamp": "2026-12-06T10:00:00+00:00"
}
```

## Responsible use

Use Pantheran only on domains you own or are authorized to assess, such as
your organization's assets or a bug bounty program's scope. Passive modules
read public data, but publishing results about someone else's
infrastructure can still cause harm.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT
