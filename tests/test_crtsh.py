from pantheran.core.models import ScanContext, Severity
from pantheran.modules.crtsh import CrtShModule, flag_hosts, name_tokens, parse_entries, NON_PRODUCTION

ENTRIES = [
    {"name_value": "example.com\nwww.example.com"},
    {"name_value": "*.example.com\n*.api.example.com"},
    {"name_value": "DEV-api.Example.com.\nstaging.eu.example.com"},
    {"name_value": "admin@example.com\nnotexample.com\nother.org"},
    {"name_value": "jenkins.example.com"},
    {"name_value": None},
]


def test_parse_entries_filters_and_normalizes():
    hosts, wildcards = parse_entries(ENTRIES, "example.com")
    assert hosts == {
        "example.com",
        "www.example.com",
        "dev-api.example.com",
        "staging.eu.example.com",
        "jenkins.example.com",
    }
    assert wildcards == {"example.com", "api.example.com"}


def test_name_tokens_splits_labels_and_dashes():
    assert name_tokens("api-dev.eu.example.com", "example.com") == {"api-dev", "api", "dev", "eu"}
    assert name_tokens("example.com", "example.com") == set()


def test_flag_hosts_does_not_match_substrings():
    flagged = flag_hosts({"developer.example.com", "dev.example.com"}, "example.com", NON_PRODUCTION)
    assert flagged == {"dev.example.com": ["dev"]}


class FakeModule(CrtShModule):
    def __init__(self, entries):
        self._entries = entries

    def fetch(self, domain):
        return self._entries


def test_run_produces_findings_and_fills_context():
    ctx = ScanContext(domain="example.com")
    findings = FakeModule(ENTRIES).run(ctx)
    assert "jenkins.example.com" in ctx.subdomains
    titles = [f.title for f in findings]
    assert titles[0].startswith("5 hostnames")
    assert any("non-production" in t for t in titles)
    assert any("admin or internal" in t for t in titles)
    assert {f.severity for f in findings} == {Severity.INFO, Severity.LOW}


def test_run_with_no_results():
    findings = FakeModule([]).run(ScanContext(domain="example.com"))
    assert len(findings) == 1 and findings[0].severity is Severity.INFO
