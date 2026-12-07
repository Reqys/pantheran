import argparse

import pytest

from pantheran.cli import normalize_domain
from pantheran.core.models import Finding, ScanContext, Severity
from pantheran.core.module import Module
from pantheran.core.runner import run_scan


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("Example.com", "example.com"),
        ("https://www.example.com/path?x=1", "www.example.com"),
        ("example.com.", "example.com"),
        ("example.com:8443", "example.com"),
        ("örnek.com.tr", "xn--rnek-4qa.com.tr"),
    ],
)
def test_normalize_domain(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["", "localhost", "not a domain", "1.2.3.4"])
def test_normalize_domain_rejects(raw):
    with pytest.raises(argparse.ArgumentTypeError):
        normalize_domain(raw)


class Boom(Module):
    name = "boom"

    def run(self, ctx):
        raise RuntimeError("down")


class Two(Module):
    name = "two"

    def run(self, ctx):
        return [
            self.finding(ctx, Severity.INFO, "info"),
            self.finding(ctx, Severity.HIGH, "high"),
        ]


def test_runner_survives_failing_module_and_sorts():
    ctx = ScanContext(domain="example.com")
    findings = run_scan(ctx, [Boom(), Two()])
    assert [f.title for f in findings] == ["high", "info"]
    assert ctx.errors == ["boom: down"]
    assert isinstance(findings[0], Finding)
