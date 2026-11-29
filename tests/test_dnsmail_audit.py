"""Tests for dnsmail-audit: SPF limits, DKIM discovery, grading, report parsing."""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import dnsmail_audit as da

FIXTURES = Path(__file__).parent / "fixtures"
REPORTS = Path(__file__).parent.parent / "examples" / "reports"
DOMAINS = Path(__file__).parent.parent / "examples" / "domains.txt"
SCRIPT = str(Path(da.__file__).resolve())


def good_resolver(domain="client-one.example", policy="reject"):
    return da.FakeResolver(txt={
        domain: ["v=spf1 include:_spf.example.net -all"],
        "_spf.example.net": ["v=spf1 ip4:192.0.2.0/24 -all"],
        "_dmarc." + domain: ["v=DMARC1; p=%s; rua=mailto:dmarc@%s; pct=100" % (policy, domain)],
        "google._domainkey." + domain: ["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEB"],
    })


class DnsWireTests(unittest.TestCase):
    def test_name_encoding_and_compressed_decoding(self):
        self.assertEqual(da._encode_name("Example.Test"), b"\x07Example\x04Test\x00")
        data = b"x\x03com\x00\xc0\x01"
        name, end = da._read_name(data, 6)
        self.assertEqual(name, "com")
        self.assertEqual(end, 8)

    def test_txt_answer_parsing(self):
        payload = b"\x0cv=spf1 -all"
        answer = da._Answer(16, payload, 0)
        resolver = da.FakeResolver(txt={"x.test": ["v=spf1 -all"]})
        self.assertEqual(resolver.txt("x.test"), ["v=spf1 -all"])
        self.assertEqual(answer.rtype, 16)


class SpfTests(unittest.TestCase):
    def test_lookup_limit_of_eleven_is_reported_exactly(self):
        txt = {"busy.test": ["v=spf1 " + " ".join("include:i%d.test" % n for n in range(11)) + " -all"]}
        for number in range(11):
            txt["i%d.test" % number] = ["v=spf1 -all"]
        result = da.spf_result("busy.test", da.FakeResolver(txt=txt))
        self.assertEqual(result["lookup_count"], 11)
        self.assertTrue(result["limit_exceeded"])
        self.assertEqual(result["status"], "permerror")
        self.assertIn("11/10", result["fix"])

    def test_nested_include_counts_are_recursive(self):
        txt = {
            "a.test": ["v=spf1 include:b.test -all"],
            "b.test": ["v=spf1 include:c.test -all"],
            "c.test": ["v=spf1 ip4:192.0.2.0/24 -all"],
        }
        result = da.spf_result("a.test", da.FakeResolver(txt=txt))
        self.assertEqual(result["lookup_count"], 2)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["outcome"], "pass")

    def test_mx_counts_one_per_record_plus_mechanism(self):
        resolver = da.FakeResolver(
            txt={"mx.test": ["v=spf1 mx -all"]},
            mx={"mx.test": [(10, "mail1.mx.test"), (20, "mail2.mx.test")]},
            a={"mail1.mx.test": ["192.0.2.5"], "mail2.mx.test": ["192.0.2.6"]})
        result = da.spf_result("mx.test", resolver)
        self.assertEqual(result["lookup_count"], 3)
        self.assertEqual(result["status"], "ok")

    def test_multiple_spf_records_are_permerror(self):
        resolver = da.FakeResolver(txt={"x.test": ["v=spf1 -all", "v=spf1 +all"]})
        self.assertEqual(da.spf_result("x.test", resolver)["status"], "permerror")

    def test_missing_spf_is_none_not_permerror(self):
        result = da.spf_result("x.test", da.FakeResolver())
        self.assertEqual(result["outcome"], "none")
        self.assertEqual(result["status"], "ok")

    def test_unknown_mechanism_is_permerror(self):
        resolver = da.FakeResolver(txt={"x.test": ["v=spf1 foobar -all"]})
        self.assertEqual(da.spf_result("x.test", resolver)["status"], "permerror")

    def test_unavailable_dns_is_unverified_not_permerror(self):
        resolver = da.FakeResolver(fail=("x.test",))
        result = da.spf_result("x.test", resolver)
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(result["lookup_count"], 0)

    def test_recursive_loop_is_bounded(self):
        resolver = da.FakeResolver(txt={"a.test": ["v=spf1 include:b.test -all"],
                                        "b.test": ["v=spf1 include:a.test -all"]})
        result = da.spf_result("a.test", resolver)
        self.assertEqual(result["status"], "permerror")
        self.assertLess(result["lookup_count"], 12)


class DiscoveryAndGradingTests(unittest.TestCase):
    def test_dkim_discovers_common_selector(self):
        result = da.dkim_result("client-one.example", good_resolver())
        self.assertEqual(result["status"], "present")
        self.assertEqual(result["found"], ["google"])
        self.assertIn("google", result["checked"])

    def test_custom_selectors_are_used(self):
        resolver = da.FakeResolver(txt={"mail._domainkey.x.test": ["v=DKIM1; k=rsa; p=abc"]})
        result = da.dkim_result("x.test", resolver, ["mail"])
        self.assertEqual(result["found"], ["mail"])

    def test_dkim_none_policy(self):
        resolver = da.FakeResolver(txt={"_dmarc.x.test": ["v=DMARC1; p=reject; dkim=none"]})
        self.assertEqual(da.dkim_result("x.test", resolver)["status"], "not_expected")

    def test_dmarc_policy_parsing(self):
        result = da.dmarc_result("client-one.example", good_resolver())
        self.assertEqual(result["policy"], "reject")
        self.assertEqual(result["pct"], 100)
        self.assertTrue(result["rua"].startswith("mailto:"))

    def test_healthy_domain_grades_green(self):
        domain = "client-one.example"
        result = da.check_domain(domain, good_resolver(domain), ["google", "k1"])
        self.assertEqual(result["grade"], "GREEN")
        self.assertEqual(result["fixes"], [])

    def test_p_none_grades_red_with_plain_english_fix(self):
        domain = "weak.test"
        result = da.check_domain(domain, good_resolver(domain, "none"), ["google"])
        self.assertEqual(result["grade"], "RED")
        self.assertTrue(any("p=none" in fix for fix in result["fixes"]))

    def test_quarantine_grades_yellow(self):
        domain = "middle.test"
        result = da.check_domain(domain, good_resolver(domain, "quarantine"), ["google"])
        self.assertEqual(result["grade"], "YELLOW")

    def test_dns_outage_is_yellow_never_red(self):
        resolver = da.FakeResolver(fail=("down.test", "_dmarc.down.test"))
        result = da.check_domain("down.test", resolver, ["google", "selector1"])
        self.assertEqual(result["grade"], "YELLOW")
        self.assertTrue(any("inconclusive" in issue for issue in result["issues"]))

    def test_domains_file_parsing_and_batch_counts(self):
        resolver = good_resolver("client-one.example")
        report = da.check_domains(str(DOMAINS), resolver, ["google"], workers=3)
        self.assertEqual(report["domains_checked"], 3)
        self.assertEqual(set(report["counts"]), {"GREEN", "YELLOW", "RED"})
        self.assertEqual(len(report["results"]), 3)


class ReportTests(unittest.TestCase):
    def test_raw_xml_report_parsing(self):
        report = da.parse_reports(str(REPORTS))
        self.assertEqual(report["reports_parsed"], 3)
        by_domain = {item["domain"]: item for item in report["domains"]}
        one = by_domain["client-one.example"]
        self.assertEqual(one["messages"], 300)  # raw + gz copy
        self.assertEqual(one["dmarc_pass"], 240)
        two = by_domain["client-two.example"]
        self.assertEqual(two["messages"], 100)
        self.assertEqual(two["spf_pass"], 100)
        self.assertEqual(two["dkim_pass"], 80)
        self.assertEqual(two["policies"], ["quarantine"])
        self.assertEqual(two["grade"], "GREEN")  # SPF-only alignment passes DMARC

    def test_doctype_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "evil.xml"
            path.write_text('<!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]><feedback/>',
                            encoding="utf-8")
            report = da.parse_reports(str(path))
            self.assertEqual(report["reports_parsed"], 0)
            self.assertEqual(len(report["unreadable"]), 1)
            self.assertIn("DOCTYPE", report["unreadable"][0]["reason"])

    def test_malformed_report_is_listed_not_crashed(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "bad.xml").write_text("<feedback><unclosed>", encoding="utf-8")
            report = da.parse_reports(tmp)
            self.assertEqual(report["reports_parsed"], 0)
            self.assertEqual(len(report["unreadable"]), 1)

    def test_html_output_escapes_domain(self):
        payload = {"counts": {"RED": 0, "YELLOW": 1, "GREEN": 0}, "domains_checked": 1,
                   "checked_at": "now", "results": [
                       {"domain": "<script>alert(1)</script>", "grade": "YELLOW",
                        "issues": ["x"], "fixes": ["y"],
                        "spf": {}, "dkim": {}, "dmarc": {}}]}
        rendered = da.render_check(payload, "html")
        self.assertIn("<!doctype html>", rendered)
        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        return subprocess.run([sys.executable, SCRIPT] + args, capture_output=True,
                              text=True, timeout=60)

    def test_version_help_and_runtime_error(self):
        self.assertIn("0.1.", self.run_cli(["--version"]).stdout)
        self.assertEqual(self.run_cli(["--help"]).returncode, 0)
        missing = self.run_cli(["check", "/no/such/domains.txt"])
        self.assertEqual(missing.returncode, 2)
        self.assertIn("error:", missing.stderr)

    def test_parse_reports_cli_json(self):
        run = self.run_cli(["parse-reports", str(REPORTS), "--format", "json"])
        self.assertEqual(run.returncode, 0, run.stderr)
        payload = json.loads(run.stdout)
        self.assertEqual(payload["reports_parsed"], 3)
        self.assertEqual(len(payload["domains"]), 2)

    def test_check_cli_exit_codes_with_mocked_resolver(self):
        combined = da.FakeResolver(txt=good_resolver("client-one.example").txt_records)
        with patch.object(da, "DNSResolver", return_value=combined):
            out = io.StringIO()
            with redirect_stdout(out):
                code = da.main(["check", str(DOMAINS), "--format", "json", "--selector", "google"])
            self.assertEqual(code, 1)  # client-two and client-three have no records
            report = json.loads(out.getvalue())
            self.assertEqual(report["counts"]["RED"], 2)
            self.assertEqual(report["counts"]["GREEN"], 1)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "one.txt"
            path.write_text("good.test\n", encoding="utf-8")
            out = io.StringIO()
            with patch.object(da, "DNSResolver", return_value=good_resolver("good.test")), \
                 redirect_stdout(out):
                code = da.main(["check", str(path), "--format", "html", "--selector", "google"])
            self.assertEqual(code, 0)
            self.assertIn("<!doctype html>", out.getvalue())


if __name__ == "__main__":
    unittest.main()
