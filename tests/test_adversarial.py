"""Adversarial regression tests for dnsmail-audit."""
import gzip
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import dnsmail_audit as da

SCRIPT = str(Path(da.__file__).resolve())

REPORT = """<?xml version="1.0"?>
<feedback xmlns="http://dmarc.org/2013/03/dmarc-report">
 <report_metadata><report_id>r1</report_id><date_range><begin>1</begin><end>2</end></date_range></report_metadata>
 <policy_published><domain>example.test</domain><p>reject</p><sp>reject</sp><pct>100</pct></policy_published>
 <record><row><source_ip>192.0.2.1</source_ip><count>10</count>
  <policy_evaluated><disposition>none</disposition>__ALIGN__</policy_evaluated></row>
  <auth_results><dkim><domain>example.test</domain><result>pass</result></dkim>
  <spf><domain>example.test</domain><result>pass</result></spf></auth_results>
 </record>
</feedback>"""


class AlignmentTests(unittest.TestCase):
    def summary(self, alignment):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.xml"
            path.write_text(REPORT.replace("__ALIGN__", alignment), encoding="utf-8")
            return da.parse_reports(str(path))["domains"][0]

    def test_spf_only_alignment_passes_dmarc(self):
        s = self.summary("<dkim>fail</dkim><spf>pass</spf>")
        self.assertEqual(s["dmarc_pass"], 10)
        self.assertEqual(s["grade"], "GREEN")

    def test_dkim_only_alignment_passes_dmarc(self):
        s = self.summary("<dkim>pass</dkim><spf>fail</spf>")
        self.assertEqual(s["dmarc_pass"], 10)

    def test_both_failing_is_not_dmarc_pass(self):
        s = self.summary("<dkim>fail</dkim><spf>fail</spf>")
        self.assertEqual(s["dmarc_pass"], 0)

    def test_explicit_dmarc_failure_is_authoritative(self):
        s = self.summary("<dkim>pass</dkim><spf>pass</spf><dmarc>fail</dmarc>")
        self.assertEqual(s["dmarc_pass"], 0)


class SpfGraphTests(unittest.TestCase):
    def test_sibling_includes_of_same_domain_are_not_a_loop(self):
        resolver = da.FakeResolver(txt={
            "top.test": ["v=spf1 include:shared.test include:shared.test -all"],
            "shared.test": ["v=spf1 ip4:203.0.113.9 -all"],
        })
        result = da.spf_result("top.test", resolver)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["outcome"], "fail")
        self.assertEqual(result["lookup_count"], 2)

    def test_real_recursive_loop_still_reports_permerror(self):
        resolver = da.FakeResolver(txt={
            "a.test": ["v=spf1 include:b.test -all"],
            "b.test": ["v=spf1 include:a.test -all"],
        })
        self.assertEqual(da.spf_result("a.test", resolver)["status"], "permerror")

    def test_void_lookup_counts_toward_limit(self):
        resolver = da.FakeResolver(txt={"x.test": ["v=spf1 a -all"]})
        result = da.spf_result("x.test", resolver)
        self.assertEqual(result["lookup_count"], 1)
        self.assertEqual(result["outcome"], "fail")


class DiscoveryTests(unittest.TestCase):
    def test_loose_p_string_is_not_a_dkim_record(self):
        resolver = da.FakeResolver(txt={
            "s1._domainkey.x.test": ["just a note with p=hello"],
            "_dmarc.x.test": ["v=DMARC1; p=reject"],
        })
        self.assertEqual(da.dkim_result("x.test", resolver)["status"], "missing")

    def test_invalid_cli_numbers_are_runtime_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "domains.txt"
            path.write_text("example.test\n", encoding="utf-8")
            for args in (["--timeout", "0"], ["--timeout", "nan"],
                         ["--workers", "0"], ["--workers", "-2"]):
                r = subprocess.run([sys.executable, SCRIPT, "check", str(path), *args],
                                   capture_output=True, text=True, timeout=30, check=False)
                with self.subTest(args=args):
                    self.assertEqual(r.returncode, 2, r.stderr)
                    self.assertNotIn("Traceback", r.stderr)


class ReportHardeningTests(unittest.TestCase):
    def test_gzipped_report_parses(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.xml.gz"
            with gzip.open(path, "wb") as handle:
                handle.write(REPORT.replace("__ALIGN__",
                    "<dkim>pass</dkim><spf>fail</spf>").encode("utf-8"))
            report = da.parse_reports(str(path))
            self.assertEqual(report["reports_parsed"], 1)
            self.assertEqual(report["domains"][0]["dmarc_pass"], 10)

    def test_oversized_zip_member_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "big.zip"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("big.xml", "x" * (da.MAX_REPORT_BYTES + 10))
            with self.assertRaises(da.AuditError) as ctx:
                da.report_documents(str(path))
            self.assertIn("too large", str(ctx.exception))

    def test_billion_laughs_style_doctype_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "xxe.xml"
            path.write_text('<!DOCTYPE lolz [<!ENTITY a "aaaa">]><feedback>&a;</feedback>',
                            encoding="utf-8")
            report = da.parse_reports(str(path))
            self.assertEqual(report["reports_parsed"], 0)
            self.assertIn("DOCTYPE", report["unreadable"][0]["reason"])

    def test_malformed_xml_and_empty_directory_are_contained(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.xml").write_text("<feedback><x>", encoding="utf-8")
            report = da.parse_reports(str(root))
            self.assertEqual(report["reports_parsed"], 0)
            self.assertEqual(len(report["unreadable"]), 1)
            (root / "bad.xml").unlink()
            r = subprocess.run([sys.executable, SCRIPT, "parse-reports", str(root)],
                               capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(r.returncode, 2)
            self.assertIn("error:", r.stderr)


if __name__ == "__main__":
    unittest.main()
