import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cis_engine import CONTROLS, Config, audit  # noqa: E402
from cis_report import render_html, save_reports  # noqa: E402

SAMPLE = os.path.join(ROOT, "samples", "sample_fortigate.conf")


def run(text):
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as handle:
        handle.write(text)
    try:
        return {f["id"]: f for f in audit(handle.name)["findings"]}
    finally:
        os.unlink(handle.name)


class SampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit(SAMPLE)
        cls.by_id = {f["id"]: f for f in cls.report["findings"]}

    def status(self, fid):
        return self.by_id[fid]["status"]

    def test_control_ids_unique(self):
        self.assertEqual(len({c["id"] for c in CONTROLS}), 59)
        self.assertEqual(len(CONTROLS), 59)

    def test_http_at_end_of_line_is_detected(self):
        self.assertEqual(self.status("FG-1.3"), "Fail")
        self.assertEqual(self.status("FG-2.4.5"), "Fail")
        hits = [text for _, text, hit in self.by_id["FG-1.3"]["evidence"] if hit]
        self.assertEqual(hits, ["        set allowaccess ping https ssh http"])

    def test_partial_settings_do_not_pass(self):
        self.assertEqual(self.status("FG-2.4.2"), "Fail")  # one admin lacks trusted hosts
        self.assertEqual(self.status("FG-2.4.4"), "Fail")  # 30 minute timeout
        self.assertEqual(self.status("FG-2.5.1"), "Fail")  # standalone HA
        self.assertEqual(self.status("FG-4.1.2"), "Manual")  # IPS on one of two policies

    def test_line_numbers_match_file(self):
        with open(SAMPLE) as handle:
            lines = handle.read().split("\n")
        for f in self.report["findings"]:
            for number, text, _ in f["evidence"]:
                if "<redacted>" not in text:
                    self.assertEqual(lines[number - 1], text)

    def test_secrets_never_reach_reports(self):
        with tempfile.TemporaryDirectory() as out:
            for path in save_reports(self.report, out).values():
                with open(path, encoding="utf-8-sig") as handle:
                    content = handle.read()
                for secret in ("SH2example", "SH2another", "s3cretCommunity", "EXAMPLEKEYMATERIAL"):
                    self.assertNotIn(secret, content, path)

    def test_network_redaction(self):
        page = render_html(audit(SAMPLE, redact_network=True))
        self.assertNotIn("203.0.113.2", page)
        self.assertNotIn("10.0.0.53", page)


class ParserTests(unittest.TestCase):
    def test_multiline_value_does_not_break_blocks(self):
        cfg = Config('config a\n    set buffer "line\nend\n"\n    set x 1\nend\n')
        self.assertEqual(cfg.blocks("a")[0].value("x"), "1")

    def test_vdom_nesting(self):
        found = run("config vdom\nedit root\nconfig firewall policy\nedit 7\nset action accept\n"
                    "set service ALL\nnext\nend\nnext\nend\n")
        self.assertEqual(found["FG-3.2"]["status"], "Fail")

    def test_html_is_escaped(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as handle:
            handle.write('config system global\n set hostname "<script>x</script>"\nend\n')
        try:
            self.assertNotIn("<script>x", render_html(audit(handle.name)))
        finally:
            os.unlink(handle.name)

    def test_rejects_non_config(self):
        with self.assertRaises(ValueError):
            run("hello world\n")


if __name__ == "__main__":
    unittest.main()
