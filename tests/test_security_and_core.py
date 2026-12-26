import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from PIL import Image

import aegiseye_mcp
from core.crypto import CryptoToolbox
from core.ela import ELAScanner
from core.email_threat import EmailThreatAnalyzer
from core.metadata import MetadataScanner
from core.network import NetworkAuditor
from core.reporter import ForensicReporter
from core.shred import FileShredder
from core.stego import StegoScanner


class CoreSecurityAndRegressionTests(unittest.TestCase):
    def test_shredder_overwrites_in_place_before_unlink(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "secret.bin"
            original = b"TOP_SECRET_DATA_" * 16
            target.write_bytes(original)

            observed_sizes = []
            real_remove = os.remove

            def inspect_before_remove(path):
                data = Path(path).read_bytes()
                observed_sizes.append((len(data), data))
                real_remove(path)

            with patch("core.shred.os.remove", side_effect=inspect_before_remove):
                res = FileShredder(str(target)).shred(passes=2)

            self.assertTrue(res["success"])
            self.assertFalse(target.exists())
            self.assertEqual(len(observed_sizes), 1)
            # Even-numbered final pass writes zeros of exact original length (not appended)
            self.assertEqual(observed_sizes[0][0], len(original))
            self.assertEqual(observed_sizes[0][1], b"\x00" * len(original))

    def test_reporter_escapes_xss_and_shows_clean_stego_fallback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            img_path = Path(tmpdir) / "<img src=x onerror=alert(1)>.jpg"
            Image.new("RGB", (20, 20), color=(10, 20, 30)).save(img_path, "JPEG")
            heatmap_path = Path(tmpdir) / "heatmap.png"
            Image.new("RGB", (20, 20), color=(0, 0, 0)).save(heatmap_path, "PNG")

            report_path = Path(tmpdir) / "report.html"
            data = {
                "file_meta": {"format": "JPEG<svg/onload=alert(1)>", "size": "1 KB"},
                "hashes": {"md5": "a", "sha1": "b", "sha256": "c"},
                "stego": {"scanned": True, "findings": []},
                "ela": {"success": True, "heatmap_path": str(heatmap_path), "quality_tested": 95, "scale_factor_applied": 1.0},
                "exif": {
                    "exif": {"<img src=x onerror=alert(1)>": "<script>evil()</script>"},
                    "gps": {"latitude": 1.0, "longitude": 2.0, "map_link": "javascript:alert(1)"},
                },
            }
            out = ForensicReporter(str(img_path)).generate(data, output_path=str(report_path))
            html_out = Path(out).read_text(encoding="utf-8")

            self.assertNotIn("<script>alert(1)</script>", html_out)
            self.assertNotIn("<script>evil()</script>", html_out)
            self.assertNotIn("<img src=x onerror=alert(1)>", html_out)
            self.assertNotIn("javascript:alert(1)", html_out)
            self.assertNotIn("file://", html_out)
            self.assertIn("No suspicious file markers or appended payloads detected.", html_out)

    def test_stego_detects_overlay_containing_footer_bytes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            buf = io.BytesIO()
            Image.new("RGB", (16, 16), color=(100, 150, 200)).save(buf, "JPEG")
            jpeg_bytes = buf.getvalue()

            # Payload itself ends with JPEG EOI bytes \xff\xd9, which previously fooled rfind()
            payload = b"<?php system('id'); ?>" + b"A" * 32 + b"\xff\xd9"
            crafted = Path(tmpdir) / "crafted.jpg"
            crafted.write_bytes(jpeg_bytes + payload)

            res = StegoScanner(str(crafted)).scan()
            self.assertTrue(res["scanned"])
            self.assertEqual(len(res["findings"]), 1)
            self.assertEqual(res["findings"][0]["severity"], "Critical")
            self.assertIn("Embedded PHP code", res["findings"][0]["description"])

    def test_stego_detects_gif_overlay_containing_trailer_bytes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            buf = io.BytesIO()
            Image.new("P", (8, 8)).save(buf, "GIF")
            gif_bytes = buf.getvalue()

            payload = b"<script>alert(1)</script>" + b"B" * 20 + b"\x00\x3b"
            crafted = Path(tmpdir) / "crafted.gif"
            crafted.write_bytes(gif_bytes + payload)

            res = StegoScanner(str(crafted)).scan()
            self.assertEqual(len(res["findings"]), 1)
            self.assertEqual(res["findings"][0]["severity"], "Critical")

    def test_ela_does_not_create_cwd_temp_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            img_path = Path(tmpdir) / "sample.jpg"
            out_path = Path(tmpdir) / "ela.png"
            Image.new("RGB", (32, 32), color=(50, 60, 70)).save(img_path, "JPEG")

            old_cwd = os.getcwd()
            try:
                os.chdir(tmpdir)
                res = ELAScanner(str(img_path)).analyze(output_path=str(out_path))
                self.assertTrue(res["success"])
                self.assertTrue(out_path.exists())
                self.assertFalse((Path(tmpdir) / "temp_ela.jpg").exists())
            finally:
                os.chdir(old_cwd)

    def test_metadata_sanitize_preserves_palette_mode(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "palette.png"
            dst = Path(tmpdir) / "palette_sanitized.png"
            img = Image.new("P", (4, 4))
            palette = [255, 0, 0, 0, 255, 0] + [0] * (768 - 6)
            img.putpalette(palette)
            img.putdata([0, 1, 0, 1] * 4)
            img.save(src, "PNG")

            res = MetadataScanner(str(src)).sanitize(output_path=str(dst))
            self.assertTrue(res["success"])
            with Image.open(dst) as cleaned:
                self.assertEqual(cleaned.mode, "P")
                rgb = cleaned.convert("RGB")
                self.assertEqual(rgb.getpixel((0, 0)), (255, 0, 0))
                self.assertEqual(rgb.getpixel((1, 0)), (0, 255, 0))

    def test_crypto_long_password_no_overflow_and_special_chars(self):
        toolbox = CryptoToolbox()
        long_pw = "Ab1-" * 50  # 200 chars with '-' special char
        res = toolbox.audit_password(long_pw)
        self.assertEqual(res["score"], 5)
        self.assertTrue(res["requirements"]["special_chars"])
        self.assertIn("Millennia", res["estimated_cracking_time"])

    def test_network_auditor_rejects_crlf_and_strips_port(self):
        with self.assertRaises(ValueError):
            NetworkAuditor("example.com\r\nWHOIS_INJECT")
        auditor = NetworkAuditor("https://Example.COM:8443/path?x=1")
        self.assertEqual(auditor.domain, "example.com")
        self.assertFalse(NetworkAuditor._validate_hostname("bad host\r\n"))

    def test_email_threat_filters_private_ips_and_handles_multipart_tld(self):
        raw_email = """From: Alerts <alerts@bank.co.uk>
Subject: Account notice
Received: from internal.local (127.0.0.1) by mx.example.org;
Received: from corp.local (10.20.30.40) by internal.local;
Received: from external.example (198.51.100.42) by corp.local;
Received-SPF: pass (mx.example.org: domain of bank.co.uk designates 198.51.100.42 as permitted sender)
Authentication-Results: mx.example.org; dkim=pass; dmarc=pass
Content-Type: text/plain; charset="utf-8"

Visit https://phish.co.uk/login for details.
"""
        result = EmailThreatAnalyzer(raw_email).analyze()
        self.assertEqual(result["authentication"]["spf"], "pass")
        self.assertEqual(result["relay"]["earliest_reliable_ip"], "198.51.100.42")
        self.assertNotIn("127.0.0.1", result["relay"]["relay_ips"])
        self.assertNotIn("10.20.30.40", result["relay"]["relay_ips"])
        codes = {f["code"] for f in result["findings"]}
        self.assertIn("external_link_domain", codes)

    def test_mcp_redacts_secrets_and_confines_paths(self):
        redacted = aegiseye_mcp._redact_arguments({"password": "MySecretPassword!", "hash_string": "abc"})
        self.assertEqual(redacted["password"], "[REDACTED]")
        self.assertEqual(redacted["hash_string"], "abc")

        with tempfile.TemporaryDirectory() as out_root, tempfile.TemporaryDirectory() as ev_dir:
            img_path = Path(ev_dir) / "evidence.jpg"
            Image.new("RGB", (24, 24), color=(12, 34, 56)).save(img_path, "JPEG")

            with patch.dict(os.environ, {"AEGISEYE_OUTPUT_DIR": out_root}):
                res = aegiseye_mcp.tool_analyze_image({"image_path": str(img_path)})
                self.assertIn("sha1", res["hashes"])
                self.assertIn("ahash", res)
                self.assertTrue(Path(res["report_path"]).resolve().is_relative_to(Path(out_root).resolve()))
                # Evidence directory must remain untouched (only original image)
                self.assertEqual([p.name for p in Path(ev_dir).iterdir()], ["evidence.jpg"])

                # Path traversal in analyze_email_threat report_path must fail closed
                email_res = aegiseye_mcp.tool_analyze_email_threat({
                    "raw_email": "From: a@example.com\nSubject: Test\n\nHello",
                    "report_path": "/etc/passwd_report.html",
                })
                self.assertIn("error", email_res)


if __name__ == "__main__":
    unittest.main()
