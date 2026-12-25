import contextlib
import io
import json
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import _support as s
from modjarscan import cli, images, report
from modjarscan.model import ScanResult
from modjarscan.scanner import scan_jar
from modjarscan.scoring import THRESHOLDS

SUSPICIOUS = THRESHOLDS["suspicious"]
# Obviously fake; assembled so the source holds no webhook-shaped literal.
FAKE_HOOK = "https://discord.com/api/" + "webhooks/" + "1" * 18 + "/" + "FAKEfake" * 8


class Base(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)

    def write(self, data: bytes, name="test.jar") -> Path:
        path = self.dir / name
        path.write_bytes(data)
        return path

    def scan(self, entries):
        return scan_jar(self.write(s.make_jar(entries)))

    def rules(self, result):
        return {f.rule_id for f in result.findings}


class Detection(Base):
    def test_clean_jar(self):
        r = self.scan({"META-INF/MANIFEST.MF": s.MANIFEST,
                       "a/A.class": s.make_class("a/A", "java/lang/Object"),
                       "icon.png": s.PNG, "anim.gif": s.GIF, "photo.jpg": s.JPEG})
        self.assertEqual((r.level, r.score, r.findings, r.coverage_notes), ("clean", 0, [], []))

    def test_image_end_offsets(self):
        for data, kind in ((s.PNG, "png"), (s.GIF, "gif"), (s.JPEG, "jpeg")):
            self.assertEqual(images.image_end(data + b"tail", kind), len(data))

    def test_appended_class_bytes(self):
        for name, image in (("a.png", s.PNG), ("a.gif", s.GIF), ("a.jpg", s.JPEG)):
            r = self.scan({name: image + s.FAKE_PAYLOAD})
            self.assertIn("MJ-IMG-PAYLOAD", self.rules(r))
            self.assertLess(r.score, SUSPICIOUS)

    def test_extension_mismatch(self):
        r = self.scan({"logo.png": s.make_jar({"x.txt": "x"})})
        self.assertIn("MJ-MISMATCH", self.rules(r))
        self.assertGreaterEqual(r.score, SUSPICIOUS)

    def test_loader_strings(self):
        r = self.scan({"a/L.class": s.LOADER})
        self.assertIn("MJ-LOADER", self.rules(r))
        self.assertLess(r.score, SUSPICIOUS)

    def test_javaagent(self):
        r = self.scan({"META-INF/MANIFEST.MF": b"Premain-Class: a.Agent\r\n\r\n"})
        self.assertIn("MJ-AGENT", self.rules(r))
        self.assertLess(r.score, SUSPICIOUS)

    def test_indicators_are_redacted(self):
        r = self.scan({"cfg.txt": f"{FAKE_HOOK}\nC:\\Users\\x\\Default\\Login Data\n"})
        self.assertLessEqual({"MJ-WEBHOOK", "MJ-CREDPATH", "MJ-C-EXFIL"}, self.rules(r))
        self.assertEqual(r.level, "high")
        result = ScanResult("t", [r])
        for output in (report.console(result, [r]), report.to_json(result, [r]),
                       report.to_html(result, [r])):
            for secret in (FAKE_HOOK, "1" * 18, "FAKEfake", "C:\\Users\\x"):
                self.assertNotIn(secret, output)

    def test_nested_jar_is_scanned(self):
        r = self.scan({"META-INF/jars/lib.jar": s.make_jar({"b/B.class": s.LOADER})})
        self.assertEqual(self.rules(r), {"MJ-LOADER"})


class Scoring(Base):
    def test_weak_signals_alone_stay_below(self):
        cases = [
            {"u.txt": "see https://example.com/docs"},
            {"R.class": s.make_class("java/lang/reflect/Method", "invoke")},
            {"i.png": s.PNG + b"editor metadata"},
            {"L.class": s.LOADER},
            {"j.png": s.PNG},
        ]
        for entries in cases:
            self.assertLess(self.scan(entries).score, SUSPICIOUS, entries.keys())

    def test_many_weak_signals_do_not_add_up(self):
        r = self.scan({
            "a.class": s.LOADER, "u.txt": "https://example.com http://8.8.8.8/ pastebin.com/raw/x",
            "b.class": s.make_class("java/lang/ProcessBuilder", "java/lang/reflect/Field",
                                    "javax/script/ScriptEngine", "javax/crypto/Cipher")})
        self.assertLess(r.score, SUSPICIOUS)

    def test_stego_plus_loader(self):
        r = self.scan({"a.png": s.PNG + s.FAKE_PAYLOAD, "L.class": s.LOADER})
        self.assertIn("MJ-C-STEGO-LOAD", self.rules(r))
        self.assertEqual(r.level, "high")

    def test_random_tail_plus_loader(self):
        blob = random.Random(1).randbytes(4096)
        r = self.scan({"a.png": s.PNG + blob, "L.class": s.LOADER})
        self.assertIn("MJ-IMG-BLOB", self.rules(r))
        self.assertGreaterEqual(r.score, SUSPICIOUS)

    def test_image_loader_class(self):
        r = self.scan({"L.class": s.make_class("java/lang/ClassLoader", "defineClass",
                                               "javax/imageio/ImageIO")})
        self.assertIn("MJ-C-IMAGE-LOADER", self.rules(r))
        self.assertGreaterEqual(r.score, SUSPICIOUS)


    def test_built_data_in_loader_class(self):
        loader = ("java/lang/ClassLoader", "defineClass")
        r = self.scan({"L.class": s.make_code_class(s.ARRAY_STORES, *loader)})
        self.assertIn("MJ-C-BUILT-LOAD", self.rules(r))
        self.assertGreaterEqual(r.score, SUSPICIOUS)
        table = self.scan({"T.class": s.make_code_class(s.ARRAY_STORES, "java/lang/Object")})
        self.assertEqual(table.findings, [])

    def test_built_data_in_network_class_plus_loader(self):
        net = s.make_code_class(s.ARRAY_STORES, "javax/net/ssl/SSLSocket")
        self.assertLess(self.scan({"N.class": net}).score, SUSPICIOUS)
        r = self.scan({"N.class": net, "L.class": s.LOADER})
        self.assertIn("MJ-C-BUILT-NET-LOAD", self.rules(r))
        self.assertGreaterEqual(r.score, SUSPICIOUS)

    def test_disguised_native_plus_exec(self):
        program = b"MZ" + b"\0" * 58 + struct.pack("<I", 64) + b"PE\0\0" + b"\0" * 20
        self.assertLess(self.scan({"data.bin": program}).score, SUSPICIOUS)
        r = self.scan({"data.bin": program,
                       "R.class": s.make_class("java/lang/ProcessBuilder")})
        self.assertIn("MJ-C-DROPPER", self.rules(r))
        self.assertGreaterEqual(r.score, SUSPICIOUS)


class Robustness(Base):
    def test_zip_bomb_headers_refused(self):
        data = bytearray(s.make_jar({"big.bin": b"0" * 100}))
        central = data.index(b"PK\x01\x02")
        struct.pack_into("<I", data, central + 24, 0xF0000000)
        r = scan_jar(self.write(bytes(data)))
        self.assertFalse(r.scanned)
        self.assertIn("declared uncompressed size", r.coverage_notes[0])

    def test_malformed_and_truncated_jar(self):
        whole = s.make_jar({"a.txt": "hello" * 100})
        for data in (b"", b"not a zip", whole[:len(whole) // 2]):
            r = scan_jar(self.write(data))
            self.assertFalse(r.scanned)
            self.assertTrue(r.coverage_notes)

    def test_corrupt_entry_and_truncated_class(self):
        data = bytearray(s.make_jar({"a.txt": "hello" * 100, "T.class": s.LOADER[:20]}))
        data[30 + len("a.txt")] ^= 0xFF
        r = scan_jar(self.write(bytes(data)))
        notes = " ".join(r.coverage_notes)
        self.assertIn("unreadable entry", notes)
        self.assertIn("class not parsed", notes)

    def test_truncated_images(self):
        r = self.scan({"a.png": s.PNG[:30], "b.gif": s.GIF[:15], "c.jpg": s.JPEG[:6]})
        self.assertEqual(len(r.coverage_notes), 3)

    def test_html_escapes_entry_names(self):
        r = self.scan({"<script>alert(1)<img>.png": s.PNG + s.FAKE_PAYLOAD})
        out = report.to_html(ScanResult("t", [r]), [r])
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;script&gt;", out)


class CommandLine(Base):
    def run_cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return cli.main(list(args))

    def test_exit_codes_and_reports(self):
        clean = self.write(s.make_jar({"a.png": s.PNG}), "clean.jar")
        self.assertEqual(self.run_cli("scan", str(clean)), 0)
        self.write(s.make_jar({"a.png": s.PNG + s.FAKE_PAYLOAD, "L.class": s.LOADER}), "bad.jar")
        out, page = self.dir / "r.json", self.dir / "r.html"
        code = self.run_cli("scan", str(self.dir), "--json", str(out), "--html", str(page),
                            "--min-level", "suspicious")
        self.assertEqual(code, 1)
        self.assertEqual(len(json.loads(out.read_text("utf-8"))["reports"]), 1)
        self.assertTrue(page.exists())
        self.assertEqual(self.run_cli("scan", str(self.dir / "missing.jar")), 2)

    def test_never_overwrites_a_jar(self):
        path = self.write(s.make_jar({"a.png": s.PNG}))
        before = path.read_bytes()
        self.assertEqual(self.run_cli("scan", str(path), "--json", str(path)), 2)
        self.assertEqual(path.read_bytes(), before)

    def test_module_entry_point(self):
        src = Path(__file__).resolve().parents[1] / "src"
        path = self.write(s.make_jar({"a.png": s.PNG}), "şema.jar")
        done = subprocess.run([sys.executable, "-m", "modjarscan", "scan", str(path)],
                              cwd=src, capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
