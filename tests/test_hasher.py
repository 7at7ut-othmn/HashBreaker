import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import hasher

SHA256_TEST = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = hasher.main(list(args))
        except SystemExit as exc:  # raised by argparse
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class HashTests(unittest.TestCase):
    def test_known_sha256(self):
        self.assertEqual(hasher.compute_hash("test", "3"), SHA256_TEST)

    def test_known_pbkdf2(self):
        # Published PBKDF2-HMAC-SHA256 vector: password / salt / 1 iteration
        raw = bytes.fromhex("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
        expected = hasher.base64.urlsafe_b64encode(raw).decode()
        self.assertEqual(hasher.compute_hash("password", "5", "salt", 1), expected)

    def test_every_algorithm_round_trips(self):
        for choice in hasher.ALGORITHMS:
            with self.subTest(hasher.ALGORITHMS[choice]["name"]):
                record = hasher.create_record("pâsswörd", choice)
                self.assertTrue(hasher.verify_record("pâsswörd", record))
                self.assertFalse(hasher.verify_record("wrong", record))

    def test_kdf_always_gets_a_fresh_salt(self):
        first = hasher.create_record("test", "5", iterations=1)
        second = hasher.create_record("test", "5", iterations=1)
        self.assertTrue(first["salt"])
        self.assertNotEqual(first["hash"], second["hash"])

    def test_bad_iterations(self):
        for value in (0, -1, hasher.MAX_ITERATIONS + 1, "1000", True):
            with self.subTest(value), self.assertRaises(ValueError):
                hasher.compute_hash("test", "5", "salt", value)


class CliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = os.path.join(tmp.name, "hash.json")

    def write(self, data):
        Path(self.file).write_text(json.dumps(data), encoding="utf-8")

    def test_verify_accepts_the_right_hash(self):
        self.assertEqual(run("-a", "3", "-p", "test", "--verify", SHA256_TEST)[0], 0)
        self.assertEqual(run("-a", "3", "-p", "test", "--verify", SHA256_TEST.upper())[0], 0)

    def test_verify_rejects_everything_else(self):
        self.assertEqual(run("-a", "3", "-p", "wrong", "--verify", SHA256_TEST)[0], 1)
        self.assertEqual(run("-a", "3", "-p", "test", "--verify", "test")[0], 1)
        self.assertEqual(run("-a", "3", "-p", "test", "--verify", "é")[0], 1)

    def test_verify_with_existing_salt(self):
        _, out, _ = run("-a", "5", "-i", "1000", "-p", "test", "--json")
        record = json.loads(out)
        args = ["-a", "5", "-i", "1000", "--verify", record["hash"],
                f"--salt-value={record['salt']}"]
        self.assertEqual(run("-p", "test", *args)[0], 0)
        self.assertEqual(run("-p", "wrong", *args)[0], 1)

    def test_verify_kdf_without_salt_is_an_error(self):
        code, _, err = run("-a", "5", "-p", "test", "--verify", "abc")
        self.assertEqual(code, 2)
        self.assertIn("--salt-value", err)

    def test_json_verify_is_valid_json(self):
        _, out, _ = run("-a", "3", "-p", "test", "--json", "--verify", SHA256_TEST)
        self.assertEqual(json.loads(out), {"match": True})

    def test_export_then_verify(self):
        self.assertEqual(run("-a", "5", "-i", "1000", "-p", "test", "-o", self.file)[0], 0)
        self.assertEqual(run("-f", self.file, "-p", "test")[0], 0)
        self.assertEqual(run("-f", self.file, "-p", "wrong")[0], 1)

    def test_export_does_not_overwrite(self):
        self.write({"keep": "me"})
        self.assertEqual(run("-a", "3", "-p", "test", "-o", self.file)[0], 2)
        self.assertEqual(json.loads(Path(self.file).read_text()), {"keep": "me"})

    def test_old_export_without_iterations(self):
        digest = hasher.compute_hash("test", "5", "abc", 260_000)
        self.write({"algorithm": "PBKDF2-SHA256", "salt": "abc", "hash": digest})
        self.assertEqual(run("-f", self.file, "-p", "test")[0], 0)

    def test_broken_files(self):
        for data in ([], {}, {"algorithm": "nope", "salt": None, "hash": "x"},
                     {"algorithm": "MD5", "salt": 3, "hash": "x"}):
            with self.subTest(data):
                self.write(data)
                self.assertEqual(run("-f", self.file, "-p", "test")[0], 2)

    def test_invalid_options(self):
        for args in (["-p", "test"], ["-a", "9", "-p", "test"], ["-a", "3", "-p", ""],
                     ["-a", "3", "-p", "test", "-i", "5"],
                     ["-a", "3", "-p", "test", "-s", "--verify", "x"]):
            with self.subTest(args):
                self.assertEqual(run(*args)[0], 2)

    def test_redirected_output_with_legacy_encoding(self):
        env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
        result = subprocess.run(
            [sys.executable, str(ROOT / "hasher.py"), "-a", "3", "-p", "test", "--salt-value", "✓"],
            capture_output=True, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("✓", result.stdout.decode("utf-8"))

    def make_wordlist(self, *words):
        path = os.path.join(os.path.dirname(self.file), "words.txt")
        Path(path).write_text("\n".join(words) + "\n", encoding="utf-8")
        return path

    def test_crack_finds_fast_hash(self):
        words = self.make_wordlist("alpha", "beta", "test", "gamma")
        code, out, _ = run("-a", "3", "--verify", SHA256_TEST, "--crack", words)
        self.assertEqual(code, 0)
        self.assertIn("Found after 3: test", out)

    def test_crack_not_found(self):
        words = self.make_wordlist("alpha", "beta", "gamma")
        code, out, _ = run("-a", "3", "--verify", SHA256_TEST, "--crack", words)
        self.assertEqual(code, 1)
        self.assertIn("3 words tried", out)

    def test_crack_salted_from_file(self):
        self.assertEqual(run("-a", "5", "-i", "1000", "-p", "test", "-o", self.file)[0], 0)
        words = self.make_wordlist("nope", "test")
        code, out, _ = run("-f", self.file, "--crack", words)
        self.assertEqual(code, 0)
        self.assertIn("test", out)

    def test_crack_json_output(self):
        words = self.make_wordlist("test")
        _, out, _ = run("-a", "3", "--verify", SHA256_TEST, "--crack", words, "--json")
        self.assertEqual(json.loads(out), {"found": True, "password": "test", "tries": 1})

    def test_crack_kdf_without_salt_is_an_error(self):
        words = self.make_wordlist("test")
        code, _, err = run("-a", "5", "--verify", "abc", "--crack", words)
        self.assertEqual(code, 2)
        self.assertIn("--salt-value", err)

    def test_crack_invalid_options(self):
        words = self.make_wordlist("test")
        for args in (["--crack", words],                                  # no target
                     ["-a", "3", "-p", "x", "--verify", SHA256_TEST, "--crack", words],
                     ["-a", "3", "--verify", SHA256_TEST, "--crack", "no_such_file.txt"]):
            with self.subTest(args):
                self.assertIn(run(*args)[0], (2,))

    def test_interactive_mode(self):
        with mock.patch("builtins.input", side_effect=["3", "y", "n", "n", "y"]), \
                mock.patch("getpass.getpass", return_value="test"):
            code, out, _ = run()
        self.assertEqual(code, 0)
        self.assertIn(SHA256_TEST, out)
        self.assertTrue(out.endswith("Match\n"))


if __name__ == "__main__":
    unittest.main()
