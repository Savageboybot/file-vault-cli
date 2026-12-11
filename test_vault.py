import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import vault


class VaultCliTests(unittest.TestCase):
    def test_scan_writes_sha256_hashes_and_excludes_manifest(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            folder = Path(temporary_directory)
            files = {
                "first.txt": b"first file",
                "nested/second.bin": b"\x00second file\xff",
            }
            for relative_path, content in files.items():
                file_path = folder / relative_path
                file_path.parent.mkdir(parents=True, exist_ok=True)
                file_path.write_bytes(content)

            vault.scan_folder(folder)
            manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))

            self.assertEqual(
                manifest,
                {
                    relative_path: hashlib.sha256(content).hexdigest()
                    for relative_path, content in files.items()
                },
            )
            self.assertNotIn("manifest.json", manifest)

    def test_verify_reports_ok_modified_new_and_deleted_files(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            folder = Path(temporary_directory)
            unchanged_path = folder / "unchanged.txt"
            modified_path = folder / "modified.txt"
            deleted_path = folder / "deleted.txt"
            unchanged_path.write_text("unchanged", encoding="utf-8")
            modified_path.write_text("before", encoding="utf-8")
            deleted_path.write_text("to be removed", encoding="utf-8")
            vault.scan_folder(folder)

            self.assertEqual(
                self._verify_output(folder),
                ["[OK] deleted.txt", "[OK] modified.txt", "[OK] unchanged.txt"],
            )

            modified_path.write_text("after", encoding="utf-8")
            self.assertEqual(
                self._verify_output(folder),
                ["[OK] deleted.txt", "[OK] unchanged.txt", "[MODIFIED] modified.txt"],
            )

            (folder / "new.txt").write_text("new file", encoding="utf-8")
            self.assertEqual(
                self._verify_output(folder),
                [
                    "[OK] deleted.txt",
                    "[OK] unchanged.txt",
                    "[MODIFIED] modified.txt",
                    "[NEW] new.txt",
                ],
            )

            deleted_path.unlink()
            self.assertEqual(
                self._verify_output(folder),
                [
                    "[OK] unchanged.txt",
                    "[MODIFIED] modified.txt",
                    "[DELETED] deleted.txt",
                    "[NEW] new.txt",
                ],
            )

    @staticmethod
    def _verify_output(folder):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            vault.verify_folder(folder)
        return output.getvalue().splitlines()

    def test_lock_preserves_original_and_unlock_restores_bytes(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "data.bin"
            original = b"\x00secret payload\xff"
            path.write_bytes(original)

            with mock.patch("vault.getpass.getpass", return_value="correct horse"):
                self.assertEqual(vault.main(["lock", str(path)]), 0)
            vault_path = Path(str(path) + ".vault")
            self.assertTrue(vault_path.is_file())
            self.assertEqual(path.read_bytes(), original)
            self.assertNotIn(original, vault_path.read_bytes())
            self.assertNotIn(b"secret payload", vault_path.read_bytes())

            path.unlink()
            with mock.patch("vault.getpass.getpass", return_value="correct horse"):
                self.assertEqual(vault.main(["unlock", str(vault_path)]), 0)
            self.assertEqual(path.read_bytes(), original)

    def test_unlock_wrong_password_returns_nonzero_without_output_file(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "data.txt"
            path.write_text("secret", encoding="utf-8")
            with mock.patch("vault.getpass.getpass", return_value="right"):
                vault.main(["lock", str(path)])
            path.unlink()

            stderr = io.StringIO()
            with mock.patch("vault.getpass.getpass", return_value="wrong"):
                with contextlib.redirect_stderr(stderr):
                    result = vault.main(["unlock", str(path) + ".vault"])

            self.assertEqual(result, 1)
            self.assertIn("incorrect password or corrupted vault file", stderr.getvalue())
            self.assertFalse(path.exists())

    def test_unlock_corrupted_ciphertext_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "data.txt"
            path.write_text("secret", encoding="utf-8")
            with mock.patch("vault.getpass.getpass", return_value="password"):
                vault.main(["lock", str(path)])
            path.unlink()
            vault_path = Path(str(path) + ".vault")
            container = bytearray(vault_path.read_bytes())
            container[-1] ^= 1
            vault_path.write_bytes(container)

            with mock.patch("vault.getpass.getpass", return_value="password"):
                with contextlib.redirect_stderr(io.StringIO()):
                    result = vault.main(["unlock", str(vault_path)])

            self.assertEqual(result, 1)
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
