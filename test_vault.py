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

    def test_scan_and_verify_accept_custom_manifest_path(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            folder = Path(temporary_directory)
            (folder / "data.txt").write_text("contents", encoding="utf-8")
            custom_manifest = "metadata.json"

            self.assertEqual(
                vault.main(["scan", str(folder), "--manifest", custom_manifest]), 0
            )
            self.assertTrue((folder / custom_manifest).is_file())
            self.assertFalse((folder / "manifest.json").exists())

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = vault.main(["verify", str(folder), "-m", custom_manifest])
            self.assertEqual(result, 0)
            self.assertEqual(output.getvalue(), "[OK] data.txt\n")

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

    def test_cli_exit_codes_for_success_discrepancies_and_missing_paths(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            folder = Path(temporary_directory) / "files"
            folder.mkdir()
            path = folder / "tracked.txt"
            path.write_text("before", encoding="utf-8")

            self.assertEqual(vault.main(["scan", str(folder)]), 0)
            self.assertEqual(vault.main(["verify", str(folder)]), 0)

            path.write_text("after", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(vault.main(["verify", str(folder)]), 1)
                path.unlink()
                self.assertEqual(vault.main(["verify", str(folder)]), 1)
                (folder / "new.txt").write_text("new", encoding="utf-8")
                self.assertEqual(vault.main(["verify", str(folder)]), 1)

            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(vault.main(["scan", str(folder / "missing")]), 2)

            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    vault.main(
                        ["verify", str(folder), "--manifest", "absent.json"]
                    ),
                    2,
                )
                self.assertEqual(
                    vault.main(["verify", str(folder / "missing")]), 2
                )
                self.assertEqual(
                    vault.main(
                        ["scan", str(folder), "--manifest", "missing/manifest.json"]
                    ),
                    2,
                )
                self.assertEqual(
                    vault.main(["lock", str(folder / "absent.txt")]), 2
                )
                self.assertEqual(
                    vault.main(["unlock", str(folder / "absent.vault")]), 2
                )

    def test_manifest_replace_failure_preserves_existing_manifest_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            folder = Path(temporary_directory)
            (folder / "data.txt").write_text("contents", encoding="utf-8")
            manifest_path = folder / "manifest.json"
            manifest_path.write_text("existing manifest", encoding="utf-8")

            with mock.patch("vault.os.replace", side_effect=OSError("replace failed")):
                with self.assertRaisesRegex(OSError, "replace failed"):
                    vault.scan_folder(folder)

            self.assertEqual(manifest_path.read_text(encoding="utf-8"), "existing manifest")
            self.assertEqual(list(folder.glob(".manifest.json.*.tmp")), [])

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
            path.write_bytes(b"existing plaintext must survive")

            stderr = io.StringIO()
            with mock.patch("vault.getpass.getpass", return_value="wrong"):
                with contextlib.redirect_stderr(stderr):
                    result = vault.main(["unlock", str(path) + ".vault"])

            self.assertEqual(result, 1)
            self.assertIn("incorrect password or corrupted vault file", stderr.getvalue())
            self.assertEqual(path.read_bytes(), b"existing plaintext must survive")
            self.assertEqual(list(path.parent.glob(".data.txt.*.tmp")), [])

    def test_plaintext_replace_failure_preserves_existing_file_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "data.txt"
            path.write_text("secret", encoding="utf-8")
            with mock.patch("vault.getpass.getpass", return_value="password"):
                vault.main(["lock", str(path)])
            path.write_text("existing plaintext", encoding="utf-8")

            with mock.patch("vault.os.replace", side_effect=OSError("replace failed")):
                with self.assertRaisesRegex(OSError, "replace failed"):
                    vault.unlock_file(Path(str(path) + ".vault"), "password")

            self.assertEqual(path.read_text(encoding="utf-8"), "existing plaintext")
            self.assertEqual(list(path.parent.glob(".data.txt.*.tmp")), [])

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
