import argparse
import getpass
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


MANIFEST_NAME = "manifest.json"
SALT_LENGTH = 16
NONCE_LENGTH = 12
KEY_LENGTH = 32
PBKDF2_ITERATIONS = 600_000
VAULT_SUFFIX = ".vault"


def _manifest_path(folder, manifest):
    manifest_path = Path(manifest)
    if not manifest_path.is_absolute():
        manifest_path = folder / manifest_path
    return Path(os.path.abspath(manifest_path))


def _regular_files(folder, manifest_path):
    return sorted(
        (
            path
            for path in folder.rglob("*")
            if path.is_file()
            and not path.is_symlink()
            and Path(os.path.abspath(path)) != manifest_path
        ),
        key=lambda path: path.relative_to(folder).as_posix(),
    )


def _sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write(path, data):
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            temporary_file.write(data)
        os.replace(temporary_path, path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass


def scan_folder(folder, manifest=MANIFEST_NAME):
    folder = Path(folder)
    if not folder.exists():
        raise FileNotFoundError(f"Scan target does not exist: {folder}")
    if not folder.is_dir():
        raise ValueError("The scan target must be a directory.")

    manifest_path = _manifest_path(folder, manifest)
    manifest = {
        path.relative_to(folder).as_posix(): _sha256_file(path)
        for path in _regular_files(folder, manifest_path)
    }
    serialized_manifest = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    _atomic_write(manifest_path, serialized_manifest.encode("utf-8"))


def verify_folder(folder, manifest=MANIFEST_NAME):
    folder = Path(folder)
    if not folder.exists():
        raise FileNotFoundError(f"Verify target does not exist: {folder}")
    if not folder.is_dir():
        raise ValueError("The verify target must be a directory.")

    manifest_path = _manifest_path(folder, manifest)
    with manifest_path.open("r", encoding="utf-8") as file_obj:
        manifest = json.load(file_obj)
    if not isinstance(manifest, dict) or any(
        not isinstance(path, str) or not isinstance(digest, str)
        for path, digest in manifest.items()
    ):
        raise ValueError("Manifest must map relative paths to SHA-256 hashes.")

    current_files = {
        path.relative_to(folder).as_posix(): _sha256_file(path)
        for path in _regular_files(folder, manifest_path)
    }
    matching_paths = manifest.keys() & current_files.keys()
    has_discrepancies = False
    for relative_path in sorted(matching_paths):
        if manifest[relative_path] == current_files[relative_path]:
            print(f"[OK] {relative_path}")
        else:
            has_discrepancies = True
    for relative_path in sorted(matching_paths):
        if manifest[relative_path] != current_files[relative_path]:
            print(f"[MODIFIED] {relative_path}")
    deleted_paths = manifest.keys() - current_files.keys()
    for relative_path in sorted(deleted_paths):
        print(f"[DELETED] {relative_path}")
    if deleted_paths:
        has_discrepancies = True
    new_paths = current_files.keys() - manifest.keys()
    for relative_path in sorted(new_paths):
        print(f"[NEW] {relative_path}")
    if new_paths:
        has_discrepancies = True
    return 1 if has_discrepancies else 0


def _derive_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def _validate_lock_target(file_path):
    file_path = Path(file_path)
    if not file_path.exists():
        raise FileNotFoundError(f"Lock target does not exist: {file_path}")
    if not file_path.is_file():
        raise ValueError("The lock target must be a file.")
    return file_path


def lock_file(file_path, password):
    file_path = _validate_lock_target(file_path)
    salt = os.urandom(SALT_LENGTH)
    nonce = os.urandom(NONCE_LENGTH)
    key = _derive_key(password, salt)
    plaintext = file_path.read_bytes()
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    vault_path = Path(str(file_path) + VAULT_SUFFIX)
    vault_path.write_bytes(salt + nonce + ciphertext)
    return vault_path


def _validate_unlock_target(vault_path):
    vault_path = Path(vault_path)
    if not vault_path.exists():
        raise FileNotFoundError(f"Unlock target does not exist: {vault_path}")
    if not vault_path.name.endswith(VAULT_SUFFIX):
        raise ValueError("The unlock target must have a .vault suffix.")
    return vault_path


def unlock_file(vault_path, password):
    vault_path = _validate_unlock_target(vault_path)
    container = vault_path.read_bytes()
    minimum_length = SALT_LENGTH + NONCE_LENGTH + 16
    if len(container) < minimum_length:
        raise ValueError("Vault file is too short or corrupted.")

    salt = container[:SALT_LENGTH]
    nonce_start = SALT_LENGTH
    nonce = container[nonce_start : nonce_start + NONCE_LENGTH]
    ciphertext = container[nonce_start + NONCE_LENGTH :]
    key = _derive_key(password, salt)
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)

    output_path = vault_path.with_name(vault_path.name[: -len(VAULT_SUFFIX)])
    _atomic_write(output_path, plaintext)
    return output_path


def main(argv=None):
    parser = argparse.ArgumentParser(description="Scan, verify, and encrypt files.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Hash files and save a manifest.")
    scan_parser.add_argument("folder", type=Path)
    scan_parser.add_argument(
        "-m", "--manifest", type=Path, default=Path(MANIFEST_NAME)
    )

    verify_parser = subparsers.add_parser("verify", help="Compare files with a manifest.")
    verify_parser.add_argument("folder", type=Path)
    verify_parser.add_argument(
        "-m", "--manifest", type=Path, default=Path(MANIFEST_NAME)
    )

    lock_parser = subparsers.add_parser("lock", help="Encrypt a file into a .vault file.")
    lock_parser.add_argument("file", type=Path)

    unlock_parser = subparsers.add_parser("unlock", help="Decrypt a .vault file.")
    unlock_parser.add_argument("file", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            scan_folder(args.folder, args.manifest)
        elif args.command == "verify":
            return verify_folder(args.folder, args.manifest)
        elif args.command == "lock":
            _validate_lock_target(args.file)
            lock_file(args.file, getpass.getpass("Password: "))
        elif args.command == "unlock":
            _validate_unlock_target(args.file)
            unlock_file(args.file, getpass.getpass("Password: "))
    except InvalidTag:
        print("Error: incorrect password or corrupted vault file.", file=sys.stderr)
        return 1
    except (FileNotFoundError, NotADirectoryError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
