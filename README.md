# file-vault-cli

A command-line tool for hashing files into a manifest, checking for file
changes, and encrypting individual files with AES-GCM.

Install the dependency with:

```sh
python -m pip install -r requirements.txt
```

## Usage

Scan a folder recursively and create `manifest.json` inside it:

```sh
python vault.py scan ./my-folder
```

Compare the folder with its manifest. Each result is printed as `[OK]`,
`[MODIFIED]`, `[DELETED]`, or `[NEW]` followed by a relative path:

```sh
python vault.py verify ./my-folder
```

Encrypt a file into a neighboring `.vault` file. The password is requested
interactively, and the original file is left unchanged:

```sh
python vault.py lock ./secrets.txt
# Creates ./secrets.txt.vault
```

Decrypt a `.vault` file. The plaintext is written without the `.vault` suffix:

```sh
python vault.py unlock ./secrets.txt.vault
# Creates ./secrets.txt
```

Do not commit passwords, secrets, or key material to source control. The tool
does not write passwords or derived keys to disk.

## Running Tests

Run the test suite with Python's built-in `unittest` discovery:

```sh
python -m unittest discover
```