"""Reproducible local install of the pinned, checksum-verified Obscura release."""
from __future__ import annotations

import hashlib
import json
import platform
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path


def main():
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise SystemExit("This pinned browser installer targets Apple Silicon macOS; core runtime is independent.")
    root = Path(__file__).resolve().parents[1]
    target = root / "vendor" / "obscura" / "v0.3.0"
    url = "https://github.com/h4ckf0r0day/obscura/releases/download/v0.3.0/obscura-aarch64-macos.tar.gz"
    expected = "74a613f48712f0d2668599d71819db5087e86e23617b4f4c4fbb498d71d606c8"
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="burp-browser-install-") as temp:
        archive = Path(temp) / "obscura.tar.gz"
        with urllib.request.urlopen(url, timeout=45) as response, archive.open("wb") as out:
            while chunk := response.read(1024 * 1024):
                out.write(chunk)
        with archive.open("rb") as source:
            actual = hashlib.file_digest(source, "sha256").hexdigest()
        if actual != expected:
            raise SystemExit("Release digest mismatch; installation stopped")
        with tarfile.open(archive) as tar:
            tar.extractall(target, filter="data")
    (target / "provenance.json").write_text(json.dumps({"release": "v0.3.0", "source": url, "sha256": actual}, indent=2) + "\n")
    npm = shutil.which("npm")
    if not npm:
        raise SystemExit("Install Node.js/npm before installing the browser adapter")
    subprocess.run([npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=root / "browser", check=True)
    print("Installed pinned Obscura and Playwright dependencies locally. No targets were contacted.")


if __name__ == "__main__":
    main()
