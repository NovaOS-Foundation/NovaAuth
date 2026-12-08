#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Inventory locally pinned inputs. Do not fetch a missing package."""
import argparse
import hashlib
import importlib.metadata as md
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import subprocess as sp
import sys
import tarfile
import tomllib


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def command(*args):
    return sp.check_output(args, text=True).strip()


def inventory(root):
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry"
    result = dict(locks={}, crates={}, tools={}, python={}, sqlite=sqlite3.sqlite_version,
                  darwin=platform.mac_ver()[0], sdk=command("xcrun", "--show-sdk-version"))
    for rel in ("novaOS", "novaOS/user/novafs", "novaOS/user/novaauth",
                "novaOS/user/novaauth/service", "novaOS/user/novaauth/recuperation",
                "novaOS/libs/catalogue-pilotes", "novaOS/tests/killer_e2400", "components"):
        path = root / rel / "Cargo.lock"
        result["locks"][rel] = sha(path)
        for row in tomllib.loads(path.read_text())["package"]:
            if "source" not in row:
                continue
            if row["source"] != "registry+https://github.com/rust-lang/crates.io-index":
                raise ValueError("unreviewed registry")
            name = row["name"] + "-" + row["version"]
            crates = result["crates"]
            if name in crates:
                if crates[name]["sha256"] != row["checksum"]:
                    raise ValueError("inconsistent package")
                continue
            item = crates[name] = dict(sha256=row["checksum"], available=False)
            for archive in (cache / "cache").glob("*/" + name + ".crate"):
                if sha(archive) != row["checksum"]:
                    raise ValueError("bad local crate " + name)
                source = cache / "src" / archive.parent.name
                count = 0
                with tarfile.open(archive, "r:gz") as tf:
                    for m in tf:
                        if not m.isfile():
                            continue
                        entry = Path(m.name)
                        if entry.parts[0] != name or ".." in entry.parts:
                            raise ValueError("unexpected archive path")
                        actual = source / entry
                        if actual.resolve() != actual or actual.read_bytes() != tf.extractfile(m).read():
                            raise ValueError("unpacked crate differs " + name + "/" + entry.name)
                        count += 1
                pkg = tomllib.loads((source / name / "Cargo.toml").read_text())["package"]
                item.update(available=True, compared_files=count, license=pkg.get("license"),
                            license_file=pkg.get("license-file"))
                break
    for name in ("rustc", "cargo", "rustdoc", "git", "make", "clang", "clang++", "python3"):
        path = Path(command("rustup", "which", name) if name.startswith("rust") or name == "cargo"
                    else shutil.which(name))
        result["tools"][name] = dict(sha256=sha(path), version=command(path, "--version").splitlines()[0])
    result["rustc"] = command("rustup", "run", "stable", "rustc", "-vV")
    result["targets"] = command("rustup", "target", "list", "--installed").splitlines()
    result["python_executable"] = sha(Path(sys.executable))
    for name in ("cryptography", "cffi", "pycparser"):
        dist = md.distribution(name)
        folder = Path(importlib.util.find_spec(name).origin).resolve().parent
        rows = [str(f.relative_to(folder)) + " " + sha(f) for f in folder.rglob("*")
                if f.is_file() and "__pycache__" not in f.parts and f.suffix != ".pyc"]
        if not rows:
            raise ValueError("missing Python distribution")
        result["python"][name] = dict(version=dist.version, files=len(rows),
            license=dist.metadata.get("License-Expression") or dist.metadata.get("License"),
            inventory=hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest())
    for name in ("_sqlite3", "_cffi_backend"):
        result["tools"][name] = dict(sha256=sha(Path(importlib.util.find_spec(name).origin)))
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", type=Path)
    print(json.dumps(inventory(cli.parse_args().root), indent=2, sort_keys=True))
