#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify the committed delivery against complete local NovaOS history, without running tests."""
import argparse
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import assemble as a
import verify_history

BASE = "af302a9b0b63df88b9b808914c21ad4ffd4691de"
TREE = "2c3417486bc5ed9e73a268b8e2ea51542a15128e"
PREFIX = "novaOS/user/novaauth/"
NOTICE = "novaOS/LICENSE"


def fingerprint(rows):
    return a.digest("".join(f"{r['mode']} {r['sha256']} {n}\n" for n, r in sorted(rows.items())).encode())


def check(source):
    # Vérificateur de la livraison 08A (f435bae) : banc figé à 113 imports.
    a.select("08a")
    lock, inventory, objects, retained, _ = a.inputs(argparse.Namespace(os=source, auth=ROOT))
    a.require((lock["revision"], lock["source_tree"]) == (BASE, TREE), "base")
    a.require(fingerprint(inventory) == "1fc689dc2d514dffa2ec8f224f2d5400af7d3eb0b8b47b71b913b2ee1fe00afa", "scope")
    a.require(fingerprint({k: inventory[k] for k in objects}) ==
              "c4af1139bd4f083636b588707ed1e62d139e862f6e0d5a5796adb23e4dc4d5b7", "imports")
    parts = a.read(a.FROZEN / "boundary.json", lock["boundary_sha256"])
    a.require({k: len(v) for k, v in parts.items()} == {"imports": 113, "reserved": 9, "system": 70}, "counts")
    members = [PREFIX + name for group in parts.values() for name in group]
    a.require(len(set(members)) == 192 and set(members) ==
              {k for k in objects.keys() | retained.keys() if k.startswith(PREFIX)}, "partition")
    a.require(set(objects) == {PREFIX + k for k in parts["imports"]}, "exclusive ownership")
    for n, row in inventory.items():
        data, mode = a.safe(ROOT, n)
        a.require(mode == row["mode"] and a.digest(data) == row["sha256"], n)
    verify_history.verify(source)
    tip = lock["projection"]
    # No reserved test blob from the integrated history is part of the release.
    paths = [PREFIX + n for n in parts["reserved"]]
    excluded = set(a.git(source, "rev-list", "--objects", "--no-object-names", BASE, "--", *paths).split())
    reachable = set(a.git(ROOT, "rev-list", "--objects", "--no-object-names", "HEAD").split())
    for oid in reachable & excluded:
        a.require(a.git(ROOT, "cat-file", "-t", oid.decode()) != b"blob\n", "reserved content")
    commits = a.git(ROOT, "rev-list", "--parents", tip + "..HEAD").decode().splitlines()
    parent = tip
    for line in reversed(commits):
        rev, *parents = line.split()
        a.require(parents == [parent], "unexpected integration parent")
        names = a.git(ROOT, "diff", "--name-only", "-z", parent, rev).split(b"\0")[:-1]
        a.require(all(n == b"README.md" or n == b"README.en.md" or
                      n.startswith((b"tools/", b"migration/")) for n in names), "post-projection source")
        parent = rev
    a.git(ROOT, "fsck", "--full", "--strict")
    tracked = set(a.git(ROOT, "ls-tree", "-rz", "--name-only", "HEAD").decode().split("\0")[:-1])
    sums = {}
    manifest = HERE / "SHA256SUMS"
    for line in manifest.read_text().splitlines():
        h, name = line.split("  ", 1)
        a.require(re.fullmatch("[0-9a-f]{64}", h) and name not in sums, "manifest syntax")
        sums[name] = h
    a.require(set(sums) == tracked - {"migration/SHA256SUMS"}, "manifest coverage")
    for name in tracked:
        raw = a.git(ROOT, "show", "HEAD:" + name)
        disk, mode = a.safe(ROOT, name)
        expected = a.git(ROOT, "ls-tree", "HEAD", "--", name).decode().split()[0]
        a.require(raw == disk and mode == expected, name)
        if name in sums:
            a.require(a.digest(raw) == sums[name], "digest " + name)
    ev = HERE / "evidence"
    pairs = a.read(ev / "pairs.json")
    groups = {probe + "-" + arch for arch in ("aarch64", "x86_64")
              for probe in ("host", "python", "firmware", "native", "kernel", "lab")}
    a.require(pairs["records"].keys() == groups, "probe coverage")
    totals = dict(files=len(pairs["distinct_products"]), elf_headers=len(pairs["headers"]),
                  groups=len(groups))
    a.require(totals["elf_headers"] == 8 and
              set(pairs["headers"]) <= set(pairs["distinct_products"]), "ELF coverage")
    for group, row in pairs["records"].items():
        a.require(row["inputs"] == lock["assembled_inputs"] and
                  row["probe"] + "-" + row["arch"] == group, "record provenance")
        for record in row["records"]:
            a.require(record["distinct"] == len(set(record["passed"])), "test IDs")
    # A single copy of equal records is distributed. Bind both independently
    # collected canonical digests to it; this does not replay a compiler.
    proof = a.read(ev / "comparison.json")
    for key in ("reference", "projection"):
        a.require(proof[key] == a.digest(json.dumps(pairs, sort_keys=True).encode()), key)
    a.require(proof["totals"] == totals, "counts")
    absent = a.read(ev / "omission.json")
    a.require(set(absent["missing"]) == {inventory[n]["blob"] for n in objects} and
              absent["inputs"] == lock["assembled_inputs"] and absent["projection"] == tip, "omission")
    print(json.dumps(dict(manifest=a.digest(manifest.read_bytes()), entries=len(sums),
                          reachable=len(reachable), projection=tip, **totals), sort_keys=True))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("novaos", type=Path, help="complete local historical repository")
    check(cli.parse_args().novaos.resolve(strict=True))
