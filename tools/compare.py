#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compare the two clean passes. The log directory is private and external."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assemble as a


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def locate(root, row, name):
    if name == "kernel":
        target = "x86_64-unknown-none" if row["arch"] == "x86_64" else "aarch64-unknown-none-softfloat"
        prefix = "novaOS/target" if row["probe"] == "kernel" else "novaOS/build/auth08/lab"
        return root / prefix / target / "release/novaos"
    if name.startswith("transport-"):
        return root / "novaOS/build/auth08" / name
    return root / name


def capture(root, logs):
    lock = a.read(a.FROZEN / "source.lock.json", a.FROZEN_LOCK_SHA256)
    a.require(a.source_identity(root) == lock["assembled_inputs"], "final inputs")
    results, products, headers = {}, {}, {}
    for arch in ("aarch64", "x86_64"):
        for probe in ("host", "python", "firmware", "native", "kernel", "lab"):
            tag = probe + "-" + arch
            lines = (logs / (tag + ".log")).read_text().splitlines()
            reports = [json.loads(line[7:], object_pairs_hook=a.unique)
                       for line in lines if line.startswith("RESULT ")]
            a.require(len(reports) == 1, tag)
            row = reports[0]
            a.require((row["arch"], row["probe"], row["inputs"]) ==
                      (arch, probe, lock["assembled_inputs"]), tag + " provenance")
            for item in row["records"]:
                # Earlier reference records without explicit flags used an empty override.
                item.setdefault("rustflags", "")
                item.setdefault("distinct", len(set(item["passed"])))
                a.require(item["distinct"] == len(set(item["passed"])), "test IDs")
                for name, value in item["products"].items():
                    if name == "synthetic-pkg01-header":
                        a.require(probe == "firmware" and re.fullmatch("[0-9a-f]{64}", value), name)
                        continue
                    p = locate(root, row, name)
                    a.require(p.resolve(strict=True) == p and p.is_relative_to(root), name)
                    rel = p.relative_to(root).as_posix()
                    a.require(products.setdefault(rel, value) == value == digest(p), rel)
                    if name == "kernel" or name.endswith("/storage-media.bin"):
                        with p.open("rb") as f:
                            raw = f.read(20)
                        a.require(raw[:6] == b"\x7fELF\x02\x01" and
                                  int.from_bytes(raw[18:20], "little") ==
                                  (183 if arch == "aarch64" else 62), "ELF " + rel)
                        headers[rel] = arch
            results[tag] = row
    a.require(len(headers) == 8, "kernel/storage profiles")
    return dict(records=results, distinct_products=products, headers=headers)


def compare(left, right):
    for field in ("records", "distinct_products", "headers"):
        a.require(left[field].keys() == right[field].keys(), field + " coverage")
        for key in left[field]:
            a.require(left[field][key] == right[field][key], field + " mismatch " + key)
    a.require(left == right, "unexpected fields")
    return dict(files=len(left["distinct_products"]), elf_headers=len(left["headers"]),
                groups=len(left["records"]))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("baseline", type=Path)
    cli.add_argument("projection", type=Path)
    cli.add_argument("reference_logs", type=Path)
    cli.add_argument("projection_logs", type=Path)
    args = cli.parse_args()
    left = capture(args.baseline.resolve(), args.reference_logs)
    right = capture(args.projection.resolve(), args.projection_logs)
    print(json.dumps(compare(left, right), sort_keys=True))
    print(json.dumps(left, sort_keys=True))
