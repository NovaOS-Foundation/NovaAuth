#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run one differential probe. Use a single writer, an isolated work directory and local caches."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess as sp
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assemble as a

AUTH = "novaOS/user/novaauth"
CATS = "novaOS/libs/catalogue-pilotes"
KILLER = "novaOS/tests/killer_e2400"


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def gate(args):
    # Sonde différentielle du banc 08A figé.
    a.select("08a")
    root = args.root
    state = a.inputs(argparse.Namespace(os=args.history, auth=a.ROOT))
    lock, inventory, objects, retained, _ = state
    if args.side == "projection":
        nc = a.verify(root, state)
    else:
        a.require(not os.path.lexists(root / a.RECEIPT), "unexpected overlay")
        a.require(a.source_identity(root) == lock["assembled_inputs"], "reference inputs")
        a.check_auth(root, inventory, objects)
        a.check_os(root, retained)
        nc = a.load_exporters(root)
        nc.verify(root / "components")
    return nc, lock, inventory


def registry(args, nc, inventory):
    # Execute the pinned checker with the Auth union inserted in memory.
    # This forces the normal mode, blob and selector-coverage assertions to
    # cover even the Rust files already present in the historical Git index.
    path = args.root / "components/check_sdk_registry.py"
    source = path.read_text()
    marker = '    directory = nc.git(history, "rev-parse", "--absolute-git-dir")'
    a.require(source.count(marker) == 1, "unexpected registry entry")
    addition = ('    nc.require(not files.keys() & auth.keys(), "Auth overlap")\n'
                '    files.update(auth)\n'
                '    print("Auth Rust inputs", sum(p.endswith(".rs") for p in auth), flush=True)\n')
    env = {"__file__": str(path), "__name__": "registry_probe",
           "auth": {k: v for k, v in inventory.items() if a.owned(k)}}
    original = source.encode()
    a.require(original == a.git(args.history, "show", a.read(a.FROZEN / "source.lock.json")["revision"]
                                + ":components/check_sdk_registry.py"), "registry source")
    exec(compile(source.replace(marker, addition + marker), str(path), "exec"), env)
    env["check"](args.history)


# Collect structured unittest results independently of progress formatting.
AUTHORITY = r"""
import json, sys, unittest
passed = []
class Result(unittest.TextTestResult):
    def addSuccess(self, test):
        super().addSuccess(test)
        passed.append(test.id())
suite = unittest.defaultTestLoader.loadTestsFromNames(sys.argv[1:])
result = unittest.TextTestRunner(resultclass=Result, verbosity=1).run(suite)
if (not result.wasSuccessful() or result.skipped or result.expectedFailures
        or result.testsRun != len(passed)
        or set(sys.argv[1:]) != {name.split('.')[0] for name in passed}):
    raise SystemExit(1)
print("PASSED " + json.dumps(sorted(passed)))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("side", choices=["reference", "projection"])
    parser.add_argument("root", type=Path)
    parser.add_argument("history", type=Path)
    parser.add_argument("probe", choices=["registry", "host", "python", "firmware", "native", "kernel", "lab"])
    parser.add_argument("arch", choices=["aarch64", "x86_64"])
    parser.add_argument("--unprofiled", action="store_true", help="reproduce only the two off-profile x86 diagnostics")
    parser.add_argument("--catalogue-only", action="store_true", help="diagnose omitted recovery guest flags")
    args = parser.parse_args()
    if args.catalogue_only and (args.unprofiled or args.probe != "native" or args.arch != "x86_64"):
        parser.error("catalogue-only diagnostic scope")
    if args.unprofiled and (args.arch != "x86_64" or args.probe not in ("native", "firmware")):
        parser.error("unprofiled diagnostic scope")
    root = args.root
    a.require(root.resolve(strict=True) == root and root.is_absolute(), "real absolute root required")
    a.require(shutil.disk_usage(root).free > 40 * 2**30, "reserve 30 GiB plus build margin")
    os.umask(0o077)
    work = root / "novaOS/build/auth08"
    tmp = work / "tmp" / args.arch / args.probe
    a.require(tmp.resolve() == tmp, "private temporary directory")
    tmp.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = {k: v for k, v in a.ENV.items() if k in (
        "HOME", "PATH", "USER", "LOGNAME", "LANG", "CARGO_HOME", "RUSTUP_HOME",
        "GIT_ALLOW_PROTOCOL", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_OPTIONAL_LOCKS",
        "GIT_NO_REPLACE_OBJECTS", "GIT_NO_LAZY_FETCH", "GIT_TERMINAL_PROMPT")}
    env.update(TMPDIR=str(tmp) + "/", NOVAOS_TMPDIR=str(tmp), PYTHONDONTWRITEBYTECODE="1",
               CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="6",
               RUSTUP_TOOLCHAIN="stable", RUSTUP_AUTO_INSTALL="0", LC_ALL="C", TZ="UTC")
    os.environ.clear()
    os.environ.update(env)
    nc, lock, inventory = gate(args)
    if args.probe == "registry":
        registry(args, nc, inventory)
        return
    arch = args.arch
    host = arch + "-apple-darwin"
    bare = arch + "-unknown-none" + ("-softfloat" if arch == "aarch64" else "")
    target = work / "target"
    rustc, rustdoc, cargo = [sp.check_output(["rustup", "which", t], text=True).strip()
                              for t in ("rustc", "rustdoc", "cargo")]
    env.update(RUSTC=rustc, RUSTDOC=rustdoc)
    # Match the existing catalogue bare-metal recipe and the serial
    # curve backend of the applicable x86 UEFI profiles.
    if not args.unprofiled and args.probe == "native":
        env["RUSTFLAGS"] = ('-C relocation-model=static --cfg sha2_backend="soft" --cfg sha2_force_soft '
                            '--cfg chacha20_backend="soft" --cfg poly1305_backend="soft" '
                            '--cfg curve25519_dalek_backend="serial"')
        if arch == "x86_64":
            env["RUSTFLAGS"] += " -C no-redzone=yes"
    if not args.unprofiled and args.probe == "firmware" and arch == "x86_64":
        env["RUSTFLAGS"] = '--cfg curve25519_dalek_backend="serial"'
    records = []

    def run(label, command, folder="novaOS", suite=False, python=False, extra=None):
        directory = root / folder
        cmd = [str(x) for x in command]
        print("RUN", label, flush=True)
        result = sp.run(cmd, cwd=directory, env=dict(env, **(extra or {})),
                        stdout=sp.PIPE, stderr=sp.PIPE, text=True)
        stdout, stderr = result.stdout, result.stderr
        if result.returncode:
            # Logs stay in the private work directory. Never publish raw diagnostics or keys.
            with (tmp / (label + ".failure")).open("w") as f:
                f.write(stdout + "\n" + stderr)
            raise RuntimeError(f"{label} exited {result.returncode}")
        products, tests, ignored, empty = {}, [], [], 0
        for line in stdout.splitlines():
            if line.startswith('{"reason":'):
                event = json.loads(line)
                if event["reason"] == "compiler-artifact" and event["package_id"].startswith("path+"):
                    for path in map(Path, event["filenames"]):
                        if path.suffix not in (".d", ".rmeta") and path.is_file():
                            products[path.relative_to(root).as_posix()] = sha(path)
            match = re.fullmatch(r"test (.+?) \.\.\. (ok|ignored.*)", line)
            if match:
                (tests if match[2] == "ok" else ignored).append(match[1])
            empty += int(line.startswith("test result: ok. 0 passed;"))
        if python:
            summaries = [json.loads(line[7:]) for line in stdout.splitlines() if line.startswith("PASSED ")]
            a.require(len(summaries) == 1, "Python report")
            tests = summaries[0]
            # unittest also loads imported TestCase classes. Keep all passes and count distinct IDs separately.
        elif suite:
            a.require(len(tests) == sum(map(int, re.findall(r"test result: ok\. (\d+) passed;", stdout))),
                      "Rust count")
        if suite or python:
            a.require(tests, "empty suite " + label)
        row = dict(label=label, cwd=folder, command=[x.replace(str(root), "$ROOT").replace(str(Path.home()), "$HOME") for x in cmd],
                   products=products, passed=sorted(tests), ignored=sorted(ignored), empty=empty,
                   rustflags=env.get("RUSTFLAGS", ""), distinct=len(set(tests)))
        records.append(row)
        print("OK", label, len(tests), len(products), flush=True)
        return products

    def rust(label, package, triple, opts, test=False):
        result = run(label, [cargo, "test" if test else "build", "--release", "--offline", "--locked",
                            "--message-format=json", "--target", triple, "--target-dir", target,
                            "--manifest-path", root / package / "Cargo.toml", *opts], suite=test)
        a.require(result, "no local product " + label)
        return result

    if args.probe == "host":
        rust("identity", AUTH, host, ["--features", "recuperation-lab", "--lib", "--tests"], True)
        rust("5e", AUTH, host, ["--features", "distribution-lab", "--test", "distribution",
                               "paquet_entier_atteste_avant_publication"], True)
        rust("sessions", AUTH + "/service", host, ["--lib", "--tests"], True)
        rust("recovery", AUTH + "/recuperation", host, ["--lib", "--tests"], True)
        rust("catalogue", CATS, host, ["--test", "admission", "--test", "politique", "--test", "plans"], True)
        rust("e2400", KILLER, host, ["--test", "catalogue"], True)
        rust("extractor", KILLER, host, ["--example", "extraire"])
        adapter = work / ("transport-" + arch)
        run("transport-build", [rustc, "--edition=2024", "--test", "--target", host,
                                root / AUTH / "transport_qemu/adaptateur.rs", "-o", adapter])
        # Darwin sockaddr_un has a short path field. Use the same private
        # directory relative to this process's known cwd on both passes.
        short = tmp.relative_to(root / "novaOS")
        a.require(len(os.fsencode(short / "transport-reprise-2147483647-1")) < 104, "socket path")
        run("transport", [adapter, "--test-threads=1"], suite=True,
            extra={"NOVAOS_TMPDIR": str(short)})[adapter.name] = sha(adapter)
    elif args.probe == "python":
        rust("holder", AUTH + "/recuperation", host, ["--example", "detenteur"])
        folder = AUTH + "/autorite_qemu"
        modules = sorted(p.stem for p in (root / folder).glob("test_*.py")
                         if (folder + "/" + p.name) in inventory)
        a.require(len(modules) == 9, "authority scope")
        run("authority", [sys.executable, "-B", "-c", AUTHORITY, *modules], folder,
            python=True, extra={"NOVA_DETENTEUR": str(target / host / "release/examples/detenteur")})
    elif args.probe == "firmware":
        import struct
        result = rust("uefi", CATS, arch + "-unknown-uefi", ["--lib"])
        dep = list((target / (arch + "-unknown-uefi") / "release/deps").glob("novaos_catalogue-*.d"))
        a.require(dep and any("paquet_elf.rs" in p.read_text() for p in dep), "UEFI parser not compiled")
        tool = runpy.run_path(str(root / AUTH / "service/paquet_lab.py"))
        data = bytearray(64)
        data[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHI", data, 16, 2, 62 if arch == "x86_64" else 183, 1)
        p = tmp / "synthetic"
        p.write_bytes(data)
        bad = tmp / "wrong-elf-type"
        bad.write_bytes(data[:16] + bytes(2) + data[18:])
        try:
            tool["build"](bytes(range(16)), 1, arch, [("sample", bad)])
        except ValueError as exc:
            a.require(str(exc) == "ELF incompatible", "unexpected rejection")
        else:
            raise ValueError("invalid ELF accepted")
        header, payload = tool["build"](bytes(range(16)), 1, arch, [("sample", p)])
        a.require(payload == data and header.endswith(hashlib.sha256(data).digest()), "pkg01")
        result["synthetic-pkg01-header"] = a.digest(header)
    elif args.probe == "native":
        rust("registry-lib", AUTH, bare, ["--lib", "--features", "recuperation-lab"])
        rust("session-lib", AUTH + "/service", bare, ["--lib"])
        if not (args.catalogue_only or args.unprofiled):
            previous = env["RUSTFLAGS"]
            # Legacy dependency versions use the cfg names in recuperation-2sur2.patch.
            env["RUSTFLAGS"] += (" --cfg chacha20_force_soft --cfg poly1305_force_soft"
                                 " --cfg aes_force_soft --cfg polyval_force_soft")
        rust("recovery-lib", AUTH + "/recuperation", bare, ["--lib"])
        if not (args.catalogue_only or args.unprofiled):
            env["RUSTFLAGS"] = previous
        rust("catalogue-lib", CATS, bare, ["--lib"])
    else:
        # Keep the ordinary and laboratory outputs distinct in the record.
        if args.probe == "kernel":
            products = run("kernel", ["make", "-j8", "ARCH=" + arch, "kernel"])
        else:
            products = run("storage-lab", [cargo, "build", "--release", "--locked", "--offline", "--target",
                                          bare, "--features", "novaauth-lab"], extra={"NOVA_ARCH": arch, "CARGO_TARGET_DIR": str(work / "lab")})
        build = root / "novaOS/target" if args.probe == "kernel" else work / "lab"
        kernel = build / bare / "release/novaos"
        products["kernel"] = sha(kernel)
        folders = list(kernel.parent.glob("build/novaos-*/out"))
        a.require(len(folders) == 1, "ambiguous kernel output")
        for out in folders:
            for p in out.rglob("*"):
                if p.is_file() and p.suffix in (".bin", ".elf", ".rlib", ".o"):
                    products[p.relative_to(root).as_posix()] = sha(p)
        a.require(any(k.endswith("/storage-media.bin") for k in products), "storage witness absent")
    gate(args)
    print("RESULT " + json.dumps(dict(arch=arch, probe=args.probe, inputs=lock["assembled_inputs"],
                                      records=records), sort_keys=True))


if __name__ == "__main__":
    main()
