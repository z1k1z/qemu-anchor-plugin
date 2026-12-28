#!/usr/bin/env python3
"""Independent API, address and control tests for the x86 instruction reports.

Only the test fixture has an extra plugin to count dispatched instructions.
No dynamic instruction count is inferred from translations or wall time.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shlex
import shutil
import subprocess as sp
import tempfile

from check import FIXTURES, run, system_command
from crypto_bench import family

HASHES = {"md5": "md5", "sha1": "sha1", "sha224": "sha2-32", "sha256": "sha2-32",
          "sha384": "sha2-64", "sha512": "sha2-64"}


def matches():
    rows = [json.loads(line) for line in Path("log.jsonl").read_text().splitlines()]
    assert rows[-1]["event"] == "plugin_exit" and not rows[-1]["crypto_limit_reached"]
    assert not rows[-1]["crypto_site_overflow"] and not rows[-1].get("crypto_path_overflow")
    return [r for r in rows if r["event"] == "crypto_match"]


def profile(args, cmd, data=None, count=False):
    wrapper = ["qemu-x86_64", "-cpu", args.cpu]
    if args.split and cmd[0] == "./compiler":
        wrapper.append("-one-insn-per-tb")
    if count:
        Path("dispatch.count").unlink(missing_ok=True)
        wrapper += ["-plugin", "./dispatch.so"]
    result = sp.run([*wrapper, "-plugin", args.plugin + ",peb_walk=0", *cmd], input=data,
                    capture_output=True, timeout=60, check=True, env={**os.environ, "LC_ALL": "C"})
    instructions = int(Path("dispatch.count").read_text()) if count else 0
    return matches(), instructions, result.stdout


def library_test(args):
    flags = shlex.split(run("pkg-config", "--cflags", "--libs", "libmd", "gnutls"))
    print("libmd, GnuTLS", *run("pkg-config", "--modversion", "libmd", "gnutls").split())
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", FIXTURES / "held-out.c", "-o", "held-out", *flags)
    tp = fp = fn = ok = 0
    for name, expected in HASHES.items():
        for prefix in ("md", "tls"):
            for size in (96, 12320):
                case = prefix + "-" + name
                rows, _, output = profile(args, ["./held-out", case, str(size)])
                native = hashlib.new(name, bytes((i*29+17) % 256 for i in range(size))).hexdigest()
                assert output.decode().strip() == native, (case, output)
                seen = {family(r) for r in rows}
                tp += expected in seen
                fn += expected not in seen
                fp += len(seen - {expected})
                ok += seen == {expected}
                if seen != {expected}:
                    print(f"  {case:15} {size:6}  expected {expected}, found {sorted(seen)}")
    f1 = (2*tp)/(2*tp+fp+fn)
    print(f"New API cases: {ok}/24 family sets, TP {tp}, FP {fp}, FN {fn}, F1 {f1:.4f}")
    return f1


def controls(args):
    flags = shlex.split(run("pkg-config", "--cflags", "glib-2.0"))
    if os.getenv("QEMU_PLUGIN_INCLUDE_DIR"):
        flags.append("-I" + os.environ["QEMU_PLUGIN_INCLUDE_DIR"])
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        FIXTURES / "dispatch.c", "-o", "dispatch.so", *flags)
    data = random.Random(603).randbytes(96 << 10)
    text = b"\n".join(data[i:i+48].hex().encode() for i in range(0, len(data), 48)) + b"\n"
    cases = [("gzip", ["-nc"], data), ("bzip2", ["-c"], data), ("xz", ["-0c"], data),
             ("sort", [], text), ("tr", ["0-9", "a-j"], text), ("sed", ["s/ab/++/g"], text),
             ("wc", ["-lc"], text), ("uniq", ["-c"], text), ("base64", [], data), ("cat", [], data)]
    total = hits = 0
    for exe, opts, payload in cases:
        path = shutil.which(exe)
        if not path:
            raise RuntimeError(f"missing control executable: {exe}")
        cmd = [path, *opts]
        rows, n, output = profile(args, cmd, payload, True)
        native = sp.check_output(cmd, input=payload, env={**os.environ, "LC_ALL": "C"}, timeout=30)
        assert output == native and n > 0
        total += n
        hits += len(rows)
        print(f"  {exe:10} {n:12d} dispatched, {len(rows):3d} sites", dict(Counter(family(r) for r in rows)))
    print(f"Controls: {len(cases)} programs, {hits} unique findings across {total} guest instructions,"
          f" {hits * 1e6 / total:.6f} findings per million")
    return hits


def disassembly(image):
    asm = run("objdump", "-d", "-Mintel", "--no-show-raw-insn", image)
    return {int(addr, 16): code.strip() for addr, code in re.findall(r"^\s*([0-9a-f]+):\s+(.+)$", asm, re.M)}


def verify_motif(label, rows, insns, lo, hi, bias=0):
    # The independent disassembler supplies the final rotate (or the final
    # OR of the shift pair used by an unoptimized compiler) inside motif().
    codes = {addr: code for addr, code in insns.items() if lo <= addr < hi}
    rotations = [addr for addr, code in codes.items() if
                 re.search(r"^rol\s+.+,0x7$|^ror[x]?\s+.+,0x19$", code)]
    if not rotations:
        rotations = [addr for addr, code in codes.items() if re.match(r"^or\s", code)][-1:]
    assert len(rotations) == 1, (label, codes)
    expected = rotations[0] + bias
    good = [r for r in rows if r["crypto"]["rule_id"] == "CHACHA.QR32" and int(r["rip"], 16) == expected]
    unexpected = [r for r in rows if r not in good]
    if unexpected:
        print("  Additional sites:", [(x["rip"], x["crypto"]["rule_id"]) for x in unexpected])
    print(f"  {label:22} {'hit' if good else 'miss':>5}  expected {expected:#x}  extra {len(unexpected)}")
    for h in good:
        evidence = h["crypto"]["evidence"]
        assert all(int(x["rip"], 16) - bias in codes for x in evidence)
        assert [x["rol"] for x in evidence if "rol" in x] == [16, 12, 8, 7]
    return int(len(good) == 1), len(unexpected)


def elf_test(args):
    results = []
    for compiler in ("gcc", "clang"):
        print(run(compiler, "--version").splitlines()[0])
        for opt in ("0", "1", "2", "3", "s"):
            run(compiler, "-O"+opt, "-Wall", "-Wextra", "-Werror", "-no-pie", "-fno-pie",
                FIXTURES / "compiler.c", "-o", "compiler")
            rows, _, _ = profile(args, ["./compiler"])
            addr, size = re.search(r"^(\w+) (\w+) T motif$", run("nm", "-S", "compiler"), re.M).groups()
            start = int(addr, 16)
            results.append(verify_motif(f"{compiler} -O{opt}", rows, disassembly("compiler"),
                                        start, start + int(size, 16)))
    return results


def pe_test(args, exe, label):
    # Consume only our own freestanding compiler fixture. Execute the exact
    # section bytes in the pre-existing x64 test ROM, with the synthetic PEB.
    names = {name: int(addr, 16) for name, addr in re.findall(
        r"^\s*\w+:\w+\s+(motif|ordinary|anchor_entry)\s+([0-9a-fA-F]+)\b",
        exe.with_suffix(".map").read_text(encoding="utf-8", errors="replace"), re.M)}
    assert len(names) == 3, names
    section = run("objdump", "-h", exe)
    base = int(re.search(r"\.text\s+\w+\s+([0-9a-fA-F]+)", section)[1], 16)
    run("objcopy", "-O", "binary", "-j", ".text", exe, "compiler.text")
    size = Path("compiler.text").stat().st_size
    assert 0 < size <= 4096 and all(base <= v < base + size for v in names.values())
    run("as", "--64", "--defsym", "LONG_MODE=1", "--defsym", "COMPILER_FIXTURE=1",
        "--defsym", f"ENTRY_OFF={names['anchor_entry']-base}", "-o", "rom.o", FIXTURES / "context.s")
    run("ld", "-m", "elf_x86_64", "--build-id=none", "-Ttext", "0xf0000", "-o", "rom", "rom.o")
    run("objcopy", "-O", "binary", "-j", ".text", "rom", "fixture.bin")
    cmd = system_command("system-x86_64", args.plugin + ",guest_bits=64,crypto_module=host.exe")
    if args.split:
        cmd[cmd.index("tcg")] = "tcg,one-insn-per-tb=on"
    run(*cmd, expected=1)
    rows = matches()
    assert all(r["module"] == "host.exe" and int(r["rva"], 16) == int(r["rip"], 16) - 0x50000 for r in rows)
    start = names["motif"]
    end = min([n for n in names.values() if n > start] + [base+size])
    return verify_motif(label, rows, disassembly(exe), start, end, 0x51000 - base)


def pe_matrix(args):
    results = []
    if args.msvc:
        for opt in ("Od", "O1", "O2", "Ox"):
            results.append(pe_test(args, args.msvc / ("compiler-"+opt+".exe"), "MSVC /"+opt))
    if args.clang_cl:
        print(run("clang-cl", "--version").splitlines()[0])
        shutil.copyfile(FIXTURES / "compiler.c", "compiler.c")
        for opt in ("Od", "O1", "O2"):
            run("clang-cl", "/nologo", "/"+opt, "/GS-", "/Zl", "/c", "compiler.c", "/Focl.obj")
            run("lld-link", "/nodefaultlib", "/fixed", "/subsystem:console", "/machine:x64",
                "/entry:anchor_entry", "/map:cl.map", "/out:cl.exe", "cl.obj")
            results.append(pe_test(args, Path("cl.exe"), "clang-cl /"+opt))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugin", type=Path)
    parser.add_argument("--cpu", default="max")
    parser.add_argument("--libraries", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--elf", action="store_true")
    parser.add_argument("--clang-cl", action="store_true")
    parser.add_argument("--msvc", type=Path, help="directory produced by the Windows build of compiler.c")
    spills = parser.add_mutually_exclusive_group()
    spills.add_argument("--spills", action="store_true", help="force stack tracking instead of automatic selection")
    spills.add_argument("--no-spills", action="store_true", help="disable tracking of stack slots")
    parser.add_argument("--cross-tb", action="store_true", help="also scan verified executed paths")
    parser.add_argument("--split", action="store_true", help="force one instruction per TB for compiler fixtures")
    parser.add_argument("--check", action="store_true", help="gate the labelled tests and exact addresses")
    args = parser.parse_args()
    if not __debug__ or not any((args.controls, args.elf, args.libraries, args.msvc, args.clang_cl)):
        parser.error("select at least one test suite and enable Python assertions")
    args.plugin = str(args.plugin.resolve(strict=True)) + ",out=log.jsonl,crypto=1"
    if args.split and not any((args.elf, args.msvc, args.clang_cl)):
        parser.error("--split requires compiler fixtures")
    if args.cross_tb:
        args.plugin += ",crypto_cross_tb=1"
    if args.spills:
        args.plugin += ",crypto_spills=1"
    elif args.no_spills:
        args.plugin += ",crypto_spills=0"
    if args.msvc:
        args.msvc = args.msvc.resolve(strict=True)
    original = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="anchor-validation-") as work:
        try:
            os.chdir(work)
            score = library_test(args) if args.libraries else 1
            hits = controls(args) if args.controls else 0
            results = (elf_test(args) if args.elf else []) + pe_matrix(args)
            correct, extra = sum(x for x, _ in results), sum(y for _, y in results)
            if results:
                print(f"Exact final PC: {correct}/{len(results)}, additional findings: {extra}")
            if args.check and (hits or score < 0.90 or extra or correct != len(results)):
                raise SystemExit("validation threshold failed")
        finally:
            os.chdir(original)


if __name__ == "__main__":
    main()
