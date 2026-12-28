#!/usr/bin/env python3
"""Test labelled x86 library calls and measure profiling under QEMU user and system."""

import argparse
import json
import os
from pathlib import Path
import shlex
import statistics
import subprocess as sp
import tempfile
import time

from check import FIXTURES, assemble, run, system_command

PACKAGES = "libcrypto libsodium nettle libgcrypt libb2 libblake3 libxxhash zlib libzstd".split()
# Labels are determined by the guest API call, independently of the plugin.
# Indistinguishable variants are evaluated at the primitive-family level.
CASES = {
    "chacha": "sodium-chacha20 nettle-chacha20 openssl-chacha20 gcrypt-chacha20",
    "salsa": "sodium-salsa20 nettle-salsa20 gcrypt-salsa20",
    "aes": "nettle-aes openssl-aes gcrypt-aes",
    "aes+ghash": "openssl-aes-gcm",
    "md5": "nettle-md5 openssl-md5 gcrypt-md5",
    "sha1": "nettle-sha1 openssl-sha1 gcrypt-sha1",
    "sha2-32": "sodium-sha256 nettle-sha256 openssl-sha256 gcrypt-sha256 openssl-sha224 openssl-hmac-sha256",
    "sha2-64": "sodium-sha512 nettle-sha512 openssl-sha512 gcrypt-sha512 openssl-sha384 openssl-hmac-sha512",
    "keccak": "nettle-sha3 openssl-sha3-256 gcrypt-sha3-256 openssl-shake256",
    "blake32": "openssl-blake2s256 gcrypt-blake2s_256 libb2-blake2s libblake3",
    "blake64": "sodium-blake2b openssl-blake2b512 gcrypt-blake2b_512 libb2-blake2b",
    "sm3": "openssl-sm3 gcrypt-sm3",
    "sm4": "openssl-sm4 gcrypt-sm4",
    "poly1305": "sodium-poly1305 openssl-poly1305 gcrypt-poly1305",
    "chacha+poly1305": "sodium-chacha-poly openssl-chacha-poly",
    "control": "empty xxh64 xxh3 crc32 adler32 zlib zstd prng",
}
PREFIXES = {
    "GHASH.": "ghash", "SM4.": "sm4", "X86.VSM4": "sm4", "POLY1305.": "poly1305",
    "AES.": "aes", "CHACHA.": "chacha", "SALSA.": "salsa", "X86.AES": "aes", "X86.VAES": "aes",
    "X86.SHA1": "sha1", "SHA1.": "sha1", "MD5.": "md5",
    "X86.SHA256": "sha2-32", "X86.VSHA512": "sha2-64", "SHA2.32.": "sha2-32",
    "SHA2.64.": "sha2-64", "KECCAK.": "keccak", "BLAKE.G32": "blake32",
    "BLAKE.G64": "blake64", "X86.VSM3": "sm3", "SM3.": "sm3"
}
PERF_CASES = ("empty", "xxh64", "crc32", "zstd", "openssl-chacha20", "nettle-aes",
              "openssl-sha256", "nettle-sha512", "openssl-sha3-256", "sodium-blake2b", "libblake3")


def build_guest(openssl_major):
    flags = shlex.split(run("pkg-config", "--cflags", "--libs", *PACKAGES))
    if openssl_major:
        flags[flags.index("-lcrypto")] = "-l:libcrypto.so." + openssl_major
    run(os.getenv("CC", "cc"), "-O2", "-Wall", "-Wextra", FIXTURES / "crypto-libs.c",
        "-o", "guest", *flags)
    versions = run("pkg-config", "--modversion", *PACKAGES).splitlines()
    versions[0] = run("./guest", "--openssl-version").strip()
    if openssl_major:
        assert versions[0].startswith("OpenSSL " + openssl_major + "."), versions[0]
    print("  ".join(f"{p} {v}" for p, v in zip(PACKAGES, versions)))
    print(run("qemu-x86_64", "--version").splitlines()[0])


def family(row):
    rule = row["crypto"]["rule_id"]
    return next((v for k, v in PREFIXES.items() if rule.startswith(k)), rule)


def time_guest(cmd, expected):
    with open("guest.out", "wb") as out:
        start = time.perf_counter_ns()
        with sp.Popen(cmd, stdout=out) as proc:
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
        elapsed = (time.perf_counter_ns() - start) / 1e6
    if proc.returncode != expected:
        raise RuntimeError(f"{shlex.join(cmd)} exited with {proc.returncode}")
    return elapsed, 1000 * (usage.ru_utime + usage.ru_stime), usage.ru_maxrss / 1024


def timed(cmd, expected=0, runner=None):
    cost = runner.apply(time_guest, (cmd, expected)) if runner else time_guest(cmd, expected)
    with open("events.jsonl") as stream:
        rows = [json.loads(line) for line in stream]
    if rows[-1]["event"] != "plugin_exit" or any(rows[-1].get(field) for field in
            ("crypto_limit_reached", "crypto_site_overflow", "crypto_path_overflow")):
        raise RuntimeError(f"Truncated test: {shlex.join(cmd)}")
    return cost, rows


def measure(plugin, cpu, name, size, repetitions, enabled):
    args = f"{plugin},out=events.jsonl,peb_walk=0,va=1,regs=0"
    if enabled:
        args += ",crypto=1"
        if enabled == "compact":
            args += ",crypto_compact=1"
    cmd = ["qemu-x86_64", "-cpu", cpu, "-plugin", args, "./guest", name, str(size), str(repetitions)]
    cost, rows = timed(cmd)
    matches = [r for r in rows if r["event"] == "crypto_match"]
    assert bool(rows[0].get("crypto")) == bool(enabled)
    assert len(matches) == rows[-1].get("crypto_matches", 0)
    # Retain the original, pessimistic ISA-level metric. A separately
    # tagged instruction-only event is still an observed exact opcode.
    return cost, Path("guest.out").read_bytes(), matches


def check_accuracy(plugin, cpu, sizes, compact):
    tp = fp = fn = controls = clean = 0
    candidate_tp = candidate_fp = candidate_fn = 0
    print(f"CPU model {cpu}. Bytes per call: {sizes}. Compact: {compact}.")
    for expected, cases in CASES.items():
        correct = total = 0
        for name in cases.split():
            for n in sizes:
                _, output, matches = measure(plugin, cpu, name, n, 1, "compact" if compact else True)
                found = {family(r) for r in matches}
                candidates = {family(r) for r in matches if not r["crypto"].get("instruction_only")}
                assert output == sp.check_output(["./guest", name, str(n), "1"], timeout=15), name
                wanted = set() if expected == "control" else set(expected.split("+"))
                candidate_tp += len(wanted & candidates)
                candidate_fp += len(candidates - wanted)
                candidate_fn += len(wanted - candidates)
                tp += len(wanted & found)
                fp += len(found - wanted)
                fn += len(wanted - found)
                if not wanted:
                    controls += 1
                    clean += not found
                if found != wanted:
                    print(f"  {name} {n}: expected {expected}, detected {sorted(found)}")
                correct += found == wanted
                total += 1
        print(f"  {expected:10s} {correct}/{total}", flush=True)
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = 2 * tp / max(1, 2 * tp + fp + fn)
    print(f"TP={tp} FP={fp} FN={fn}  Clean controls {clean}/{controls}")
    print(f"Precision {precision:.2%}  Recall {recall:.2%}  F1 {f1:.2%}", flush=True)
    family_f1 = 2*candidate_tp / max(1, 2*candidate_tp+candidate_fp+candidate_fn)
    print(f"Family candidates (excluding standalone operations): TP={candidate_tp} "
          f"FP={candidate_fp} FN={candidate_fn} F1={family_f1:.2%}", flush=True)
    return min(f1, family_f1), clean == controls


def check_cost(plugin, cpu, repeats, reference, guest_loops, cases, spills, paths):
    builds = [(plugin, False, "off"), (plugin, True, "on"), (plugin, "compact", "compact")]
    if paths:
        builds.append((plugin + ",crypto_cross_tb=1", True, "cross-tb"))
    if not spills:
        builds.append((plugin + ",crypto_spills=1", True, "spills"))
    if reference:
        builds.insert(0, (reference, False, "previous"))
    print(f"Medians of {repeats} whole-process runs, 64 KiB x {guest_loops}, one warm-up per mode.")
    print("case                 mode        wall ms    CPU ms   RSS MiB")
    for name in cases:
        results = {mode: [] for _, _, mode in builds}
        reference_output = None
        for i in range(repeats+1):
            order = builds[i % len(builds):] + builds[:i % len(builds)]
            for path, enabled, mode in order:
                cost, output, _ = measure(path, cpu, name, 65536, guest_loops, enabled)
                if reference_output is None:
                    reference_output = output
                assert output == reference_output, name
                if i:
                    results[mode].append(cost)
        for mode, samples in results.items():
            wall, process, rss = map(statistics.median, zip(*samples))
            print(f"{name:20s} {mode:9s} {wall:9.2f} {process:9.2f} {rss:9.1f}", flush=True)


def system_cost(plugin, repeats, paths):
    modes = [("off", "", 0), ("on", ",crypto=1", 8),
             ("compact", ",crypto=1,crypto_compact=1", 1),
             ("exact", ",crypto=1,crypto_min=exact", 0),
             ("excluded", ",crypto=1,crypto_module=other.dll", 0),
             ("ttl-1ms", ",crypto=1,crypto_module=other.dll,crypto_filter_ttl=0.001", 0)]
    if paths:
        modes.append(("cross-tb", ",crypto=1,crypto_cross_tb=1", 8))
    print(f"Medians of {repeats} runs with one warm-up. 125000 visits to a TB with 8 motifs.")
    for bits, target in [(32, "system-i386"), (64, "system-x86_64")]:
        print(run("qemu-" + target, "--version").splitlines()[0])
        assemble("context", bits, rom=True, define="CRYPTO_HOT")
        samples = {mode: [] for mode, _, _ in modes}
        base = f"{plugin},out=events.jsonl,va=1,regs=0,guest_bits={bits}"
        for i in range(repeats+1):
            shift = i % len(modes)
            for mode, extra, count in modes[shift:] + modes[:shift]:
                cost, rows = timed(system_command(target, base+extra), expected=1)
                assert rows[-1].get("crypto_matches", 0) == len(rows[1:-1]) == count
                assert all(row["module"] == "demo.dll" and row["process"] == "host.exe" and
                           row["crypto"]["rule_id"] == "CHACHA.QR32" for row in rows[1:-1])
                if i:
                    samples[mode].append(cost)
        print("bits      mode        wall ms    CPU ms   RSS MiB")
        for mode, values in samples.items():
            wall, process, rss = map(statistics.median, zip(*values))
            print(f"{bits}        {mode:9s} {wall:9.2f} {process:9.2f} {rss:9.1f}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugin", type=Path)
    parser.add_argument("--cpu", default="max")
    parser.add_argument("--sizes", nargs="+", type=int, default=[64, 4096])
    parser.add_argument("-n", type=int, default=0, help="timed runs per mode, default accuracy only")
    parser.add_argument("--loops", type=int, default=32, help="64 KiB calls in each timed process")
    parser.add_argument("--bench-only", action="store_true")
    parser.add_argument("--system", action="store_true", help="time 32- and 64-bit system guests only")
    parser.add_argument("--openssl-major", choices=["3", "4"], help="select an installed libcrypto ABI for the guest")
    parser.add_argument("--compact", action="store_true", help="test accuracy in compact mode")
    parser.add_argument("--cross-tb", action="store_true", help="include executed cross-block instruction paths")
    parser.add_argument("--spills", action="store_true", help="include fixed stack offsets in the instruction analysis")
    parser.add_argument("--min-f1", type=float, help="fail if family F1 falls below this value or controls fire")
    parser.add_argument("--cases", nargs="+", default=PERF_CASES, help="timed cases only",
                        choices=sorted(name for names in CASES.values() for name in names.split()))
    parser.add_argument("--reference", type=Path, help="earlier plugin build for the speed test")
    args = parser.parse_args()
    if not __debug__ or args.n < 0 or args.loops < 1 or (args.bench_only and not args.n):
        parser.error("use positive benchmark counts and Python assertions")
    if any(n <= 0 or n > 65536 or n % 16 for n in args.sizes):
        parser.error("sizes must be multiples of 16 between 16 and 65536")
    if args.min_f1 is not None and (args.bench_only or args.system or not 0 <= args.min_f1 <= 1):
        parser.error("--min-f1 needs an accuracy run and a threshold from 0 to 1")
    plugin = str(args.plugin.resolve(strict=True))
    if args.spills:
        plugin += ",crypto_spills=1"
    ref = args.reference and args.reference.resolve(strict=True)
    original = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="anchor-profile-") as work:
        try:
            os.chdir(work)
            if args.system:
                system_cost(plugin, args.n or 7, args.cross_tb)
                return
            build_guest(args.openssl_major)
            if not args.bench_only:
                settings = plugin + (",crypto_cross_tb=1" if args.cross_tb else "")
                f1, clean = check_accuracy(settings, args.cpu, args.sizes, args.compact)
                if args.min_f1 is not None and (f1 < args.min_f1 or not clean):
                    raise SystemExit("Accuracy threshold failed or a negative control was labelled")
            if args.n:
                check_cost(plugin, args.cpu, args.n, ref, args.loops, args.cases, args.spills, args.cross_tb)
        finally:
            os.chdir(original)


if __name__ == "__main__":
    main()
