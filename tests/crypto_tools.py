#!/usr/bin/env python3
"""Independent end-to-end checks on ordinary x86-64 utilities, using synthetic stdin."""
import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
from statistics import median
import subprocess as sp
import tempfile
import time

from crypto_bench import family

# Do not link the library harness into these programs. Use their installed
# dispatch logic and compare the entire stdout with an uninstrumented run.
DIGESTS = {
    "md5sum": "md5", "sha1sum": "sha1", "sha224sum": "sha2-32",
    "sha256sum": "sha2-32", "sha384sum": "sha2-64", "sha512sum": "sha2-64",
    "b2sum": "blake64",
}
CONTROLS = [
    "gzip -cn", "bzip2 -c", "xz -c -T1", "zstd -cq -T1", "brotli -c", "lz4 -cq",
    "cksum", "basenc --base32", "tr a-z A-Z", "wc", "sort", "uniq -c", "rev", "fold -w 20",
    "cut -f 1", "od -A n -t x1", "xxd", "strings", "grep -c anchor", "sed s/alpha/beta/g",
    "base64", "jq -R length", "awk '{print length()}'", "cat", "nl", "iconv -f UTF-8 -t UTF-16LE",
    "head -n 25", "tail -n 100", "paste -s", "expand -t 4", "tac", "fmt -w 72",
]


def signature(hit):
    # Shared objects move under ASLR. Preserve the page offset and every
    # instruction and path displacement relative to the reported site.
    pc = int(hit["rip"], 16)
    match = dict(hit["crypto"])
    match["evidence"] = [dict(e, rip=int(e["rip"], 16)-pc) for e in match["evidence"]]
    if "tb_path" in match:
        match["tb_path"] = [int(block, 16)-pc for block in match["tb_path"]]
    return pc % 4096, match


def measure(cmd, plugins, sample, args, work):
    """Alternate builds, comparing every run to native output and the first findings."""
    env = dict(os.environ, LC_ALL="C")
    label = shlex.join(cmd)
    log = Path(work) / "observed.jsonl"
    options = f"out={log},crypto=1,peb_walk=0"
    if args.cross_tb:
        options += ",crypto_cross_tb=1"

    def execute(prefix):
        return sp.check_output([*prefix, *cmd], input=sample, timeout=120, cwd=work, env=env)

    native = execute([])
    reference = None
    samples = [[] for _ in plugins]
    first = -1 if args.n > 1 else 0
    for rep in range(first, args.n):
        for step in range(len(plugins)):
            i = (step + rep) % len(plugins)
            log.unlink(missing_ok=True)
            prefix = ["qemu-x86_64", "-cpu", args.cpu, "-plugin", f"{plugins[i]},{options}"]
            start = time.perf_counter_ns()
            observed = execute(prefix)
            elapsed = (time.perf_counter_ns() - start) / 1e6
            if native != observed:
                raise RuntimeError(f"Different stdout for {label} on {plugins[i]}")
            events = [json.loads(line) for line in log.read_text().splitlines()]
            if not events:
                raise RuntimeError(f"No events for {label} on {plugins[i]}")
            stats = events[-1]
            if stats["event"] != "plugin_exit" or any(stats.get(key) for key in
                    ("crypto_limit_reached", "crypto_site_overflow", "crypto_path_overflow",
                     "crypto_path_undecoded")):
                raise RuntimeError(f"Incomplete run for {label} on {plugins[i]}")
            hits = [e for e in events if e["event"] == "crypto_match"]
            findings = [signature(h) for h in hits]
            if reference is not None and findings != reference:
                raise RuntimeError(f"Different findings for {label} on {plugins[i]}")
            reference = findings
            if rep >= 0:
                samples[i].append((elapsed, stats.get("crypto_path_scans", 0),
                                   stats.get("crypto_path_cache_peak", 0)))
    return {family(x) for x in hits}, samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugin", type=Path)
    parser.add_argument("--cpu", default="max")
    parser.add_argument("--cross-tb", action="store_true", help="follow executed paths across blocks")
    parser.add_argument("--check", action="store_true", help="fail on missing utilities or wrong families")
    parser.add_argument("--only", nargs="+", help="select utilities by executable name")
    parser.add_argument("--compare", type=Path, help="run this baseline with the same options and verify findings")
    parser.add_argument("-n", type=int, default=1, help="timed repetitions per build after one warm-up if n > 1")
    args = parser.parse_args()
    if args.n < 1:
        parser.error("-n must be positive")
    commands = {shlex.split(label)[0]: label for label in [*DIGESTS, *CONTROLS]}
    selected = list(dict.fromkeys(args.only or commands))
    unknown = set(selected) - commands.keys()
    if unknown:
        parser.error("unknown utilities: " + ", ".join(sorted(unknown)))
    plugins = [p.resolve(strict=True) for p in (args.compare, args.plugin) if p]
    bench = args.n > 1 or args.compare is not None
    if bench:
        print(f"Median of {args.n} whole-process runs in ms, {int(args.n > 1)} warm-up per build.")
        for i, plugin in enumerate(plugins):
            print(f"[{i}] {plugin}")
    sample = b"".join(f"{i:06}\tanchor\talpha beta gamma {i % 29}\n".encode() for i in range(4096))
    with tempfile.TemporaryDirectory(prefix="anchor-utils-") as work:
        passed = controls = positives = clean = 0
        for name in selected:
            label = commands[name]
            cmd = shlex.split(label)
            path = shutil.which(cmd[0])
            if not path:
                print("Missing:", label)
                continue
            with open(path, "rb") as binary:
                if binary.read(5) != b"\x7fELF\x02":
                    print("Not ELF64:", label)
                    continue
            cmd[0] = path
            found, samples = measure(cmd, plugins, sample, args, work)
            if label in DIGESTS:
                positives += 1
                passed += found == {DIGESTS[label]}
            else:
                controls += 1
                clean += not found
            print(f"{label:30s} {', '.join(sorted(found)) or '-'}", flush=True)
            if bench:
                for i, runs in enumerate(samples):
                    wall, scans, peak = map(median, zip(*runs))
                    detail = f"  {scans:g} scans  {peak/1024:.1f} KiB path cache" if args.cross_tb else ""
                    print(f"  [{i}] {wall:.2f} ms{detail}", flush=True)
        missing = len(selected)-positives-controls
        print(f"Correct families {passed}/{positives}. Clean controls {clean}/{controls}. Missing {missing}.")
        if args.check and (missing or passed != positives or clean != controls):
            raise SystemExit(1)


if __name__ == "__main__":
    main()
