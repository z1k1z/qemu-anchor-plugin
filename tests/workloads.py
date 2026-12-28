#!/usr/bin/env python3
"""Compare SQLite under QEMU to native execution and QEMU's own dispatch log."""
import argparse
from collections import Counter
from multiprocessing import get_context
import os
from pathlib import Path
import re
import shutil
from statistics import median
import subprocess as sp
import tempfile

from crypto_bench import timed


def query(size):
    return f"""PRAGMA temp_store=MEMORY;
        CREATE TEMP TABLE t(k INTEGER, v INTEGER);
        WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<{size})
        INSERT INTO t SELECT i%47,(i*7919)%65537 FROM n;
        CREATE INDEX ix ON t(k, v);
        SELECT k,count(*),sum(v),min(v),max(v) FROM t
          WHERE v%7!=2 GROUP BY k ORDER BY sum(v) DESC,k;"""


def compare_trace(blocks, edges):
    """Check all PC and directed pair counts, independent of symbol names/ASLR."""
    hits, transitions = Counter(), Counter()
    trace = re.compile(rb"^Trace (\d+): .*?\[[0-9a-fA-F]+/([0-9a-fA-F]+)/")
    previous = {}
    with open("qemu.log", "rb") as stream:
        for line in stream:
            if not line.startswith(b"Trace "):
                continue
            match = trace.search(line)
            if not match:
                raise ValueError(f"Unknown QEMU trace format: {line[:128]!r}")
            cpu, pc = match[1], int(match[2], 16)
            hits[pc] += 1
            if cpu in previous:
                transitions[previous[cpu], pc] += 1
            previous[cpu] = pc
    ids = {b["id"]: int(b["pc"], 16) for b in blocks}
    observed = Counter({ids[b["id"]]: b["visits"] for b in blocks})
    graph = Counter({(ids[e["src"]], ids[e["dst"]]): e["visits"] for e in edges})
    assert len(observed) == len(blocks) and len(graph) == len(edges)
    for expected, actual in ((hits, observed), (transitions, graph)):
        assert expected and actual == expected, (sum(expected.values()), sum(actual.values()),
                                                (expected-actual).most_common(3), (actual-expected).most_common(3))
    return sum(hits.values())


def prng_check(plugin, sql, repeats, save, runner):
    """Use a fixed SQLite build and compare per-instruction visit deltas.

    No random bytes leave the database. The SQL result is just a length.
    Address selection is derived from the first ordinary translated run.
    """
    base = f"{plugin},out=events.jsonl,peb_walk=0,crypto=1"
    cpu = ["qemu-x86_64", "-cpu", "max"]
    control = "SELECT length(zeroblob(65536));"
    _, normal = timed([*cpu, "-plugin", base, *sql, control], runner=runner)
    hits = [h for h in normal if h["event"] == "crypto_match" and h["crypto"]["rule_id"] == "CHACHA.QR32"]
    assert hits, "This optional test requires a SQLite build with a recognizable ChaCha PRNG"
    sites = {int(h["rip"], 16) for h in hits}
    addresses = [int(x["rip"], 16) for h in hits for x in h["crypto"]["evidence"]]
    lo, hi = min(addresses) & ~4095, max(addresses) | 4095
    opts = (f"{base},crypto_cross_tb=1,crypto_from={lo},crypto_to={hi},"
            f"exec_map=1,map_edges=1,map_from={lo},map_to={hi}")
    print(f"[{plugin}] {len(sites)} ChaCha sites, {lo:#x}..{hi:#x}, one instruction per TB")
    counts = []
    for label, statement in (("zeroblob", control), ("randomblob-4k", "SELECT length(randomblob(4096));"),
                             ("randomblob-64k", "SELECT length(randomblob(65536));")):
        expected = sp.check_output([*sql, statement], timeout=30)
        samples = []
        for rep in range(repeats+1):
            cost, rows = timed([*cpu, "-one-insn-per-tb", "-plugin", opts, *sql, statement], runner=runner)
            assert Path("guest.out").read_bytes() == expected
            split = [h for h in rows if h["event"] == "crypto_match" and h["crypto"]["rule_id"] == "CHACHA.QR32"]
            assert {int(h["rip"], 16) for h in split} == sites and len(split) == len(sites)
            assert all(h["crypto"]["tb_path"][-1] == h["rip"] for h in split)
            blocks = {int(b["pc"], 16): b["visits"] for b in rows if b["event"] == "exec_block"}
            assert not rows[-1]["map_missed"] and not rows[-1]["map_edges_missed"]
            values = tuple(blocks[pc] for pc in sorted(sites))
            if rep:
                assert prior == values
                samples.append(cost)
            prior = values
        counts.append(values)
        wall, cpu_ms, rss = map(median, zip(*samples))
        print(f"  {label}: {min(values)}..{max(values)} visits per site, "
              f"{rows[-1]['crypto_path_scans']} scans, {repeats} medians: "
              f"{wall:.1f} ms, CPU {cpu_ms:.1f} ms, RSS {rss:.1f} MiB", flush=True)
        if save:
            shutil.copyfile("events.jsonl", save / (label + ".jsonl"))
    for zero, small, large in zip(*counts):
        assert small > zero and large - zero == 16 * (small - zero), (zero, small, large)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugins", nargs="+", type=Path)
    parser.add_argument("-n", type=int, default=3)
    parser.add_argument("--rows", type=int, default=20000)
    parser.add_argument("--options", default="", help="additional plugin options, comma separated")
    parser.add_argument("--no-trace", action="store_true", help="skip the independent, smaller -d exec,nochain run")
    parser.add_argument("--prng-only", action="store_true", help="check a recognizable SQLite ChaCha PRNG in single-step mode")
    parser.add_argument("--save-prng", type=Path, help="retain the three single-step logs in a new directory")
    args = parser.parse_args()
    if args.n < 1 or args.rows < 1 or not __debug__:
        parser.error("use positive run counts and rows with assertions enabled")
    plugins = [p.resolve(strict=True) for p in args.plugins]
    if args.save_prng:
        if len(plugins) != 1 or not args.prng_only:
            parser.error("--save-prng requires --prng-only and a single plugin")
        args.save_prng = args.save_prng.resolve()
        args.save_prng.mkdir(mode=0o700, parents=True)
    if args.prng_only and args.options:
        parser.error("--prng-only fixes the instrumentation settings")
    sqlite = shutil.which("sqlite3")
    if not sqlite:
        parser.error("sqlite3 is required")
    print("SQLite", sp.check_output([sqlite, "--version"], text=True).split()[0])
    original = Path.cwd()
    # On Linux ru_maxrss can include the launcher's resident set at exec.
    # Parse the large traces here, but start QEMU from one small, fresh
    # interpreter. Its startup and interprocess communication are untimed.
    with tempfile.TemporaryDirectory(prefix="anchor-sqlite-") as work, \
            get_context("spawn").Pool(1, initializer=os.chdir, initargs=(work,)) as runner:
        try:
            os.chdir(work)
            sql = [sqlite, "-batch", "-init", "/dev/null", ":memory:"]
            if args.prng_only:
                for plugin in plugins:
                    prng_check(plugin, sql, args.n, args.save_prng, runner)
                return
            for oracle in ([True, False] if not args.no_trace else [False]):
                guest = [*sql, query(8 if oracle else args.rows)]
                expected = sp.check_output(guest, timeout=30)
                samples = [[] for _ in plugins]
                for rep in range(1 if oracle else args.n+1):
                    for j in range(len(plugins)):
                        i = (rep+j) % len(plugins)
                        opts = (f"{plugins[i]},out=events.jsonl,peb_walk=0,crypto=1,exec_map=1,"
                                "map_edges=1,map_limit=65536,map_edge_limit=262144")
                        if args.options:
                            opts += "," + args.options
                        cmd = ["qemu-x86_64", "-cpu", "max", "-plugin", opts]
                        if oracle:
                            cmd.extend(["-d", "exec,nochain", "-D", "qemu.log"])
                        cost, rows = timed(cmd+guest, runner=runner)
                        assert Path("guest.out").read_bytes() == expected
                        blocks = [r for r in rows if r["event"] == "exec_block"]
                        edges = [r for r in rows if r["event"] == "exec_edge"]
                        stats = rows[-1]
                        entries = sum(b["visits"] for b in blocks)
                        assert entries > 0 and sum(e["visits"] for e in edges) == entries-1
                        assert not stats["map_missed"] and not stats["map_edges_missed"]
                        if oracle:
                            count = compare_trace(blocks, edges)
                            print(f"[{i}] QEMU trace agrees on all {count} visits and {count-1} transitions")
                        elif rep:
                            samples[i].append(cost)
                        if not oracle and rep == args.n:
                            wall, cpu, rss = map(median, zip(*samples[i]))
                            print(f"[{i}] {plugins[i]}, {args.rows} rows, native output OK, "
                                  f"{len(blocks)} blocks, {len(edges)} edges, {stats['crypto_matches']} matches, "
                                  f"{args.n} medians: {wall:.1f} ms, CPU {cpu:.1f} ms, RSS {rss:.1f} MiB", flush=True)
        finally:
            os.chdir(original)


if __name__ == "__main__":
    main()
