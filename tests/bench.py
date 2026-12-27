#!/usr/bin/env python3
"""Compare Linux QEMU user-mode runs, checking that the measured work actually happened."""

import argparse
import json
import os
from pathlib import Path
from statistics import median
import subprocess as sp
import tempfile
import time

from check import LOG, MARK, assemble


def cases():
    assemble("loop", 64)
    long_pc = assemble("hot", 64, define="LONG_RUN")
    Path("hot").rename("long")
    pc = assemble("hot", 64)
    for location in ("first", "last"):
        assemble("throughput", 64, define="CHANGE_" + location.upper())
        Path("throughput").rename(location)
    assemble("throughput", 64)
    assemble("dense", 64)
    point = f"va={pc},regs=0"
    sample = f"{point},once=0,every=10000"
    watch = f"{point},watch=rdi,watchlen=16"
    dump = f"{MARK},regs=0,once=0,dumpva=rdi,dumplen=0x1000000"
    # Expected counts are per anchor. A million iterations end mid-stride.
    yield "short launch", "va=0x40,regs=0", 0, 0, "loop"
    yield "exhausted", f"va={long_pc},regs=0", 1, 1, "long"
    yield "finished history", f"va={long_pc},regs=0,history=32,history_after=32", 1, 1, "long"
    yield "shared stride", sample, 101, 1000003
    yield "per-vCPU stride", sample + ",every_per_vcpu=1", 101, 1000003
    yield "limited stride", sample + ",count=100", 100, 990001
    yield "condition", point + ",cond=eax==513&&al==1&&ah==2&&ax==0", 0, 1000003
    yield "unchanged", point + ",once=0,onchange=al", 1, 1000003
    yield "10k register sets", f"va={pc},count=10000", 10000, 10000
    yield "10k writes", f"{point},watch=rdi+64,watchlen=4,watch_count=10000", 1, 1
    yield "watch miss", watch, 1, 1
    yield "16 watch misses", ",anchor=new,".join([watch] * 16), 1, 1
    spread = [f"{point},watch=rdi{page * 4096:+},watchlen=16,watch_shadow=0"
              for page in range(-16, 17) if page]
    yield "32 disjoint watches", ",anchor=new,".join(spread), 1, 1
    yield "4 x 4 MiB delta", f"{MARK},regs=0,once=0,dumpva=rdi,dumplen=0x400000,diff=pages", 4, 4, "dense"
    yield "8 x 16 MiB", dump, 8, 8, "throughput"
    analyzed = dump + ",sha256=1,entropy=1"
    yield "with SHA + entropy", analyzed, 8, 8, "throughput"
    yield "first byte changes", analyzed + ",diff=pages", 8, 8, "first"
    yield "last byte changes", analyzed + ",diff=pages", 8, 8, "last"


def measure(plugin, opts, hits, candidates, guest="hot"):
    with tempfile.TemporaryDirectory(dir=".") as dst:
        arg = f"{plugin},out={LOG},dumpdir={dst},peb_walk=0,{opts}"
        start = time.monotonic_ns()
        with sp.Popen(["qemu-x86_64", "-plugin", arg, "./" + guest]) as proc:
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
        elapsed = (time.monotonic_ns() - start) / 1e6
        if proc.returncode:
            raise RuntimeError(f"QEMU exited with {proc.returncode}")
        n_hits = n_tails = n_writes = 0
        digests = set()
        with LOG.open() as stream:
            for line in stream:
                event = json.loads(line)
                if event["event"] == "history_after":
                    n_tails += 1
                    assert event["complete"] and len(event["history_after"]) == 32
                elif event["event"] == "memory_access":
                    n_writes += 1
                elif event["event"] == "anchor_hit":
                    n_hits += 1
                    if guest == "dense" and n_hits > 1:
                        assert event["modified_bytes"] == event["modified_ranges_count"] == 1 << 20
                        assert event["changed_pages"] == 1024 and event["modified_ranges_truncated"]
                    if "sha256=1" in opts:
                        digests.add(event["sha256"])
                        assert "entropy" in event
                    if guest in ("first", "last") and n_hits > 1:
                        off = 0 if guest == "first" else (16 << 20) - 1
                        assert event["modified_ranges"] == [{"off": off, "len": 1}]
                        assert event["changed_pages"] == 1 and event["dumped_len"] == 4096
        assert event["event"] == "plugin_exit"
        stats = event["anchors"]
        assert len(stats) == opts.count("anchor=new") + 1 and n_hits == len(stats) * hits
        assert n_tails == int("history_after=" in opts)
        assert n_writes == (10000 if "watch_count=" in opts else 0)
        for row in stats:
            assert (row["hits"], row["candidates"]) == (hits, candidates), row
            if guest == "dense":
                assert row["stored"] == 4 and row["bytes_stored"] == 16 << 20
            if guest == "throughput":
                assert row["stored"] == 1 and row["duplicates"] == 7
                assert row["bytes_read"] == 8 * (16 << 20) and row["bytes_stored"] == 16 << 20
                assert len(digests) == int("sha256=1" in opts)
            if guest in ("first", "last"):
                assert row["stored"] == len(digests) == 8
                assert row["bytes_stored"] == (16 << 20) + 7 * 4096
            if "every=" in opts:
                assert row["eligible"] == candidates and row["sampled_out"] == candidates - hits
        return elapsed, 1000 * (usage.ru_utime + usage.ru_stime), usage.ru_maxrss / 1024


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugins", nargs="+", type=Path, help="one or more builds of libanchor.so")
    parser.add_argument("-n", type=int, default=5, help="measured runs per case and build")
    args = parser.parse_args()
    if args.n < 1 or not __debug__:
        parser.error("use a positive run count and enable Python assertions")
    plugins = [p.resolve(strict=True) for p in args.plugins]
    for i, p in enumerate(plugins):
        print(f"[{i}] {p}")
    print(f"Medians of {args.n} complete runs, including startup and writer shutdown")
    print(f"{'case':20} build   wall ms    CPU ms   RSS MiB")
    original = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="anchor-perf-") as work:
        try:
            os.chdir(work)
            for name, *case in cases():
                results = [[] for _ in plugins]
                for rep in range(args.n + 1):
                    for step in range(len(plugins)):
                        i = (step + rep) % len(plugins)
                        sample = measure(plugins[i], *case)
                        if rep:  # warm up each build
                            results[i].append(sample)
                for i, samples in enumerate(results):
                    wall, cpu, rss = map(median, zip(*samples))
                    print(f"{name:20} [{i}]  {wall:9.2f} {cpu:9.2f} {rss:9.1f}", flush=True)
        finally:
            os.chdir(original)


if __name__ == "__main__":
    main()
