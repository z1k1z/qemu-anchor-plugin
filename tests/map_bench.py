#!/usr/bin/env python3
"""Measure opt-in collection on two known graphs. Timings include process startup."""
import argparse
from pathlib import Path
import os
from statistics import median
import tempfile

from check import assemble, system_command
from crypto_bench import timed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugins", nargs="+", type=Path)
    parser.add_argument("-n", type=int, default=9)
    parser.add_argument("--system", action="store_true", help="use a 64-bit full-system TCG guest")
    args = parser.parse_args()
    if args.n < 1 or not __debug__:
        parser.error("use positive run counts and enable assertions")
    plugins = [p.resolve(strict=True) for p in args.plugins]
    for i, p in enumerate(plugins):
        print(f"[{i}] {p}")
    cases = {"off": "", "profile": ",profiler=1", "heat": ",exec_map=1", "graph": ",exec_map=1,map_edges=1",
             "timed-graph": ",exec_map=1,map_edges=1,profiler=1", "saturated": ",exec_map=1,map_edges=1,map_edge_limit=1"}
    original = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="anchor-map-") as work:
        try:
            os.chdir(work)
            programs = [("context", 2000001)] if args.system else [("hot", 1000005), ("map", 1500002)]
            for program, entries in programs:
                if args.system:
                    assemble(program, 64, rom=True, define="MAP_HOT")
                else:
                    assemble(program, 64, define="LONG_RUN" if program == "map" else None)
                print(f"{program}: {entries} TB entries, medians of {args.n} processes and one warm-up per mode.")
                samples = {(name, i): [] for name in cases for i in range(len(plugins))}
                order = list(samples)
                for rep in range(args.n+1):
                    for mode, i in order:
                        opts = f"{plugins[i]},out=events.jsonl,va=1,regs=0,peb_walk=0" + cases[mode]
                        if args.system:
                            opts += ",guest_bits=64,map_from=0x51000,map_to=0x51004"
                            cost, rows = timed(system_command("system-x86_64", opts), expected=1)
                        else:
                            cost, rows = timed(["qemu-x86_64", "-plugin", opts, "./"+program])
                        end = rows[-1]
                        blocks = [r for r in rows if r["event"] == "exec_block"]
                        edges = [r for r in rows if r["event"] == "exec_edge"]
                        assert sum(r["visits"] for r in blocks) == (entries if "exec_map" in cases[mode] else 0)
                        if args.system and blocks:
                            assert {r["pc"]: r["visits"] for r in blocks} == {"0x51000": 2000000, "0x51004": 1}
                        if "map_edges" in cases[mode]:
                            assert sum(r["visits"] for r in edges) + end["map_edges_missed"] == entries-1
                        else:
                            assert not edges
                        if rep:
                            samples[mode, i].append(cost)
                    order = order[1:] + order[:1]
                print("case         build   wall ms    CPU ms   RSS MiB")
                for (mode, i), values in samples.items():
                    wall, cpu, rss = map(median, zip(*values))
                    print(f"{mode:12} [{i}] {wall:9.2f} {cpu:9.2f} {rss:9.1f}", flush=True)
        finally:
            os.chdir(original)


if __name__ == "__main__":
    main()
