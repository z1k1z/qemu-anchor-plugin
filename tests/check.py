#!/usr/bin/env python3
"""Build a test guest in a temporary directory and verify actual QEMU plugin events."""

import argparse
import base64
from collections import Counter
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import resource
import select
import shlex
import shutil
import signal
import socket
import statistics
import subprocess as sp
import tempfile
import time

FIXTURES = Path(__file__).resolve().with_name("fixtures")
MARK = "sig=9066??db"
PAYLOAD = b"QEMU_ANCHOR_DEMO"
LOG = Path("events.jsonl")


def run(*cmd, expected=0, timeout=15):
    p = sp.run(cmd, text=True, capture_output=True, timeout=timeout)
    if p.returncode != expected:
        raise RuntimeError(f"{shlex.join(map(str, cmd))}\nexit={p.returncode}\n{p.stderr}")
    return p.stdout


def build(src, zstd, coverage):
    if src.suffix == ".so":
        shutil.copyfile(src, "libanchor.so")
        return
    packages = ["glib-2.0"]
    if zstd is None:
        zstd = sp.run(["pkg-config", "--exists", "libzstd"]).returncode == 0
    if zstd:
        packages.append("libzstd")
    flags = shlex.split(run("pkg-config", "--cflags", "--libs", *packages))
    defines = ["-DANCHOR_WITH_ZSTD"] if zstd else []
    common = ["-std=gnu11", "-Wall", "-Wextra", "-pthread", *defines]
    if coverage:
        common.extend(["-O0", "--coverage", "-fprofile-update=atomic"])
        run("gcc", *common, "-fPIC", "-shared", "-include", FIXTURES.parent / "coverage.h",
            src, "-o", "libanchor.so", *flags, "-lm")
        run("gcc", *common, "-DANCHOR_CHECK", "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
            src, "-o", "anchor-check", *flags, "-lm")
        run("gcc", *common, FIXTURES.parent / "matcher.c", "-o", "matcher", *flags, "-lm")
        run("./matcher")
    else:
        run(os.getenv("CC", "cc"), *common, "-O2", "-fPIC", "-shared", src, "-o", "libanchor.so", *flags, "-lm")


def print_coverage(src):
    # The plugin and the offline checker share the parser. Count its lines once.
    lines, functions = Counter(), Counter()
    for graph in Path.cwd().glob("*.gcno"):
        run("gcov", "--json-format", graph)
        with gzip.open(graph.with_suffix(".gcov.json.gz")) as archive:
            for file in json.load(archive)["files"]:
                path = Path(file["file"]).resolve()
                if path not in (src, *(src.with_name(header) for header in
                                      ("crypto_match.h", "crypto_path.h", "profile.h", "exec_map.h", "map_checkpoint.h", "context_filter.h"))):
                    continue
                for item in file["functions"]:
                    functions[item["name"]] += item["execution_count"]
                for item in file["lines"]:
                    lines[(path.name, item["line_number"])] += item["count"]
    if not functions or not lines:
        raise RuntimeError("Missing gcov data for anchor.c")
    for title, counts in [("functions", functions), ("executable lines", lines)]:
        hit = sum(count > 0 for count in counts.values())
        print(f"gcov  {hit}/{len(counts)} {title} ({100 * hit / len(counts):.2f}%)")
    missed = sorted(name for name, count in functions.items() if not count)
    if missed:
        print("Not called: " + ", ".join(missed))


def symbol(name, label):
    return next(hex(int(s.split()[0], 16)) for s in run("nm", name).splitlines()
                if s.endswith(" " + label))


def assemble(name, bits, rom=False, define=None):
    defs = ["--defsym", "LONG_MODE=1"] if bits == 64 and rom else []
    if define:
        defs += ["--defsym", define + "=1"]
    if bits == 64 and name in ("frames", "watch", "crypto", "map", "path", "fanin"):
        defs += ["--defsym", "WIDE=1"]
    run("as", f"--{bits}", *defs, "-o", f"{name}.o", FIXTURES / f"{name}.s")
    fmt = "elf_x86_64" if bits == 64 else "elf_i386"
    extra = ["-Ttext", "0xf0000"] if rom else []
    run("ld", "-m", fmt, "--build-id=none", *extra, "-o", name, f"{name}.o")
    if rom:
        run("objcopy", "-O", "binary", "-j", ".text", name, "fixture.bin")
        assert Path("fixture.bin").stat().st_size == 65536
    if name != "context":
        return symbol(name, "test_marker")


def read_log():
    events = [json.loads(line) for line in LOG.read_text().splitlines()]
    assert all(row["schema_version"] == 2 for row in events)
    assert events[0]["event"] == "plugin_start" and events[-1]["event"] == "plugin_exit"
    return events


def payload(hit):
    path = Path(hit["dump_path"])
    assert path.stat().st_size == hit["stored_len"]
    assert path.stat().st_mode & 0o077 == 0
    if hit.get("compression") == "zstd":
        buf = sp.check_output(["zstd", "-qdc", path], timeout=10)
    else:
        buf = path.read_bytes()
    assert len(buf) == hit["dumped_len"]
    return buf


def reconstruct(hits):
    """Check that the files and JSON alone are sufficient to recover every snapshot."""
    files = {}
    snapshots = []
    for h in hits:
        if h.get("dedup_skipped"):
            assert h["stored"] is False and h["stored_len"] == 0
            raw = files[h["dedup_of"]]
        else:
            assert h["stored"]
            raw = payload(h)
            if h.get("snapshot_kind") == "delta":
                image = bytearray(files[h["base_path"]])
                pos = 0
                for span in h["changed_ranges"]:
                    start, n = span["off"], span["len"]
                    assert start + n <= len(image)
                    image[start:start + n] = raw[pos:pos + n]
                    pos += n
                assert pos == len(raw) == h["changed_bytes"]
                raw = bytes(image)
            files[Path(h["dump_path"]).name] = raw
        assert h["captured_len"] == len(raw)
        if "sha256" in h:
            assert hashlib.sha256(raw).hexdigest() == h["sha256"]
        snapshots.append(raw)
    return snapshots


def system_command(target, arg):
    bios_path = ["-L", os.environ["QEMU_DATA_DIR"]] if os.getenv("QEMU_DATA_DIR") else []
    return ["qemu-" + target, *bios_path, "-display", "none", "-nodefaults", "-nic", "none",
            "-monitor", "none", "-serial", "none", "-machine", "pc", "-accel", "tcg",
            "-m", "16M", "-no-reboot", "-bios", "fixture.bin", "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04", "-plugin", arg]


def execute(target, opts, guest=None, directory="dumps"):
    LOG.unlink(missing_ok=True)
    arg = f"./libanchor.so,out={LOG},dumpdir={directory},{opts}"
    if guest:
        run("qemu-" + target, "-plugin", arg, "./" + guest)
    else:
        # isa-debug-exit maps the guest value 0 to process exit code 1.
        run(*system_command(target, arg), expected=1)
    events = read_log()
    hits = sorted(events[1:-1], key=lambda h: (h["anchor"], h["hit"]))
    summary = events[-1]["anchors"]
    for row in summary:
        numbers = [h["hit"] for h in hits if h["anchor"] == row["id"]]
        assert numbers == list(range(1, row["hits"] + 1)), (numbers, row)
    for h in hits:
        assert h["event"] == "anchor_hit"
        if h.get("stored"):
            path = Path(h["dump_path"])
            assert path.stat().st_size == h["stored_len"]
            if "sha256" in h and h.get("snapshot_kind") != "delta" and "compression" not in h:
                assert hashlib.sha256(path.read_bytes()).hexdigest() == h["sha256"]
    return hits, summary


def user(opts, guest="loop", directory="dumps"):
    return execute("x86_64", opts, guest, directory)


def rejected(opts):
    p = sp.run(["qemu-x86_64", "-plugin", f"./libanchor.so,{opts}", "./loop"],
               capture_output=True, text=True, timeout=5)
    assert p.returncode > 0 and "[anchor]" in p.stderr, (opts, p.returncode, p.stderr)
    return p.stderr


def user_tests():
    for bits, target, guest, dst, cnt in [
        (64, "x86_64", "loop", "rdi", "rcx"), (32, "i386", "loop32", "edi", "ecx")
    ]:
        addr = assemble(guest, bits)
        opts = (f"va={addr},cond=al==1&&ah==2&&u32({dst})==0x554d4551,every=3,count=3,"
                f"dumpva={dst},dumplen=16,sha256=1,entropy=1,anchor=new,{MARK},"
                "once=0,regs=0,every=4,every_per_vcpu=1,user_only=1")
        hits, summary = execute(target, opts, guest)
        assert [a["hits"] for a in summary] == [3, 3]
        assert [int(r["regs"][cnt], 16) for r in hits[:3]] == [11, 8, 5]
        assert reconstruct(hits[:3]) == [PAYLOAD] * 3
        assert hits[0]["entropy"] == 3.5
        assert hits[0]["xxh64"] == "0xdf951de74783e4a0"
        assert summary[0]["stored"] == 1 and summary[0]["duplicates"] == 2
        assert summary[0]["bytes_read"] == 48 and summary[0]["bytes_stored"] == 16
        assert all(r["captured_len"] == r["read_len"] == 16 for r in hits[:3])
        assert all("regs" not in r and r["rip"] == addr for r in hits[3:])
        if bits == 32:
            h, stats = execute(target, f"va={addr},cond=rax==0x201,once=0,regs=rax:ax:al:ah", guest)
            assert len(h) == 11 and stats[0]["cond_eval_errors"] == 0
            assert h[0]["regs"]["rax"] == "0x201" and h[0]["regs"]["ah"] == "0x2"
        print(f"OK  {target}  va, sig, aliases, sampling, SHA-256, dedup")

    opts = (f"{MARK},once=0,cond=ecx>5,every=2,anchor=new,{MARK},cond=0&&u8(0),"
            f"anchor=new,{MARK},cond=1||u8(0),anchor=new,{MARK},cond=u8(0),"
            f"anchor=new,{MARK},after=2min,anchor=new,{MARK},cond=(eax&1)==1&&!(ecx<11)")
    h, stats = user(opts)
    assert [a["hits"] for a in stats] == [3, 0, 1, 0, 0, 1]
    assert stats[0]["cond_rejected"] == 5 and stats[0]["sampled_out"] == 3
    assert [a["cond_eval_errors"] for a in stats] == [0, 0, 0, 11, 0, 0]
    assert stats[4]["filtered"] == 11
    assert [int(r["regs"]["rcx"], 16) for r in h[:3]] == [11, 9, 7]
    h, _ = user("sig=??6687db,regs=0,once=0,count=2,anchor=new,sig=906687dd")
    assert len(h) == 2 and all(r["anchor"] == 0 for r in h)
    addr = symbol("loop", "test_marker")
    for n in (32, 33, 64):
        h, _ = user(",".join([f"va={addr},regs=0"] * n))
        assert [x["anchor"] for x in h] == list(range(n))
    rejected(",".join([f"va={addr}"] * 65))
    prefix = "va=0xdeadbeef," * 63
    h, stats = user(prefix + f"va={addr},expect=9066??db,regs=0")
    assert len(h) == 1 and h[0]["anchor"] == 63 and stats[63]["hits"] == 1
    h, stats = user(prefix + f"va={addr},expect=9066??dd,regs=0")
    assert not h and stats[63]["expect_mismatch"] == 11
    h, _ = user(prefix + "sig=??6687db,regs=0")
    assert len(h) == 1 and h[0]["anchor"] == 63
    run("qemu-x86_64", "-d", "plugin", "-D", "trace.log", "-plugin",
        f"./libanchor.so,{MARK},regs=0", "./loop")
    trace = [json.loads(line) for line in Path("trace.log").read_text().splitlines()]
    assert [row["event"] for row in trace] == ["plugin_start", "anchor_hit", "plugin_exit"]
    print("OK  conditions, short-circuit evaluation, timing, masks, 64 anchors and -d plugin")


def stride_tests():
    pc = assemble("hot", 64)
    for extra in ("", ",every_per_vcpu=1"):
        rows, (stats,) = user(f"va={pc},regs=ecx,once=0,every=10000{extra}", "hot")
        assert [int(r["regs"]["ecx"], 16) for r in rows] == list(range(1000003, 0, -10000))
        assert stats["candidates"] == stats["eligible"] == 1000003
        assert stats["sampled_out"] == 1000003 - len(rows)
        rows, (stats,) = user(f"va={pc},regs=ecx,count=100,every=10000{extra}", "hot")
        assert [int(r["regs"]["ecx"], 16) for r in rows] == [1000003 - 10000 * i for i in range(100)]
        assert stats["candidates"] == stats["eligible"] == 990001
        assert stats["sampled_out"] == 990001 - len(rows) and stats["reason"] == "count_exhausted"
    # A two-byte pattern covers both complete matches and one-byte RETs
    # at the end of a TB. Both must advance the same counter, in sequence.
    assemble("flow", 64)
    opts = "sig=????,once=0,regs=0"
    full, (ref,) = user(opts, "flow")
    assert 0 < ref["boundary_checks"] < len(full)
    for n in (2, 3, 5, 0xffffffffffffffff):
        sample, (row,) = user(f"{opts},every={n},every_per_vcpu=1", "flow")
        assert [r["rip"] for r in sample] == [r["rip"] for r in full[::n]]
        assert row["eligible"] == row["candidates"] == len(full)
        assert row["boundary_checks"] == ref["boundary_checks"]
        assert row["sampled_out"] == len(full) - len(sample)
        sample, (row,) = user(f"{opts},count=3,every={n},every_per_vcpu=1", "flow")
        assert [r["rip"] for r in sample] == [r["rip"] for r in full[::n][:3]]
        assert row["eligible"] == min(len(full), 2 * n + 1)
        assert row["sampled_out"] == row["eligible"] - len(sample)
    # Several independent predicates and a live link at exactly one PC.
    opts = (f"{MARK},once=0,save.n=ecx,enable=sink,onchange=ecx,anchor=new,"
            f"name=sink,{MARK},once=0,enabled=0,cond=$n==ecx,value.n=$n,"
            f"anchor=new,{MARK},once=0,every=3,every_per_vcpu=1,regs=ecx,"
            f"anchor=new,{MARK},once=0,cond=al==1&&ah==2,regs=ah:ax")
    rows, stats = user(opts)
    assert [r["hits"] for r in stats] == [11, 11, 4, 11]
    assert [r["values"]["n"] for r in rows[11:22]] == [hex(n) for n in range(11, 0, -1)]
    assert [r["linked_hit"] for r in rows[11:22]] == list(range(1, 12))
    assert [r["regs"]["ecx"] for r in rows[22:26]] == ["0xb", "0x8", "0x5", "0x2"]
    assert all("saved" not in r and "linked_hit" not in r for r in rows[22:])
    assert stats[2]["eligible"] == 11 and stats[2]["sampled_out"] == 7
    print("OK  cached loop, final partial strides, mixed boundaries, shared PC and 64-bit stride")


def expression_tests():
    expr = (f"{MARK},cond=al!=2&&ah>=2&&ecx<=11&&-1>0,regs=rax:ah,"
            "value.word=u16(rdi),value.qword=u64(rdi),value.xor=0x5^0x3,"
            "value.or=1|4,value.not=~0,value.neg=-1,value.wrap=0xffffffffffffffff+1,"
            "value.mix=6&1+2,value.invalid=u64(0xffffffffffffffff),"
            f"anchor=new,{MARK},cond=u8(0)||al==1,anchor=new,{MARK},cond=0||u8(0),"
            f"anchor=new,{MARK},cond=u8(0)||0")
    h, stats = user(expr)
    assert h[0]["values"] == {
        "word": hex(int.from_bytes(PAYLOAD[:2], "little")),
        "qword": hex(int.from_bytes(PAYLOAD[:8], "little")),
        "xor": "0x6", "or": "0x5", "not": "0xffffffffffffffff", "neg": "0xffffffffffffffff",
        "wrap": "0x0", "mix": "0x2", "invalid": None,
    }
    assert [x["hits"] for x in stats] == [1, 1, 0, 0]
    assert [x["cond_eval_errors"] for x in stats] == [0, 0, 11, 11]
    h, _ = execute("i386", f"{MARK},regs=r8", "loop32")
    assert h[0]["regs"]["r8"] is None
    h, _ = user(f"{MARK},dumpva=rdi,dumplen=16,mode=raw,compress=none,after=0ms",
                directory='odd\\path"with\ttab\rand\nnewline\x01')
    assert payload(h[0]) == PAYLOAD
    for bad in ["value.a=0x10000000000000000", "value.a=rcx==1", "cond=" + "~" * 65 + "0",
                "cond=u8(0", "cond=rax)", "cond=~", "value.a=(1)(2)", "cond=([rax)]"]:
        rejected(f"{MARK},{bad}")
    assemble("headers", 64)
    h, stats = user(f"{MARK},once=0,mode=pe,dumpva=rdi,dumplen=128", "headers")
    assert len(h) == 8 and stats[0]["read_errors"] == 7
    assert all(r["dump_error"] == "invalid_pe_header" for r in h[:-1])
    assert len(payload(h[-1])) == 4096 and h[-1]["pe"]["magic"] == "0x20b"
    print("OK  expression precedence, wraparound, missing registers, JSON escaping and malformed PE images")


def boundary_tests(checker):
    for cpu, guest in (("x86_64", "loop"), ("i386", "loop32")):
        arg = (f"./libanchor.so,out={LOG},{MARK},once=0,anchor=new,{MARK},cross_tb=0,"
               "once=0,anchor=new,sig=906687dd,anchor=new,sig=??6687db,once=0")
        run("qemu-" + cpu, "-one-insn-per-tb", "-plugin", arg, "./" + guest)
        stats = read_log()[-1]["anchors"]
        assert [s["hits"] for s in stats] == [11, 0, 0, 11]
        assert stats[0]["boundary_checks"] == stats[2]["boundary_mismatch"] == 11
        assert stats[2]["reason"] == "signature_mismatch"
    addr = assemble("retranslate", 64)
    h, _ = user(f"{MARK},once=0,regs=0", "retranslate")
    assert [r["rip"] for r in h] == [addr, addr]
    assert h[0]["disas"] == h[1]["disas"]
    addr = assemble("edge", 64)
    h, stats = user("sig=ffe0,anchor=new,sig=ffe0??", "edge")
    assert len(h) == 1 and h[0]["rip"] == addr
    assert stats[1]["boundary_unreadable"] == 1 and stats[1]["hits"] == 0
    h, _ = user("sig=ffc975f8b83c000000,once=0")
    assert len(h) == 11  # includes the bytes after the conditional jump
    if checker:
        p = Path("dry.ini")
        p.write_text("[global]\nout=untouched\ndumpdir=not-created\ncontrol=absent.sock\n"
                     "[anchor.sample]\nsig=9066??db\n")
        Path("untouched").write_text("contents")
        assert "anchors=1" in run(checker, p)
        assert not Path("not-created").exists() and not Path("absent.sock").exists()
        assert Path("untouched").read_text() == "contents"
        run(checker, p, "out=dry.ini", expected=1)
        run(checker, "va=0x40", "cond=bad_reg", expected=1)
        run(checker, "sig=90", "cross_tb=2", expected=1)
        p.write_text("[global]\ndedup_entries=32\n[anchor.checked]\nva=0x401000\nexpect=9066??db\n")
        assert "anchors=1" in run(checker, p)
        run(checker, "module=demo.dll", "rva=0x1000", "expect=4883ec??")
        run(checker, "sig=90", "expect=90", expected=1)
    print("OK  TB boundaries, masks, unmapped suffix and optional offline checks")


def guard_tests():
    pc = assemble("guard", 64)
    assert int(pc, 16) + 1 == int(symbol("guard", "suffix"), 16)
    opts = (f"va={pc},expect=c3??7b,once=0,regs=ecx,every=2,every_per_vcpu=1,"
            f"anchor=new,expect=9090,va={pc},anchor=new,va={pc},once=0,regs=0")
    hits, stats = user(opts, "guard")
    assert [s["hits"] for s in stats] == [2, 0, 6]
    assert [h["regs"]["ecx"] for h in hits[:2]] == ["0x2", "0x5"]
    a, b, _ = stats
    assert a["expect_checks"] == a["candidates"] == 6 and a["eligible"] == 3
    assert a["filtered"] == 3 and a["expect_mismatch"] == 2 and a["expect_unreadable"] == 1
    assert a["sampled_out"] == 1 and b["reason"] == "expected_bytes_unreadable"
    # The first visit must leave the saved value available for the second.
    opts = (f"va={pc},enable=out,save.n=ecx,anchor=new,name=out,enabled=0,va={pc},"
            f"expect=c3??7b,value.enter=$n,regs=ecx,anchor=new,va={pc},once=0,expect=c3??7b,"
            "onchange=1,regs=ecx,cross_tb=0")
    hits, stats = user(opts, "guard")
    assert [s["hits"] for s in stats] == [1, 1, 1]
    assert hits[1]["values"]["enter"] == "0x1" and hits[1]["linked_hit"] == 1
    assert hits[1]["regs"]["ecx"] == hits[2]["regs"]["ecx"] == "0x2"
    assert stats[1]["expect_mismatch"] == 1 and stats[2]["unchanged"] == 2
    for opts in ["sig=90,expect=90", "expect=90,sig=90", "expect=90", "va=1,expect=00,expect=00",
                 "va=1,expect=", "va=1,expect=?5", "va=1,expect=" + "44" * 129]:
        rejected(opts)
    print("OK  VA guard, mutable suffix, unreadable page, masked match and stride")


def hole_tests():
    assemble("holes", 64)
    ranges = [("rdi", 12288), ("rsi", 8192), ("rdi", 8192), ("rdx", 4096),
              ("rdi+4092", 4104), ("rsi", 4096)]
    opts = ",anchor=new,".join(f"{MARK},regs=0,dumpva={a},dumplen={n}" for a, n in ranges)
    h, stats = user(opts, "holes")
    a, c, hole = b"A" * 4096, b"C" * 4096, bytes(4096)
    assert [payload(row) for row in h[:5]] == [a + hole + c, hole + c, a + hole, c, a[:4] + hole + c[:4]]
    for i, off in [(0, 4096), (1, 0), (2, 4096), (4, 4)]:
        assert h[i]["zero_holes"] == [{"off": off, "len": 4096}]
        assert h[i]["zero_holes_bytes"] == h[i]["captured_len"] - h[i]["read_len"] == 4096
        assert stats[i]["partial_reads"] == 1
    for i, expected in ((0, [1]), (1, [0]), (2, [1]), (4, [1]), (5, [0])):
        assert missing_pages(h[i]) == expected
    assert h[5]["dump_error"] == "read_memory_failed" and stats[5]["read_errors"] == 1
    assert not h[5]["stored"] and h[5]["read_len"] == 0
    h, _ = user(f"{MARK},dumpva=rsi,dumplen=8192,holes=legacy,"
                f"anchor=new,{MARK},dumpva=rdi,dumplen=8192,holes=trim", "holes")
    assert h[0]["dump_error"] == "read_memory_failed" and payload(h[1]) == a
    print("OK  leading, middle, trailing and unaligned holes, total failure, legacy policy")


def missing_pages(row):
    m = row["page_map"]
    bits = base64.b64decode(m["unreadable"], validate=True)
    assert m["page_size"] == 4096 and m["first_offset"] == int(row["dump_va"], 16) % 4096
    assert m["count"] == (row["req_len"] + m["first_offset"] + 4095) // 4096
    assert len(bits) == (m["count"] + 7) // 8
    return [i for i in range(m["count"]) if bits[i // 8] & (1 << (i % 8))]


def trace_tests():
    for bits, target in [(32, "i386"), (64, "x86_64")]:
        marker = assemble("frames", bits)
        opts = ",".join(f"va={symbol('frames', label)},callstack=8,history=2"
                        for label in ("test_marker", "cycle", "bad", "unreadable"))
        h, _ = execute(target, opts, "frames")
        assert [x["pc"] for x in h[0]["callstack"]] == [
            marker, symbol("frames", "outer_return"), symbol("frames", "main_return")]
        assert [x["pc"] for x in h[0]["history"]] == [symbol("frames", "_start"), symbol("frames", "outer")]
        assert [x["callstack_stop"] for x in h] == ["end", "invalid_frame", "invalid_frame", "unreadable"]
        assert [len(x["callstack"]) for x in h] == [3, 2, 1, 1]

    opts = f"./libanchor.so,out={LOG},{MARK},once=0,history=3,history_after=2,regs=0"
    run("qemu-x86_64", "-plugin", opts, "./loop")
    events = read_log()
    h = [r for r in events if r["event"] == "anchor_hit"]
    tails = [r for r in events if r["event"] == "history_after"]
    assert len(h) == len(tails) == 11
    assert [len(r["history"]) for r in h] == [0, 1, 2] + [3] * 8
    for i, t in enumerate(tails):
        assert t["hit"] == i + 1 and t["complete"] == (i < 10)
        assert [x["pc"] for x in t["history_after"]][:len(h[i + 1:i + 3])] == [
            x["tb_vaddr"] for x in h[i + 1:i + 3]]
    assert len(tails[-1]["history_after"]) == 1
    assert tails[-1]["reason"] in ("plugin_exit", "vcpu_exit")
    # Start and stop tail-only tracing repeatedly in the same cached TB.
    # An exhausted history-before anchor must not prevent another tail.
    for prefix in ("", f"{MARK},history=4,anchor=new,"):
        opts = (f"./libanchor.so,out={LOG},{prefix}{MARK},once=0,history_after=2,"
                "every=4,every_per_vcpu=1,regs=0")
        run("qemu-x86_64", "-plugin", opts, "./loop")
        tails = [e for e in read_log() if e["event"] == "history_after"]
        assert [e["hit"] for e in tails] == [1, 2, 3]
        assert all(t["complete"] and len(t["history_after"]) == 2 for t in tails)
    for bad in ["history=4097", "history_after=4097", "callstack=257", "history=-1"]:
        rejected(MARK + "," + bad)
    print("OK  per-vCPU TB history, overlapping and partial tails, 32/64-bit frames and corrupt chains")


def watch_tests():
    for bits, target in [(32, "i386"), (64, "x86_64")]:
        assemble("watch", bits)
        opts = (f"./libanchor.so,out={LOG},{MARK},watch=edi+3,watchlen=4,watchmode=rw,"
                f"anchor=new,{MARK},watch=edi+3,watchlen=4,watchmode=read,"
                f"anchor=new,{MARK},watch=edi+3,watchlen=1,watch_count=2")
        run("qemu-" + target, "-plugin", opts, "./watch")
        events = read_log()
        groups = [[x for x in events if x["event"] == "memory_access" and x["anchor"] == i]
                  for i in range(3)]
        assert [len(g) for g in groups] == [6, 2, 2]
        assert [x["value_hex"] for x in groups[0]] == ["42", "03", "0304", "3344", "5566", "33445566"]
        assert [x["offset"] for x in groups[0]] == [0, 0, 0, 0, 2, 0]
        assert all(x["access"] == "read" for x in groups[1])
        assert [(x["previous_hex"], x["value_hex"]) for x in groups[2]] == [("03", "42"), ("42", "03")]
        assert [x["rip"] for x in groups[2]] == [symbol("watch", "store1"), symbol("watch", "store2")]
        assert events[-1]["anchors"][2]["watching"] == 0
        # The arming instruction itself writes to the range.
        arg = (f"./libanchor.so,out={LOG},va={symbol('watch', 'store1')},"
               "watch=edi+3,watchlen=1,watch_count=2")
        run("qemu-" + target, "-plugin", arg, "./watch")
        hit, first, second = read_log()[1:-1]
        assert first["rip"] == hit["rip"] and first["previous_hex"] == second["value_hex"] == "03"
        assert first["value_hex"] == second["previous_hex"] == "42"
    rows, _ = execute("i386", f"{MARK},watch=0xfffffffe,watchlen=3,"
                      "dumpva=0xfffffffe,dumplen=3", "loop32")
    assert rows[0]["watch_error"] == "invalid_range" and rows[0]["dump_error"] == "read_memory_failed"
    assemble("observe", 64)
    # A store starting 15 bytes before the watch must pass the bounds filter.
    run("qemu-x86_64", "-plugin", f"./libanchor.so,out={LOG},{MARK},watch=rdi+15,"
        "watchlen=1,watch_count=1,peb_walk=0", "./observe")
    access, = [e for e in read_log() if e["event"] == "memory_access"]
    assert (access["access_size"], access["size"], access["value_hex"]) == (16, 1, "66")
    assert access["previous_hex"] == "41"
    assemble("watch", 64, define="CROSS_PAGE")
    edge = int(symbol("watch", "edge"), 16)
    assert edge % 0x40000 == 0

    def watch_events(options):
        run("qemu-x86_64", "-plugin", f"./libanchor.so,out={LOG},{MARK},{options}", "./watch")
        return [r for r in read_log() if r["event"] == "memory_access"]

    events = watch_events(f"watch={edge},watchlen=1")
    assert [(r["value_hex"], r["previous_hex"]) for r in events] == [("0f", "00"), ("03", "0f")]
    events = watch_events(f"watch={edge - 3},watchlen=4100,watch_shadow=0")
    assert [r["value_hex"] for r in events] == ["0c0d0e0f", bytes(range(16)).hex(), "88"]
    events = watch_events(f"watch={edge - 0x40000},watchlen=0x42000,watch_shadow=0")
    assert [r["value_hex"] for r in events] == [bytes(range(16)).hex()] * 2 + ["77", "88"]
    for shadow in ("", ",watch_shadow=0", ",watch_shadow=128KiB"):
        opts = f"./libanchor.so,out={LOG},{MARK},watch=rdi,watchlen=rcx,once=0{shadow}"
        run("qemu-x86_64", "-plugin", opts, "./observe")
        events = read_log()
        a, b = [h for h in events if h["event"] == "anchor_hit"]
        access = [e for e in events if e["event"] == "memory_access"]
        assert a["watch_len"] == 131072 and a["watch_shadow"] == ("128KiB" in shadow)
        assert b["watch_error"] == "invalid_range" and not events[-1]["anchors"][0]["watching"]
        assert [x["value_hex"] for x in access] == [
            b"0123456789abcdef".hex(), "1312", "8877665544332211", "11", "22"]
        if a["watch_shadow"]:
            assert [x.get("previous_hex") for x in access] == ["41" * 16, "4141", "41" * 8, None, "11"]
        else:
            assert all("previous_hex" not in row for row in access)
    run("qemu-x86_64", "-plugin", f"./libanchor.so,out={LOG},{MARK},watch=rdi+4096,watchlen=4096", "./observe")
    access = [e for e in read_log() if e["event"] == "memory_access"]
    assert [row.get("previous_hex") for row in access] == [None, "11"]
    h, stats = user(f"{MARK},watch=0xffffffffffffffff,watchlen=2")
    assert h[0]["watch_error"] == "invalid_range" and stats[0]["watch_errors"] == 1
    for bad in ("watch=rax", "watchlen=1", "watch=rax,watchlen=0", "watchmode=write",
                "watch_scope=process", "watch_scope=thread", "watch_count=0", "watch_shadow=4",
                "watch=rdi,watchlen=4,watch_shadow=513MiB",
                "watch=rdi,watchlen=1,watchmode=bad", "watch=$missing,watchlen=2"):
        rejected(f"{MARK},{bad}")
    print("OK  read/write filters, clipped ranges, reverted bytes, origins and watch limits")


def pattern_tests():
    run(os.getenv("CC", "cc"), "-O2", "-Wall", "-Wextra", "-no-pie",
        FIXTURES / "patterns.c", "-o", "patterns")
    n = 12305
    images = [bytes(n), bytes([1]) * n, bytes(n)]
    # The 64th run crosses many vector and page boundaries. Its length
    # must stay exact even at the end of the preview.
    edge = bytearray(n)
    edge[:126:2] = bytes([1]) * 63
    edge[127:8193] = bytes([1]) * (8193 - 127)
    images += [bytes(edge), bytes(n), bytes(i & 1 for i in range(n))]
    rng = random.Random(731)
    for density in (0.001, 0.02, 0.1, 0.5, 0.99, 1.0, 0.0):
        before = images[-1]
        images.append(bytes(b ^ (rng.random() < density) for b in before))
    opts = (f"./libanchor.so,out={LOG},dumpdir=dumps,va={symbol('patterns', 'test_marker')},"
            f"dumpva=rdi,dumplen={n},diff=pages,regs=0,once=0,sha256=1")
    sp.run(["qemu-x86_64", "-plugin", opts, "./patterns"], input=b"".join(images),
           check=True, timeout=10)
    rows = read_log()[1:-1]
    assert reconstruct(rows) == images
    for a, b, row in zip(images, images[1:], rows[1:]):
        runs = []
        changed = [i for i in range(n) if a[i] != b[i]]
        for i in changed:
            if runs and i == runs[-1]["off"] + runs[-1]["len"]:
                runs[-1]["len"] += 1
            else:
                runs.append({"off": i, "len": 1})
        assert row["modified_bytes"] == len(changed)
        assert row["modified_ranges_count"] == len(runs)
        assert row["modified_ranges"] == runs[:64]
        assert row.get("modified_ranges_truncated", False) == (len(runs) > 64)
        assert row["changed_pages"] == len({i // 4096 for i in changed})
    print("OK  byte-exact delta counts, coalescing and preview across vector and page boundaries")


def patch_tests():
    # The same immutable base can be used by several outstanding jobs.
    # Compare every result to the original input, including a change across
    # two chunks and a return to a previously stored snapshot.
    n = (3 << 20) + 8193
    run(os.getenv("CC", "cc"), "-O2", "-Wall", "-Wextra", "-no-pie", f"-DIMAGE_SIZE={n}",
        FIXTURES / "patterns.c", "-o", "patches")
    image = bytearray(n)
    images = [bytes(image)]
    for pos, length, value in [(n - 8192, 8192, 1), (n - 2048, 1024, 2), (n - 8192, 8192, 0),
                               (0, 16384, 3), (0, 4096, 1), ((1 << 20) - 17, 100000, 2),
                               (2 << 20, 68823, 3), (n - 1, 1, 1), (0, n, 0)]:
        image[pos:pos + length] = bytes([value]) * length
        images.append(bytes(image))
    opts = (f"./libanchor.so,out={LOG},dumpdir=patches-out,va={symbol('patches', 'test_marker')},"
            f"dumpva=rdi,dumplen={n},diff=pages,regs=0,once=0,sha256=1,entropy=1")
    sp.run(["qemu-x86_64", "-plugin", opts, "./patches"], input=b"".join(images),
           check=True, timeout=20)
    events = read_log()
    rows = events[1:-1]
    assert events[-1]["anchors"][0]["compact_captures"] >= 1
    assert reconstruct(rows) == images
    for row, data in zip(rows, images):
        counts = [data.count(i) for i in range(4)]
        entropy = -sum((k / n) * math.log2(k / n) for k in counts if k)
        assert abs(row["entropy"] - entropy) <= 0.0000501
    print("OK  queued patch, changing prefix and suffix, full reconstruction, SHA-256 and entropy")


def repeat_tests():
    assemble("repeat", 64)
    length = 0x300011
    tail = 0x300000 - 37
    for policy, mode in [("zero", ""), ("trim", ",async_write=0"), ("zero", ",dedup=0")]:
        opts = (f"{MARK},once=0,regs=0,dumpva=rbx,dumplen={length},diff=pages,sha256=1,"
                f"holes={policy},page_map=1{mode}")
        rows, (stats,) = user(opts, "repeat")
        assert len(rows) == 8 and rows[-1]["dump_error"] == "read_memory_failed"
        assert stats["read_errors"] == 1 and stats["partial_reads"] == 4
        assert stats["bytes_reused"] >= length
        assert bool(stats["compact_captures"]) == ("async_write=0" not in mode)
        assert rows[2]["modified_ranges"] == [{"off": length - 1, "len": 1}]
        assert [missing_pages(r) for r in rows[:7]] == [
            [], [], [], [768], [768], [512, 768], [512, 768]]
        a = b"1" + bytes(length - 1)
        b = a[:-1] + b"Z"
        c = a[:tail] if policy == "trim" else a
        d = c[:0x280000] + b"C" + c[0x280001:]
        assert reconstruct(rows[:-1]) == [a, a, b, c, c, d, b"D" + d[1:]]
    rows, (stats,) = user(f"{MARK},once=0,regs=0,dump.a=rbx:{length},dump.b=rbx:{length},"
                          "diff=pages,sha256=1,history_bytes=7MiB", "repeat")
    left, right = ([e["dumps"][k] for e in rows[:-1]] for k in ("a", "b"))
    assert reconstruct(left) == reconstruct(right)
    assert stats["bytes_reused"] >= 7 * length
    assert [r.get("page_map") for r in left] == [r.get("page_map") for r in right]
    print("OK  shared captures, changed last byte, missing tail, sparse data and read failure")


def multiple_dumps():
    assemble("validity", 64)
    h, _ = user(f"{MARK},once=0,dumpva=rdi,dumplen=8192,diff=pages,page_map=1", "validity")
    assert [missing_pages(r) for r in h] == [[], [1], [1]]
    assert h[1]["page_map_changed"] and h[1]["dedup_skipped"] and h[1]["modified_bytes"] == 0
    assert h[2]["base_hit"] == 1 and h[2]["previous_hit"] == 2 and "page_map_changed" not in h[2]
    assert reconstruct(h) == [bytes(8192)] * 3

    args = (f"{MARK},once=0,sha256=1,dumpva=rdi,dumplen=12305,dump.all=rdi:12305,"
            "dump.tail=rdi+12288:17,dump.bad=u8(0):16,diff=pages,full_every=3")
    for mode in ("", ",queue_bytes=1KiB", ",async_write=0", ",dedup=0"):
        h, stats = user(args + mode, "changes")
        assert len(h) == 6 and all(set(e["dumps"]) == {"all", "tail", "bad"} for e in h)
        assert all(e["dumps"]["bad"]["dump_error"] == "failed_eval_dumpva" for e in h)
        assert stats[0]["read_errors"] == 6 and stats[0]["bytes_reused"] == 6 * 12305
        primary = reconstruct(h)
        for name in ("all", "tail"):
            rows = [e["dumps"][name] for e in h]
            assert [i for i, e in enumerate(rows) if e.get("checkpoint")] == [0, 3]
            assert rows[3]["stored"] and rows[3]["snapshot_kind"] == "full"
            assert rows[0]["dump_path"] != h[0]["dump_path"]
            expected = primary if name == "all" else [p[-17:] for p in primary]
            assert reconstruct(rows) == expected
            assert reconstruct(rows[3:]) == expected[3:]  # no dependency on the old segment
        if "queue_bytes" in mode:
            assert read_log()[-1]["queue_peak_bytes"] == 0
    h, _ = user(f"{MARK},dump.one=rdi:16,dump.two=rdi+4:4,full_every=1,diff=pages,count=2")
    assert all("dump_path" not in e and e["dumps"]["one"]["checkpoint"] for e in h)
    for e in h:
        assert payload(e["dumps"]["one"]) == PAYLOAD
        assert payload(e["dumps"]["two"]) == PAYLOAD[4:8]
    for opt in ("dump.a=rdi", "dump.a=:4", "dump.a=rdi:1:2", "dump.a=rdi:2,dump.a=rip:4",
                "dump.a=rdi:2,full_every=2", "dump.2bad=rax:1", "dump.a=rdi:module_size,peb_walk=0"):
        rejected(f"{MARK},{opt}")
    streams = ",".join(f"dump.n{i}=rdi:1" for i in range(16))
    h, stats = user(f"{MARK},count=2,dumpva=rdi,dumplen=1,{streams}")
    assert stats[0]["stored"] == stats[0]["duplicates"] == 17
    assert len({d["dump_path"] for d in [h[0], *h[0]["dumps"].values()]}) == 17
    rejected(f"{MARK},{streams},dump.extra=rdi:1")
    print("OK  independent named dumps, failed sibling, checkpoints, data vs page availability")


def config_tests():
    addr = symbol("loop", "test_marker")
    ini = Path("profile.ini")
    ini.write_text(f"""[global]
entropy=true
sha256=yes
queue_bytes=1KiB
peb_walk=no

[anchor.пример]
va={addr}
cond=al==1 && ah==2
regs=EAX, ah, ecx, ip
stack=16
value.first=u8(rdi)
value.calc=ecx + 2
value.unreadable=u32(0)
dumpva=rdi
dumplen=16
count=2

[anchor.buffer]
{MARK}
regs=0
count=3
""")
    h, stats = user(f"config={ini},sha256=0")
    assert [s["name"] for s in stats] == ["пример", "buffer"]
    assert [s["hits"] for s in stats] == [2, 3]
    assert "sha256" not in h[0] and h[0]["entropy"] == 3.5
    assert h[0]["name"] == "пример"
    assert h[0]["regs"] == {"rip": addr, "eax": "0x201", "ah": "0x2",
                            "ecx": "0xb", "ip": hex(int(addr, 16) & 0xffff)}
    assert h[0]["values"] == {"first": "0x51", "calc": "0xd", "unreadable": None}
    assert h[0]["stack"]["va"] == h[0]["rsp"] and h[0]["stack"]["read_len"] == 16
    assert bytes.fromhex(h[0]["stack"]["hex"])[:8] == (1).to_bytes(8, "little")
    assert read_log()[-1]["queue_peak_bytes"] <= 1024
    original = ini.read_bytes()
    rejected(f"config={ini},out={ini}")
    assert ini.read_bytes() == original
    for bad in ["[foo]\nva=0x10", "[anchor.a]\nva=1\nva=2", "[anchor.a]\nva=1\nsig=90",
                "[anchor.a]\nconfig=x\nva=1", "[global]\nsig=90", "[anchor.bad]\nva=1\nout=x"]:
        ini.write_text(bad)
        rejected(f"config={ini}")
    for opts in ["va=1,dedup_entries=-1", "va=1,teb_peb_off=0xffffffffffffffff",
                 "va=1,every=0", "sig=9?", "sig=" + "01" * 129, "guest_bits=48,va=1",
                 "va=0,dumpva=rdi", "va=1,cond=bad_reg", "va=1,mode=pe", "va=1,cond=(1",
                 "rva=1", "module=test.dll,rva=0,peb_walk=0", "va=1,regs=foo:rax",
                 "va=1,stack=4097", "va=1,value.x=rax,value.x=eax", "va=1,name=all",
                 "va=1,name=x,anchor=new,name=x,va=2", "va=1,queue_bytes=10xyz",
                 "va=1,dump_limit=0", "va=1,dump_limit=2147483649", "va=1,dump_limit=3GiB",
                 "va=1,diff=pages", "va=1,write_retries=11", "config=does-not-exist.ini",
                 "va=1,control=s.sock,sock=s.sock", "va=1,control=" + "a" * 120]:
        rejected(opts)
    taken = Path("taken")
    taken.write_text("unchanged")
    rejected(f"va=1,control={taken}")
    assert taken.read_text() == "unchanged"
    assert "unavailable" in sp.run(["qemu-i386", "-plugin",
                                   "./libanchor.so,va=1,cond=r8==1", "./loop32"],
                                  text=True, capture_output=True, check=True, timeout=5).stderr
    print("OK  INI, UTF-8 names, overrides, selective registers, values, stack, invalid options")


def snapshot_tests(zstd):
    assemble("changes", 64)
    a = b"A" * 12305
    b, c = bytearray(a), bytearray(a)
    b[4099], b[12290] = 0x42, 0x43
    c[4095], c[4096] = 0x44, 0x45
    d = bytearray(c)
    d[:140:2] = b"F" * 70
    expected = [a, bytes(b), bytes(b), a, bytes(c), bytes(d)]
    common = f"{MARK},once=0,regs=0,dumpva=rdi,dumplen=12305,entropy=1,sha256=1"
    for limit, duplicates, evictions in ((0, 2, 0), (1, 1, 4), (2, 2, 2)):
        rows, (stats,) = user(f"{common},diff=pages,dedup_entries={limit}", "changes")
        summary = read_log()[-1]
        assert reconstruct(rows) == expected
        assert stats["duplicates"] == duplicates
        assert summary["dedup_entries"] == (limit or 4) and summary["dedup_evictions"] == evictions
    # The limit is shared across streams, but matches must never cross names.
    rows, (stats,) = user(f"{common},dump.copy=rdi:12305,dedup_entries=1,diff=pages", "changes")
    assert stats["stored"] == 12 and read_log()[-1]["dedup_evictions"] == 11
    assert reconstruct(rows) == reconstruct([r["dumps"]["copy"] for r in rows]) == expected
    if zstd is None:
        probe = sp.run(["qemu-x86_64", "-plugin", f"./libanchor.so,{MARK},dumpva=rdi,"
                        "dumplen=16,compress=zstd,dumpdir=dumps", "./loop"],
                       capture_output=True, timeout=5)
        zstd = probe.returncode == 0
    variants = [
        "diff=pages", "diff=pages,async_write=0,dedup=0", "diff=ranges,fsync_every=1",
        "diff=pages,queue_bytes=1KiB", "diff=1,history_bytes=1KiB,dedup=0",
        "diff=pages,queue_bytes=13KiB,history_bytes=32KiB", "diff=off,dedup=0"
    ]
    if zstd:
        if not shutil.which("zstd"):
            raise RuntimeError("The zstd CLI is required to verify compressed output")
        variants += ["diff=pages,compress=zstd,zstd_level=1",
                     "diff=ranges,compression=zstd,async_write=0", "compress=zstd,dedup=0",
                     "diff=pages,compress=zstd,dedup=0"]
    else:
        assert "zstd" in rejected(common + ",compress=zstd")
    for opts in variants:
        h, stats = user(common + "," + opts, "changes")
        assert reconstruct(h) == expected, opts
        assert stats[0]["bytes_stored"] == sum(row["stored_len"] for row in h)
        assert stats[0]["duplicates"] == (0 if "dedup=0" in opts else 2)
        assert stats[0]["stored"] + stats[0]["duplicates"] == len(expected)
        if "queue_bytes=1KiB" in opts:
            assert read_log()[-1]["queue_peak_bytes"] == 0
        if "queue_bytes=13KiB" in opts:
            assert read_log()[-1]["queue_peak_bytes"] == len(a)
        if "history_bytes=1KiB" in opts:
            assert all(row["baseline"] and row["snapshot_kind"] == "full" for row in h)
            continue
        if "diff=pages" in opts or "diff=ranges" in opts:
            assert h[0]["snapshot_kind"] == "full" and h[0]["baseline"]
            assert h[1]["changed_ranges"] == [{"off": 4096, "len": 4096}, {"off": 12288, "len": 17}]
            assert h[1]["modified_ranges"] == [{"off": 4099, "len": 1}, {"off": 12290, "len": 1}]
            assert h[4]["modified_bytes"] == 2 and h[4]["modified_ranges"] == [{"off": 4095, "len": 2}]
            assert h[5]["modified_bytes"] == h[5]["modified_ranges_count"] == 70
            assert h[5]["modified_ranges_truncated"]
            assert h[5]["modified_ranges"] == [{"off": i, "len": 1} for i in range(0, 128, 2)]
            assert h[5]["changed_ranges"] == [{"off": 0, "len": 4096}]
            assert h[1]["changed_pages"] == 2 and h[1]["changed_bytes"] == 4113
            assert h[2]["changed_ranges"] == [] and h[2]["changed_bytes"] == 0
            assert h[4]["changed_ranges"] == [{"off": 0, "len": 8192}]
            assert h[1]["entropy_delta"] > 0 and h[3]["entropy_delta"] < 0
            if "diff=pages" in opts:
                assert h[1]["snapshot_kind"] == "delta" and h[1]["dumped_len"] == 4113
                assert h[4]["dumped_len"] == 8192
            else:
                assert all(row["dumped_len"] == len(a) for row in h if row["stored"])
        if "zstd" in opts:
            assert h[0]["compression"] == "zstd" and h[0]["stored_len"] < 100
    # Two anchors alternate at the same instruction. One baseline fits in
    # 13 KiB and both fit in 26 KiB. Eviction must never leave a dangling delta.
    pair = f"{MARK},once=0,regs=0,dumpva=rdi,dumplen=12305,diff=pages"
    for budget in (13, 26):
        hits, _ = user(f"history_bytes={budget}KiB,dedup=0,{pair},anchor=new,{pair}", "changes")
        for anchor in (0, 1):
            per_anchor = [h for h in hits if h["anchor"] == anchor]
            assert reconstruct(per_anchor) == expected
            assert sum(bool(h.get("baseline")) for h in per_anchor) == (len(expected) if budget == 13 else 1)
    # A failed write must never seed the dedup table or the delta baseline.
    blocked = Path("read-only")
    blocked.mkdir(mode=0o500, exist_ok=True)
    try:
        if not os.access(blocked, os.W_OK):
            h, stats = user(f"{MARK},count=3,dumpva=rdi,dumplen=16,write_retries=1,retry_ms=0",
                            directory=blocked)
            assert all(r["dump_error"] == "write_file_failed" and r["write_attempts"] == 2 for r in h)
            assert stats[0]["write_errors"] == stats[0]["write_retries"] == 3
    finally:
        blocked.chmod(0o700)
    for dump, error in [
        ("dumpva=rdi,mode=pe", "invalid_pe_header"),
        ("dumpva=u32(0),dumplen=16", "failed_eval_dumpva"),
        ("dumpva=rdi,dumplen=u8(0)", "failed_eval_dumplen"),
        ("dumpva=rdi,dumplen=0", "invalid_dumplen"),
        ("dumpva=rdi,dumplen=0x20000001", "invalid_dumplen"),
        ("dumpva=0xffffffffffffffff,dumplen=2", "read_memory_failed"),
    ]:
        h, stats = user(f"{MARK},{dump}")
        assert h[0]["dump_error"] == error and not h[0]["stored"]
        assert stats[0]["read_errors"] == 1
    print(f"OK  full/delta round trips, ranges, byte budgets, errors, Zstd={zstd}")
    return zstd


def report_records(path):
    tag = '<script type="application/json" data-anchor>'
    page = Path(path).read_text()
    assert page.startswith("<!doctype html>") and Path(path).stat().st_mode & 0o077 == 0
    result = []
    for line in page.splitlines():
        if not line.startswith(tag):
            continue
        row = json.loads(line[len(tag):-9])
        if row["event"] == "exec_batch":
            assert row["kind"] in ("exec_block", "exec_edge") and 0 < len(row["records"]) <= 1024
            result.extend(dict(record, event=row["kind"], schema_version=2) for record in row["records"])
        else:
            result.append(row)
    return result


def report_engine(path, suite):
    if not shutil.which("node"):
        print("SKIP  Node.js unavailable, checked report data only")
        return
    page = Path(path).read_text()
    engine = page.split('<script id="engine">', 1)[1].split('</script>', 1)[0]
    viewer = page.split('<script id="viewer">', 1)[1].split('</script>', 1)[0]
    Path("viewer.js").write_text(viewer)
    run("node", "--check", "viewer.js")
    Path("check-report.mjs").write_text(engine + "\n" + (FIXTURES.parent / "report.mjs").read_text())
    run("node", "check-report.mjs", suite)


def write_failure_tests():
    # Bound only the test QEMU process. This creates a real short write
    # without filling the filesystem or changing system-wide settings.
    # The viewer can grow independently of the payload. Permit the shell and
    # startup event, then force a short write partway through the 96 KiB dump.
    run("qemu-x86_64", "-plugin", "./libanchor.so,va=1,report=probe.html", "./loop")
    report_cutoff = max(128 << 10, Path("probe.html").stat().st_size + 8192)

    def limit_file_size():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        limit = report_cutoff if extra else 128 << 10
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))

    for size, extra in [(262144, ""), (98304, ",report=limited.html")]:
        arg = (f"./libanchor.so,out={LOG},{MARK},dumpdir=limited,dumpva=rdi,dumplen={size},"
               f"regs=0,write_retries=1,retry_ms=0{extra}")
        p = sp.run(["qemu-x86_64", "-plugin", arg, "./large"], text=True, capture_output=True,
                   preexec_fn=limit_file_size, timeout=10)
        assert p.returncode == 0, p.stderr
        _, h, summary = read_log()
        if not extra:
            assert h["dump_error"] == "write_file_failed" and h["write_attempts"] == 2
            assert summary["anchors"][0]["write_errors"] == 1
            assert not list(Path("limited").iterdir())
        else:
            assert "Cannot write report" in p.stderr and not h["report_embedded"]
            assert len(payload(h)) == size  # output and JSONL survive a report I/O error

    # Force a short write within the HTML header. Preserve both the old
    # report and the independent capture, without publishing a partial file.
    report_cutoff = 32 << 10
    extra = ",report=header.html"
    Path("header.html").write_bytes(b"old")
    for primary in (f",out={LOG}", ""):
        arg = f"./libanchor.so{primary},{MARK},dumpdir=header,dumpva=rdi,dumplen=16,regs=0{extra}"
        p = sp.run(["qemu-x86_64", "-plugin", arg, "./loop"], text=True, capture_output=True,
                   preexec_fn=limit_file_size, timeout=10)
        assert Path("header.html").read_bytes() == b"old"
        if primary:
            assert p.returncode == 0 and "Cannot write report" in p.stderr, p.stderr
            _, hit, summary = read_log()
            assert not hit["report_embedded"] and len(payload(hit)) == 16
        else:
            assert p.returncode != 0 and "Cannot open report" in p.stderr

    Path("regular").write_bytes(b"untouched")
    for option in ("out=", "dumpdir=", "out=.", "out=regular/log", "dumpdir=regular/dumps",
                   "report=regular/report", "report=" + "a" * 300):
        rejected(f"{MARK},control=failing.sock,{option}")
        assert not Path("failing.sock").exists()
    assert Path("regular").read_bytes() == b"untouched"
    assert not list(Path().glob(".anchor-report-*"))
    if Path("/dev/full").exists():
        arg = f"./libanchor.so,out=/dev/full,report=survived.html,{MARK},regs=0"
        p = sp.run(["qemu-x86_64", "-plugin", arg, "./loop"], text=True, capture_output=True, timeout=10)
        assert p.returncode == 0 and p.stderr.count("Cannot write log") == 1
        assert report_records("survived.html")[-1]["event"] == "plugin_exit"
    print("OK  short writes, retry cleanup, independent report/log failures and failed startup cleanup")


def crypto_tests(checker):
    """Match only dispatched, related instruction fragments. No guest data."""
    expected = [
        ("chacha_end", "CHACHA.QR32", "strong"), ("partial_end", "CHACHA.QR32.PART", "partial"),
        ("blake_end", "BLAKE.G32", "strong"), ("salsa_end", "SALSA.QR32", "strong"),
        ("sha_end", "SHA2.32.BIG0", "strong"), ("aes", "X86.AESENC", "exact"),
        ("aes_last", "X86.AESENCLAST", "exact"), ("sha1", "X86.SHA1MSG1", "exact"),
        ("sha256", "X86.SHA256RNDS2", "exact"), ("clmul", "X86.PCLMULQDQ", "hint"),
        ("simd_end", "CHACHA.QR32", "strong")
    ]
    for bits, target in [(32, "i386"), (64, "x86_64")]:
        marker = assemble("crypto", bits)
        labels = {s.split()[-1]: hex(int(s.split()[0], 16))
                  for s in run("nm", "crypto").splitlines() if len(s.split()) == 3}
        run("objcopy", "-O", "binary", "-j", ".text", "crypto", "code.bin")
        raw, start = Path("code.bin").read_bytes(), int(labels["_start"], 16)

        def profile(opts):
            arg = f"./libanchor.so,out={LOG},peb_walk=0,{opts}"
            run("qemu-" + target, "-cpu", "max", "-plugin", arg, "./crypto")
            return read_log()

        for mode in ("", ",crypto=0"):
            rows = profile(f"va={marker},once=0,regs=0,report=no-crypto.html{mode}")
            assert len(rows) == 9 and all("crypto" not in row and "insn_hex" not in row for row in rows)
            assert "crypto_matches" not in rows[-1] and report_records("no-crypto.html") == rows
        ini = Path("scan.ini")
        ini.write_text("[global]\ncrypto=1\ncrypto_min=hint\nreport=signals.html\n")
        if checker:
            assert "crypto=1 crypto_min=hint crypto_limit=4096 crypto_compact=0" in run(checker, ini)
            assert not Path("signals.html").exists()
        rows = profile("config=scan.ini")
        shutil.copyfile(LOG, "signals.jsonl")
        assert rows[0]["crypto"] and rows[-1]["anchors"] == []
        assert rows[-1]["crypto_matches"] == len(expected) and not rows[-1]["crypto_limit_reached"]
        assert rows[-1]["crypto_site_overflow"] == 0 and report_records("signals.html") == rows
        hits = rows[1:-1]
        assert [x["match"] for x in hits] == list(range(1, len(expected)+1))
        assert [x["crypto"]["rule_id"] for x in hits if x["crypto"].get("instruction_only")] == ["X86.AESENCLAST"]
        assert rows[0]["crypto_spills"] == "auto"
        assert profile("crypto=1,crypto_spills=0")[0]["crypto_spills"] is False
        assert profile("crypto=1,crypto_spills=1")[0]["crypto_spills"] is True
        assert [(h["rip"], h["crypto"]["rule_id"], h["crypto"]["confidence"]) for h in hits] == [
            (labels[label], rule, level) for label, rule, level in expected]
        for h in hits:
            assert h["event"] == "crypto_match" and "regs" not in h and "dump_path" not in h
            c = h["crypto"]
            assert c["algorithm"] and c["reason"] and c["evidence"]
            pcs = [int(e["rip"], 16) for e in c["evidence"]]
            assert pcs == sorted(set(pcs)) and pcs[-1] == int(h["rip"], 16)
            for op, pc in zip(c["evidence"], pcs):
                code = bytes.fromhex(op["bytes"])
                assert op["disas"] and 1 <= len(code) <= 15 and raw[pc-start:pc-start+len(code)] == code
        assert hits[0]["crypto"]["algorithm"] == "ChaCha20"
        assert len(hits[0]["crypto"]["evidence"]) == 12
        assert "16 → 12 → 8 → 7" in hits[0]["crypto"]["reason"]
        assert [op["rol"] for op in hits[0]["crypto"]["evidence"] if "rol" in op] == [16, 12, 8, 7]
        assert "1–2" in hits[1]["crypto"]["reason"]
        assert [op["rol"] for op in hits[-1]["crypto"]["evidence"] if "rol" in op] == [16, 12, 8, 7]
        assert len(hits[-1]["crypto"]["evidence"]) > 12
        assert all(int(x["rip"], 16) < int(labels["negative"], 16) for x in hits)
        # Repeated loops, overlapping TB translations and a simultaneous
        # anchor keep their independent numbering.
        mixed = profile(f"crypto=1,crypto_min=hint,va={marker},regs=0,once=0,report=mixed.html")
        assert sum(r["event"] == "anchor_hit" for r in mixed) == 7
        assert mixed[-1]["crypto_matches"] == len(expected) and mixed[-1]["anchors"][0]["hits"] == 7
        assert next(r for r in mixed if r["event"] == "anchor_hit")["insn_hex"] == hits[0]["crypto"]["evidence"][0]["bytes"]
        assert report_records("mixed.html") == mixed
        for minimum, levels in [("strong", ("strong", "exact")), ("exact", ("exact",)),
                                ("partial", ("strong", "partial", "exact"))]:
            rows = profile(f"crypto=1,crypto_min={minimum}")
            assert [r["crypto"]["rule_id"] for r in rows[1:-1]] == [x[1] for x in expected if x[2] in levels]
        limited = profile("crypto=1,crypto_limit=2,report=limited.html")
        assert limited[-1]["crypto_limit_reached"] and limited[-1]["crypto_matches"] == 2
        assert [r["rip"] for r in limited[1:-1]] == [labels[x[0]] for x in expected[:2]]
        # The matching block is translated, but the last operation is never dispatched.
        run("qemu-" + target, "-cpu", "max", "-plugin",
            f"./libanchor.so,crypto=1,va={marker},exit=1,out={LOG},report=before.html", "./crypto")
        assert [r["event"] for r in report_records("before.html")] == ["plugin_start", "anchor_hit"]
        # A live anchor inside a dense block must see the exact prefix,
        # including the profile event at its own instruction.
        run("qemu-" + target, "-cpu", "max", "-plugin",
            f"./libanchor.so,crypto=1,peb_walk=0,crypto_min=exact,va={labels['aes_last']},"
            f"exit=1,out={LOG},report=prefix.html", "./crypto")
        prefix = report_records("prefix.html")
        assert [r["event"] for r in prefix] == ["plugin_start", "crypto_match", "crypto_match", "anchor_hit"]
        assert [r["rip"] for r in prefix[1:3]] == [labels["aes"], labels["aes_last"]]
        if bits == 32:
            Path("signals.html").unlink()

    for option in ("crypto=invalid", "crypto_spills=sometimes", "crypto_limit=0", "crypto_limit=1048577", "crypto_min=maybe",
                   "crypto_module=", "crypto_process=", "peb_walk=0,crypto_process=demo.exe"):
        rejected(f"crypto=1,{option}")
        if checker:
            run(checker, "crypto=1", *option.split(","), expected=1)
    rejected("crypto=0")
    run(os.getenv("CC", "cc"), "-O2", "-Wall", "-Wextra", "-pthread", "-no-pie",
        FIXTURES / "crypto-workers.c", "-o", "crypto-workers")
    for mode, expected_count in [("", 4), (",crypto_compact=1", 2), (",crypto_limit=1", 1)]:
        arg = f"./libanchor.so,out={LOG},crypto=1,peb_walk=0,crypto_min=exact{mode}"
        run("qemu-x86_64", "-cpu", "max", "-plugin", arg, "./crypto-workers")
        records = read_log()
        exits = [r for r in records if r["event"] == "plugin_exit"]
        assert len(exits) == 2 and len({x["host_pid"] for x in exits}) == 2
        for end in exits:
            events = [r for r in records if r["event"] == "crypto_match" and r["host_pid"] == end["host_pid"]]
            assert end["crypto_matches"] == len(events) == expected_count, (mode, end, events)
            assert len({x["rip"] for x in events}) == expected_count
            assert sorted(x["match"] for x in events) == list(range(1, expected_count+1))
    run(os.getenv("CC", "cc"), "-O2", "-Wall", "-Wextra", "-no-pie",
        FIXTURES / "crypto-interrupt.c", "-o", "crypto-interrupt")
    for args, count in [((), 2), (("resume",), 4)]:
        for mode in ("crypto_compact=0", "crypto_compact=1", "peb_walk=1"):
            arg = f"./libanchor.so,out={LOG},crypto=1,peb_walk=0,crypto_min=exact,{mode}"
            run("qemu-x86_64", "-cpu", "max", "-plugin", arg, "./crypto-interrupt", *args)
            rows = read_log()
            wanted = ["X86.AESENC", "X86.AESENCLAST", "X86.AESDEC", "X86.AESDECLAST"]
            assert [r["crypto"]["rule_id"] for r in rows[1:-1]] == wanted[:count], (mode, rows)
            assert rows[-1]["crypto_matches"] == count
    first = int(assemble("crypto-many", 64), 16)
    for limit in (37, 5000):
        arg = f"./libanchor.so,out={LOG},crypto=1,peb_walk=0,crypto_limit={limit}"
        run("qemu-x86_64", "-cpu", "max", "-plugin", arg, "./crypto-many")
        rows = read_log()
        count = min(limit, 4352)
        assert [int(r["rip"], 16) for r in rows[1:-1]] == [first + 5*i for i in range(count)]
        assert rows[-1]["crypto_matches"] == count and rows[-1]["crypto_site_overflow"] == 0
        assert rows[-1]["crypto_limit_reached"] == (limit == count)
    Path("bad-crypto.ini").write_text("[anchor.one]\nva=0x40\ncrypto=1\n")
    rejected("config=bad-crypto.ini")
    print("OK  opt-in ISA and software profiles, independent addresses, bytes, thresholds, limits, early exit")


def path_tests(checker):
    for bits, target in [(32, "i386"), (64, "x86_64")]:
        def collect(guest, extra="", single=False):
            args = ["-one-insn-per-tb"] if single else []
            opts = f"./libanchor.so,out={LOG},peb_walk=0,crypto=1,crypto_min=strong,profiler=1"
            run("qemu-"+target, "-cpu", "max", *args, "-plugin", opts+extra, "./"+guest)
            records = read_log()
            return [r for r in records if r["event"] == "crypto_match"], records[-1]

        on = ",crypto_cross_tb=1"
        begin = assemble("path", bits)
        assert not collect("path")[0]
        hits, stats = collect("path", on+",report=path.html,exec_map=1,map_edges=1")
        assert read_log() == report_records("path.html")
        assert stats["crypto_path_matches"] == len(hits) == 1, stats
        assert stats["crypto_path_scans"] and stats["crypto_path_cached"]
        assert 0 < stats["crypto_path_used"] <= stats["crypto_path_peak"] <= (32 << 20)
        assert 0 < stats["crypto_path_cache_peak"] < (2 << 20)
        c = hits[0]["crypto"]
        assert c["rule_id"] == "CHACHA.QR32" and c["path_blocks"] == 4 and len(c["evidence"]) == 12
        assert c["tb_path"] == [symbol("path", s) for s in ("_start", "second", "third", "fourth")]
        assert hits[0]["rip"] == symbol("path", "test_last")
        assert not collect("path", on+",crypto_to="+symbol("path", "third"))[0]
        assert not collect("path", on+",crypto_from="+symbol("path", "second"))[0]
        hits, stats = collect("path", on+",crypto_path_bytes=1")
        assert not hits and stats["crypto_path_overflow"] and stats["crypto_path_used"] == 0
        # The guest reaches earlier blocks, but stops before the last step.
        run("qemu-"+target, "-plugin", f"./libanchor.so,out={LOG},crypto=1,crypto_min=strong,"
            f"crypto_cross_tb=1,va={symbol('path','fourth')},exit=1", "./path")
        assert [json.loads(x)["event"] for x in LOG.read_text().splitlines()] == ["plugin_start","anchor_hit"]
        # Exactly 64 non-branch instructions from first to last evidence.
        # Only the last three are in a final TB with a long unrelated tail.
        assemble("path", bits, define="ASYMMETRIC")
        assert not collect("path", on+",crypto_window=63")[0]
        wide, _ = collect("path", on+",crypto_window=64,crypto_compact=1")
        assert len(wide) == 1 and wide[0]["rip"] == symbol("path", "test_last")
        assemble("path", bits, define="FULL_PATH")
        assert not collect("path", on+",crypto_window=252", True)[0]
        longest, _ = collect("path", on+",crypto_window=253,report=longpath.html", True)
        assert len(longest) == 1 and longest[0]["crypto"]["path_blocks"] == 256
        assert longest[0]["crypto"]["tb_path"][-1] == symbol("path", "test_last")
        for variant in ("INDIRECT", "SUBROUTINE", "CLOBBER"):
            assemble("path", bits, define=variant)
            assert not collect("path", on)[0], variant
        assemble("fanin", bits)
        paths, stats = collect("fanin", on)
        common = symbol("fanin", "common")
        expected = [[symbol("fanin", f"prefix{i}"), common] for i in range(0, 16, 2)]
        assert [h["crypto"]["tb_path"] for h in paths] == expected, paths
        last = symbol("fanin", "test_last")
        assert all(h["rip"] == last and h["crypto"]["rule_id"] == "CHACHA.QR32" for h in paths)
        assert stats["crypto_path_scans"] == 16 and stats["crypto_path_cached"] == 16 * 4095, stats
        first = int(assemble("fanin", bits, define="COLLISION"), 16)
        other = int(symbol("fanin", "other"), 16)
        assert first != other and (first ^ (first >> 8)) % 256 == (other ^ (other >> 8)) % 256
        paths, stats = collect("fanin", on)
        assert not paths and stats["crypto_path_scans"] == 2, stats
        assert stats["crypto_path_cached"] == 2 * 32771 - 3, stats
        assemble("crypto", bits)
        wanted = [(symbol("crypto", name), rule) for name, rule in [
            ("chacha_end", "CHACHA.QR32"), ("blake_end", "BLAKE.G32"), ("salsa_end", "SALSA.QR32"),
            ("sha_end", "SHA2.32.BIG0"), ("simd_end", "CHACHA.QR32")]]
        for extra in ("", on):
            hits, stats = collect("crypto", extra, True)
            strong = [(h["rip"], h["crypto"]["rule_id"]) for h in hits if h["crypto"]["confidence"] == "strong"]
            assert strong == (wanted if extra else []), strong
            assert len([h for h in hits if h["crypto"]["confidence"] == "exact"]) == 4
            if extra:
                assert stats["crypto_path_matches"] == 5 and not stats["crypto_path_overflow"]
                for h in hits:
                    c = h["crypto"]
                    if c.get("path_blocks"):
                        assert c["path_blocks"] == len(c["tb_path"]) and c["path_blocks"] > 1
                        assert c["tb_path"][-1] == h["rip"]
        hits, stats = collect("crypto", on+",crypto_site_limit=1", True)
        assert len(hits) == 1 and stats["crypto_site_overflow"] > 0
        hits, _ = collect("crypto", ",crypto_from="+symbol("crypto", "aes")+",crypto_to="+symbol("crypto", "aes"))
        assert [h["crypto"]["rule_id"] for h in hits] == ["X86.AESENC"]
        assert not collect("crypto", on+",crypto_window=16", True)[1]["crypto_limit_reached"]
        assert int(begin, 16) > 0
    for extra in ("crypto_cross_tb=1", "crypto=1,crypto_window=15", "crypto=1,crypto_window=257",
                  "crypto=1,crypto_cross_tb=bad", "crypto=1,crypto_path_bytes=0", "crypto=1,crypto_path_bytes=2GiB",
                  "crypto=1,crypto_site_limit=0", "crypto=1,crypto_site_limit=4194305", "crypto_from=4,crypto_to=3"):
        rejected("va=1,"+extra)
        if checker:
            run(checker, "va=1", *extra.split(","), expected=1)
    print("OK  executed cross-TB paths, 10 split motifs, direct branches, barriers, budgets and range filters")


def execution_map_tests(checker):
    def collect(target, opts):
        run("qemu-" + target, "-plugin", f"./libanchor.so,out={LOG},exec_map=1,{opts}", "./map")
        events = read_log()
        blocks = {r["id"]: r for r in events if r["event"] == "exec_block"}
        edges = [r for r in events if r["event"] == "exec_edge"]
        return blocks, edges, events[-1]

    for bits, target in [(32, "i386"), (64, "x86_64")]:
        marker = assemble("map", bits)
        opts = f"guest_bits={bits},profiler=1"
        for graph in (0, 1):
            blocks, edges, stats = collect(target, opts+f",map_edges={graph},report=map.html")
            assert read_log() == report_records("map.html")
            if not graph:
                shutil.copyfile("map.html", "heat.html")
            assert {b["symbol"]: b["visits"] for b in blocks.values()} == {
                "_start": 1, "test_marker": 4, "odd_tag": 2, "even_tag": 2, "merge": 4, "finish": 1}
            assert stats["map_slots"] == 6 and stats["map_edges"] == 7*graph
            assert not stats["map_missed"] and not stats["map_edges_missed"]
            prof = stats["profile"]
            assert prof["qemu_peak_rss_kib"] > 0 and prof["wall_us"] >= 0
            assert prof["stages"]["translate"]["calls"] >= 6
            callbacks = prof["stages"]["exec_map"]["calls"]
            assert (0 < callbacks < 14) if graph else not callbacks
            assert prof["stages"]["crypto_scan"]["calls"] == 0
            pairs = {(blocks[e["src"]]["symbol"], blocks[e["dst"]]["symbol"]): e["visits"] for e in edges}
            assert pairs == ({
                ("_start", "test_marker"): 1, ("test_marker", "even_tag"): 2,
                ("test_marker", "odd_tag"): 2, ("odd_tag", "merge"): 2, ("even_tag", "merge"): 2,
                ("merge", "test_marker"): 3, ("merge", "finish"): 1} if graph else {})
            assert read_log()[0]["map_inline_slots"] == 8192
            visits = {b["symbol"]: b["visits"] for b in blocks.values()}
            for inline in (0, 1, 3, 65536):
                small, links, result = collect(target, opts+f",map_limit=65536,map_inline_limit={inline},map_edges={graph}")
                assert read_log()[0]["map_inline_slots"] == inline
                assert {b["symbol"]: b["visits"] for b in small.values()} == visits
                assert {(small[e["src"]]["symbol"], small[e["dst"]]["symbol"]): e["visits"]
                        for e in links} == pairs
                assert not result["map_missed"] and not result["map_edges_missed"]
                if not inline:
                    assert result["profile"]["stages"]["exec_map"]["calls"] == 14
            blocks, edges, stats = collect(target, f"guest_bits={bits},map_limit=2,map_edges={graph}")
            assert len(blocks) == 2 and stats["map_missed"] == 9
            assert sum(b["visits"] for b in blocks.values()) == 5
            assert "profile" not in stats
        blocks, edges, stats = collect(target, opts+",map_edges=1,map_edge_limit=2")
        assert len(edges) == 2 and stats["map_edges_missed"] == 13 - sum(r["visits"] for r in edges)
        # Intervening untracked blocks must break the cursor. No false self-loop.
        blocks, edges, stats = collect(target, opts+f",map_edges=1,map_from={marker},map_to={marker}")
        assert not edges and len(blocks) == 1 and blocks[0]["visits"] == 4
    Path("map-output").mkdir()
    Path("map-alias").symlink_to("map-output", target_is_directory=True)
    for extra in ("exec_map=1,map_checkpoint=map-alias/new,out=map-output/new",
                  "exec_map=1,map_checkpoint=map-output/new,report=map-alias/new", "map_edges=1", "map_from=32,map_to=1", "map_limit=0", "map_limit=16777217",
                  "map_edge_limit=33554433", "map_inline_limit=65537", "map_inline_limit=-1",
                  "crypto_filter_ttl=-1", "crypto_filter_ttl=2",
                  "exec_map=maybe", "profiler=maybe", "map_modules=maybe", "map_checkpoint=snapshot",
                  "exec_map=1,map_checkpoint=", "exec_map=1,map_interval=0",
                  "exec_map=1,map_checkpoint=a,map_interval=99ms", "exec_map=1,map_checkpoint=a,map_interval=25h",
                  "exec_map=1,map_checkpoint=a,map_interval=no", "exec_map=1,map_checkpoint=a,report=./a",
                  "exec_map=1,map_checkpoint=a,control=./a", "exec_map=1,map_checkpoint=a,out=a",
                  "exec_map=1,map_checkpoint=.", "exec_map=1,map_checkpoint=a,sock=a"):
        rejected("va=1,"+extra)
        if checker:
            run(checker, "va=1", *extra.split(","), expected=1)
    assert not list(Path("map-output").iterdir())
    if checker:
        assert "exec_map=1" in run(checker, "exec_map=1", "map_edges=1", "profiler=1")
        run(checker, "exec_map=1", "map_limit=16777216", "map_edge_limit=33554432",
            "crypto_limit=1048576", "map_checkpoint=check-only/map", "map_interval=2s")
        assert not Path("check-only").exists()
    rows, _ = user(f"{MARK},dump_limit=15,dumpva=rdi,dumplen=16")
    assert rows[0]["dump_error"] == "invalid_dumplen"
    rows, _ = user(f"{MARK},dump_limit=2GiB,dumpva=rdi,dumplen=16")
    assert payload(rows[0]) == PAYLOAD and read_log()[0]["dump_limit"] == 2 << 30
    rows, _ = user(f"{MARK},report=lite.html,entropy=0,sha256=0,profiler=1,dumpva=rdi,dumplen=16")
    assert "sha256" not in rows[0] and "entropy" not in rows[0]
    start, _, end = read_log()
    assert start["entropy"] is start["sha256"] is False
    assert "exec_map" not in start and "map_slots" not in end
    for name in ("capture", "process_dump", "write_snapshot"):
        assert end["profile"]["stages"][name]["calls"] == 1, name
    # Compare every edge and weight with QEMU's independent dispatch log.
    # This includes indirect calls, returns and thousands of cold loader TBs.
    run(os.getenv("CC", "cc"), "-O2", FIXTURES / "compiler.c", "-o", "compiler")
    run("qemu-x86_64", "-d", "exec,nochain", "-D", "dispatch.log", "-plugin",
        f"./libanchor.so,exec_map=1,map_edges=1,map_limit=65536,map_edge_limit=131072,out={LOG}", "./compiler")
    trace = [int(m[1], 16) for line in Path("dispatch.log").read_text().splitlines()
             if (m := re.search(r"^Trace \d+: .*\[[\da-f]+/([\da-f]+)/", line))]
    events = read_log()
    blocks = {r["id"]: int(r["pc"], 16) for r in events if r["event"] == "exec_block"}
    assert len(trace) > 10 and not events[-1]["map_missed"] and not events[-1]["map_edges_missed"]
    assert Counter(trace) == {blocks[r["id"]]: r["visits"] for r in events if r["event"] == "exec_block"}
    assert Counter(zip(trace, trace[1:])) == {
        (blocks[r["src"]], blocks[r["dst"]]): r["visits"] for r in events if r["event"] == "exec_edge"}
    print("OK  map counters, QEMU dispatch log, transition weights, range breaks, bounded storage and profiling")


def map_system_tests():
    for bits, target in [(32, "system-i386"), (64, "system-x86_64")]:
        arg = f"./libanchor.so,out={LOG},exec_map=1,map_edges=1,guest_bits={bits},profiler=1"
        assemble("context", bits, rom=True, define="CRYPTO_SPACES")
        run(*system_command(target, arg+",map_modules=0,map_from=0x51000,map_to=0x51000"), expected=1)
        events = read_log()
        blocks = [e for e in events if e["event"] == "exec_block"]
        assert {e["cr3"]: e["visits"] for e in blocks} == {"0x1000": 4, "0x4000": 1}, blocks
        assert not any(e["event"] == "exec_edge" for e in events)
        assert not any("module" in e for e in blocks)
        assemble("context", bits, rom=True, define="CRYPTO_ROUND")
        run(*system_command(target, arg+",map_from=0x30000"), expected=1)
        events = read_log()
        mapped = {e["pc"]: e.get("module") for e in events if e["event"] == "exec_block"}
        second = "0x7f8000041000" if bits == 64 else "0x41000"
        assert mapped["0x31000"] == mapped[second] == "demo.dll" and mapped["0x51000"] == "host.exe", mapped
        for case, recover, expected in (("MAP_EARLY", 1, True), ("MAP_EARLY", 0, False),
                                        ("MAP_OTHER_PID", 1, False), ("MAP_AMBIGUOUS", 1, False)):
            assemble("context", bits, rom=True, define=case)
            run(*system_command(target, arg+f",map_from=0x31000,map_to=0x310ff,peb_ttl=0,map_recover={recover}"),
                expected=1)
            events = read_log()
            blocks = {e["pc"]: e for e in events if e["event"] == "exec_block"}
            early = blocks["0x31010"]
            names = [e["process"] for e in events if e["event"] == "exec_space"]
            assert names == (["host.exe"] if case == "MAP_EARLY" else [])
            assert early["pid"] == 1234 and blocks["0x31020"]["module"] == "demo.dll"
            assert ("module_source" in early) == expected and ("module" in early) == expected
            if expected:
                assert early["module"] == "demo.dll" and early["module_source"] == "peb_range"
                assert early["rva"] == "0x1010"
            assert events[-1]["map_recovered"] == expected and events[-1]["map_unknown"] == int(not expected)
        assemble("context", bits, rom=True, define="MAP_EARLY")
        run(*system_command(target, arg+",map_from=0x31000,map_to=0x310ff,peb_ttl=0,"
                            "map_checkpoint=pe-progress.jsonl,map_interval=0,va=0x31020,exit=1"))
        checkpoint = [json.loads(line) for line in Path("pe-progress.jsonl").read_text().splitlines()]
        assert checkpoint[-1]["event"] == "map_checkpoint"
        assert [e["process"] for e in checkpoint if e["event"] == "exec_space"] == ["host.exe"]
        assert not any(e.get("module_source") for e in checkpoint)
        assemble("context", bits, rom=True, define="CRYPTO_HOT")
        for extra, field in [("", "filter_revalidated"), (",crypto_filter_ttl=1ms", "filter_fast")]:
            arg = f"./libanchor.so,out={LOG},crypto=1,crypto_module=excluded.dll,guest_bits={bits},profiler=1"
            run(*system_command(target, arg + extra), expected=1)
            events = read_log()
            assert len(events) == 2 and not events[-1]["crypto_matches"]
            assert events[-1]["profile"][field] > 10000, events[-1]
    print("OK  system maps, CR3 separation, module metadata, strict and timed filter caches")



def crypto_system_tests():
    for bits, target in [(32, "system-i386"), (64, "system-x86_64")]:
        assemble("context", bits, rom=True, define="CRYPTO_ROUND")
        for filters, count in [("", 3), (",crypto_module=DEMO.dll,crypto_process=Host.exe", 2),
                               (",crypto_process=other.exe", 0)]:
            arg = f"./libanchor.so,guest_bits={bits},crypto=1,out={LOG},report=matched.html{filters}"
            run(*system_command(target, arg), expected=1)
            rows = read_log()
            assert rows == report_records("matched.html")
            for setting in filters.strip(",").split(",") if filters else ():
                key, value = setting.split("=")
                assert rows[0][key] == value.casefold()
            assert rows[-1]["crypto_matches"] == len(rows[1:-1]) == count, rows
            for hit in rows[1:-1]:
                assert hit["crypto"]["rule_id"] == "CHACHA.QR32"
                assert hit["process"] == "host.exe" and hit["pid"] == 1234
                assert not filters or hit["module"] == "demo.dll"
                assert hit["rva"] == "0x1019" and hit["cr3"] == "0x1000"
        # Split every instruction, including the calls and mode changes.
        # The path filter must run on the matching guest module.
        for module, count in (("demo.dll", 2), ("missing.dll", 0)):
            arg = (f"./libanchor.so,guest_bits={bits},crypto=1,crypto_cross_tb=1,out={LOG},"
                   f"crypto_module={module},crypto_process=host.exe,crypto_from=0x30000")
            cmd = system_command(target, arg)
            cmd[cmd.index("tcg")] = "tcg,one-insn-per-tb=on"
            run(*cmd, expected=1)
            rows = read_log()
            assert rows[-1]["crypto_path_matches"] == len(rows[1:-1]) == count
            for hit in rows[1:-1]:
                assert hit["crypto"]["path_blocks"] == 12 and hit["module"] == module
                assert hit["cr3"] == "0x1000" and hit["rva"] == "0x1019"
        assemble("context", bits, rom=True, define="CRYPTO_SPACES")
        arg = f"./libanchor.so,guest_bits={bits},crypto=1,out={LOG},peb_walk=0"
        run(*system_command(target, arg), expected=1)
        hits = read_log()[1:-1]
        expected = [hex(0x51019 + 28*i) for i in range(4)]
        assert [x["cr3"] for x in hits] == ["0x1000"]*4 + ["0x4000"]*4 + ["0x1000"], hits
        assert [x["rip"] for x in hits] == expected*2 + [expected[-1]]
        endings = [x["crypto"]["evidence"][-1] for x in hits]
        assert endings[:4] == endings[4:8] and endings[-1]["bytes"] != endings[3]["bytes"]
        assert all(op["rol"] == 7 for op in endings)
        assemble("context", bits, rom=True, define="CRYPTO_RENAME")
        for ttl in ("1s", "0"):
            arg = (f"./libanchor.so,guest_bits={bits},crypto=1,out={LOG},peb_ttl={ttl},"
                   "crypto_module=demo.dll,crypto_process=host.exe")
            run(*system_command(target, arg), expected=1)
            hits = read_log()[1:-1]
            assert len(hits) == 4 and all(h["tid"] == 502 for h in hits), hits
            assert all(h["module"] == "demo.dll" and h["process"] == "host.exe" for h in hits)
    print("OK  32/64-bit profiles, ASLR, process/module filters, address space and code changes")


def report_tests(zstd, checker, browser):
    # Multiple complete Base64 chunks followed by a padded fragment. The
    # payload must occupy exactly the configured budget in the HTML.
    limit = 2 * (192 << 10) + 1
    rows, _ = user(f"{MARK},report=chunks.html,report_bytes={limit},"
                   f"dumpva=rbx,dumplen={limit},regs=0", "repeat")
    parts = [x for x in report_records("chunks.html") if x["event"] == "snapshot_data"]
    assert rows[0]["report_embedded"] and [x["offset"] for x in parts] == [0, 192 << 10, 384 << 10]
    assert b"".join(base64.b64decode(x["data"], validate=True) for x in parts) == payload(rows[0])
    dst = "dir</script><script>unexpected()"
    args = (f"./libanchor.so,{MARK},name=buffer,once=0,report=run.html,out=run.jsonl,"
            f"dumpdir={dst},dumpva=rdi,dumplen=12305,dump.tail=rdi+12288:17,dump.bad=u8(0):4,"
            "diff=pages,page_map=1,watch=rdi,watchlen=12305,history=8,history_after=6")
    if zstd:
        args += ",compress=zstd"
    run("qemu-x86_64", "-plugin", args, "./changes")
    page = Path("run.html").read_text()
    assert "</script><script>unexpected()" not in page and r"\u003c/script>" in page
    assert "http://" not in page.replace("http://www.w3.org/2000/svg", "") and "https://" not in page
    records = report_records("run.html")
    rows = [r for r in records if r["event"] != "snapshot_data"]
    assert rows == [json.loads(line) for line in Path("run.jsonl").read_text().splitlines()]
    chunks = {}
    for r in records:
        if r["event"] != "snapshot_data":
            continue
        data = chunks.setdefault(r["file"], bytearray())
        assert len(data) == r["offset"]
        data += base64.b64decode(r["data"], validate=True)
    for h in (r for r in rows if r["event"] == "anchor_hit"):
        for d in (h, h["dumps"]["tail"]):
            if d.get("stored"):
                assert d["report_embedded"] and chunks[Path(d["dump_path"]).name] == payload(d)
    shutil.rmtree("dir<")  # the report has to work with the entire dump directory gone
    user(f"{MARK},once=0,dumpva=rdi,dumplen=12305,diff=pages,dedup=0,report=empty-delta.html", "changes")
    user(f"{MARK},once=0,dumpva=rdi,dumplen=8192,diff=pages,report=holes.html", "validity")
    assemble("large", 64)
    user(f"{MARK},dumpva=rdi,dumplen=524289,report=chunks.html", "large")
    h, _ = user(f"{MARK},dumpva=rdi,dumplen=16,report=manual.html,report_bytes=0")
    external = h[0]["dump_path"]
    assert h[0]["report_embedded"] is False
    assert not any(r["event"] == "snapshot_data" for r in report_records("manual.html"))
    assert user(f"{MARK},dumpva=rdi,dumplen=16,report=nested/ok.html,report_bytes=16")[0][0]["report_embedded"]
    run("qemu-x86_64", "-plugin",
        f"./libanchor.so,{MARK},report=early.html,dumpva=rdi,dumplen=16,exit=1", "./loop")
    assert [r["event"] for r in report_records("early.html")] == ["plugin_start", "snapshot_data", "anchor_hit"]
    run("qemu-x86_64", "-plugin",
        f"./libanchor.so,{MARK},report=partial.html,history_after=8,exit=1", "./loop")
    tail = report_records("partial.html")[-1]
    assert tail["event"] == "history_after" and not tail["complete"] and tail["reason"] == "exit_on_hit"
    original = Path("source.ini")
    original.write_text("[anchor.one]\nva=0x40\n")
    os.link(original, "alias.ini")
    Path("report.link").symlink_to(original)
    for bad in ("report=", "report=report.link", "out=./same,report=same",
                "report=dumps", "report_bytes=-1", "report=a,control=./a", "report=a,sock=a"):
        rejected(f"{MARK},{bad}")
    rejected("config=source.ini,report=alias.ini")
    assert original.read_text() == "[anchor.one]\nva=0x40\n"
    if checker:
        run(checker, original, "report=never/written.html")
        assert not Path("never").exists()
        run(checker, original, "report=alias.ini", expected=1)
    run("python3", FIXTURES.parents[1] / "tools" / "anchor_report.py", "signals.html", "run.html",
        "map.html", "-o", "bundle.html", "--annotations", "annotations.json")
    assert Path("bundle.html").stat().st_mode & 0o077 == 0
    assert "</script><script>unexpected()" not in Path("bundle.html").read_text()
    report_engine("run.html", "user")
    if browser:
        run("node", FIXTURES.parent / "browser.mjs", external, timeout=50)
        print("OK  Firefox file://, tabs, filters, diff, HTML/JSONL import, attachment and binary download")
    print("OK  offline HTML, restore, comparison, missing/corrupt data, early exit and path collision checks")


def link_tests():
    enter = assemble("flow", 64)
    leave = symbol("flow", "finish")
    first = (f"name=enter,va={enter},once=0,save.buf=rdi,save.len=rcx,save.before=u8(rdi),"
             "enable=leave,dumpva=rdi,dumplen=2")
    second = (f"name=leave,va={leave},enabled=0,once=0,cond=$len>0,dumpva=$buf,dumplen=$len,"
              "value.n=$len,value.old=$before,value.new=u8($buf),dump.header=$buf:1")
    opts = f"peb_walk=0,{first},anchor=new,{second}"
    user(opts + ",report=links.html", "flow")
    for ctl in ("", ",control=link.sock", ",async_write=0"):
        h, stats = user(opts + ctl, "flow")
        assert [x["hits"] for x in stats] == [2, 2] and stats[1]["pending"] == 0
        assert [x["link_depth"] for x in h[:2]] == [1, 2]
        assert [x["linked_hit"] for x in h[2:]] == [2, 1]
        assert [payload(x) for x in h] == [b"AB", b"BB", b"BB", b"B"]
        assert h[3]["values"] == {"n": "0x1", "old": "0x41", "new": "0x42"}
        assert reconstruct([x["dumps"]["header"] for x in h[2:]]) == [b"B", b"B"]
    # Filtered inner returns must not hide an outer call or consume a later stray return.
    for replacement, expected in [("cond=$len==1", 1), ("every=2", 2), ("onchange=1", 2)]:
        h, stats = user(opts.replace("cond=$len>0", replacement), "flow")
        assert stats[1]["hits"] == 1 and stats[1]["pending"] == 0
        assert h[-1]["linked_hit"] == expected and h[-1]["values"]["n"] == hex(expected)
    h, stats = user(opts.replace("cond=$len>0", "cond=u8(0)==0"), "flow")
    assert [s["hits"] for s in stats] == [2, 0]
    assert stats[1]["cond_eval_errors"] == 2 and stats[1]["pending"] == 0
    h, stats = user(opts.replace("cond=$len>0", "count=1"), "flow")
    assert h[-1]["linked_hit"] == 2 and stats[1]["pending"] == 0 and not stats[1]["active"]
    # Chain three anchors. A name with '-' uses braces to disambiguate subtraction.
    last = symbol("flow", "finish_return")
    h, stats = user(f"{first},anchor=new,name=leave,va={leave},enabled=0,once=0,enable=last,"
                    "save.arg-ptr=$buf,save.n=$len,anchor=new,"
                    f"name=last,va={last},enabled=0,once=0,"
                    "dumpva=${arg-ptr},dumplen=$n,value.first=u8(${arg-ptr})", "flow")
    assert [s["hits"] for s in stats] == [2, 2, 2]
    assert [payload(row) for row in h[4:]] == [b"BB", b"B"]
    assert [row["linked_hit"] for row in h[4:]] == [1, 2]
    assert all(row["values"]["first"] == "0x42" for row in h[4:])
    saves = ",".join(f"save.n{i}={i}" for i in range(64))
    h, _ = user(f"va={enter},enable=out,{saves},anchor=new,name=out,va={leave},"
                "enabled=0,value.last=$n63,value.minus=$n63-1", "flow")
    assert h[-1]["values"] == {"last": "0x3f", "minus": "0x3e"}
    rejected(f"va=1,{saves},save.extra=64,enable=end,anchor=new,name=end,va=2")
    rejected("va=1,save.x=0,enable=end,anchor=new,name=end,va=2,value.x=${x")
    h, stats = user(opts.replace("save.before=u8(rdi)", "save.before=u8(0)"), "flow")
    assert stats[0]["save_errors"] == 2 and h[3]["values"]["old"] is None
    h, stats = user(f"{MARK},once=0,onchange=u8(rdi+4099)", "changes")
    assert [r["onchange"] for r in h] == ["0x41", "0x42", "0x41"]
    assert stats[0]["unchanged"] == 3 and h[2]["previous_value"] == "0x42"
    h, stats = user(f"{MARK},once=0,onchange=u8(0)")
    assert not h and stats[0]["change_errors"] == 11
    h, stats = user(f"{MARK},once=0,onchange=rcx,every=2")
    assert [int(r["onchange"], 16) for r in h] == [11, 9, 7, 5, 3, 1]
    run(os.getenv("CC", "cc"), "-O2", "-Wall", "-Wextra", "-no-pie", "-pthread",
        FIXTURES / "links.c", "-o", "links")
    first = f"va={symbol('links', 'enter')},once=0,save.p=rdi,save.tag=rsi,enable=end"
    second = (f"name=end,va={symbol('links', 'leave')},once=0,enabled=0,"
              "dumpva=$p,dumplen=1,value.tag=$tag")
    h, stats = user(first + ",anchor=new," + second, "links")
    assert [s["hits"] for s in stats] == [8, 8] and stats[1]["pending"] == 0
    assert len({r["vcpu"] for r in h}) == 4
    for hit in h[8:]:
        caller = h[hit["linked_hit"] - 1]
        assert caller["vcpu"] == hit["vcpu"]
        assert caller["saved"]["tag"] == hit["values"]["tag"]
        assert payload(hit)[0] == int(caller["saved"]["tag"], 16) + 64
    for bad in ["va=1,enable=missing", "va=1,save.x=0", "name=a,va=1,enable=a",
                "va=1,cond=$bad", "va=1,enable=b,anchor=new,name=b,va=2,cond=$bad",
                "va=1,enable=b,anchor=new,name=b,va=2,enable=a,anchor=new,name=a,va=3,enable=b",
                "va=1,save.x=1,save.x=2", "va=1,onchange=bogus", "va=1,onchange=pid,peb_walk=0"]:
        rejected(bad)
    arg = f"./libanchor.so,out={LOG},{first},watch=rdi,watchlen=1,watch_scope=thread,watch_count=1,anchor=new,{second}"
    run("qemu-x86_64", "-plugin", arg, "./links")
    events = read_log()
    accesses = [x for x in events if x["event"] == "memory_access"]
    assert len(accesses) == 4 and len({x["vcpu"] for x in accesses}) == 4
    assert {int(x["value_hex"], 16) for x in accesses} == {96, 97, 98, 99}
    addr = assemble("limit", 64)
    h, stats = user(f"va={addr},once=0,regs=0,save.n=ecx,enable=out,peb_walk=0,anchor=new,"
                    f"name=out,va={symbol('limit', 'finish')},once=0,enabled=0,regs=0,value.n=$n", "limit")
    assert [s["hits"] for s in stats] == [16386, 1]
    assert stats[0]["link_overflow"] == 1 and not stats[1]["pending"]
    assert h[16383]["link_depth"] == 16384 and h[16384]["link_error"] == "too_many_frames"
    assert h[-2]["link_depth"] == 1 and h[-1]["values"]["n"] == "0x4d"
    print("OK  per-thread LIFO links, saved expressions, changes, cached targets and invalid graphs")


def thread_tests():
    run(os.getenv("CC", "cc"), "-O2", "-Wall", "-Wextra", "-pthread", "-no-pie",
        FIXTURES / "threads.c", "-o", "threads")
    addr = symbol("threads", "marker")
    for graph, live in ((0, ""), (1, ""), (0, ",map_checkpoint=thread.map"), (1, ",map_checkpoint=thread.map")):
        run("qemu-x86_64", "-plugin", f"./libanchor.so,out={LOG},exec_map=1,map_edges={graph},"
            f"map_from={addr},map_to={addr}{live}", "./threads")
        _, block, stats = read_log()
        assert block["pc"] == addr and block["visits"] == 404 and stats["map_edges"] == 0
    base = f"va={addr},peb_walk=0,regs=0"
    for extra, expected in [(",once=0,every=10,every_per_vcpu=1", 44),
                            (",once=0,every=10", 41), (",count=17,every=2,every_per_vcpu=1", 17)]:
        hits, (counts,) = user(base + extra, "threads")
        assert len(hits) == expected
        if expected != 17:
            assert counts["eligible"] == counts["candidates"] == 404
            assert counts["sampled_out"] == 404 - expected
        if expected == 44:
            assert sorted(Counter(h["vcpu"] for h in hits).values()) == [11] * 4
    for extra in ["", ",diff=pages", ",async_write=0", ",queue_bytes=1"]:
        h, stats = user(base + ",count=100,dumpva=rip,dumplen=8,sha256=1" + extra, "threads")
        assert len(h) == 100 and stats[0]["stored"] == 1 and stats[0]["duplicates"] == 99
        assert len({r["sha256"] for r in h}) == 1
        assert len({r["dedup_of"] for r in h if not r["stored"]}) == 1
    arg = f"./libanchor.so,out={LOG},{base},once=0,every=10,every_per_vcpu=1,history=4,history_after=3"
    run("qemu-x86_64", "-plugin", arg, "./threads")
    events = read_log()
    hits = {r["hit"]: r for r in events if r["event"] == "anchor_hit"}
    tails = [r for r in events if r["event"] == "history_after"]
    assert len(tails) == len(hits) == 44
    assert all(t["vcpu"] == hits[t["hit"]]["vcpu"] and len(t["history_after"]) <= 3 for t in tails)
    run(os.getenv("CC", "cc"), "-O2", "-Wall", "-Wextra", "-pthread", "-no-pie",
        FIXTURES / "buffers.c", "-o", "buffers")
    n = (3 << 20) + 17
    expected = {i: hashlib.sha256(bytes(n - 1) + bytes([i])).hexdigest() for i in range(1, 5)}
    for extra in ("", ",history_bytes=0,queue_bytes=4MiB", ",async_write=0"):
        opts = (f"va={symbol('buffers', 'marker')},once=0,regs=0,peb_walk=0,dumpva=rdi,"
                f"dumplen={n},value.last=u8(rdi+{n - 1}),sha256=1,entropy=1{extra}")
        rows, (stats,) = user(opts, "buffers")
        assert len(rows) == 16 and (stats["stored"], stats["duplicates"]) == (4, 12)
        paths = {Path(r["dump_path"]).name: r["sha256"] for r in rows if r["stored"]}
        assert Counter(r["sha256"] for r in rows) == {sha: 4 for sha in expected.values()}
        for r in rows:
            assert r["sha256"] == expected[int(r["values"]["last"], 16)]
            if not r["stored"]:
                assert paths[r["dedup_of"]] == r["sha256"]
    print("OK  four threads, shared and per-vCPU sampling, atomic count, concurrent dedup")


def example_tests():
    for name in ("changes", "flow"):
        shutil.copyfile(FIXTURES.parents[1] / "examples" / f"{name}.ini", "demo.ini")
        run("qemu-x86_64", "-plugin", "./libanchor.so,config=demo.ini", "./" + name)
        rows = [json.loads(line) for line in Path(f"build/{name}.jsonl").read_text().splitlines()]
        records = report_records(f"build/{name}.html")
        assert [x for x in records if x["event"] != "snapshot_data"] == rows
        h = sorted((x for x in rows if x["event"] == "anchor_hit"), key=lambda x: (x["anchor"], x["hit"]))
        if name == "changes":
            assert len(h) == 6 and sum(x["event"] == "memory_access" for x in rows) == 76
            assert h[1]["modified_ranges"] == [{"off": 0x1003, "len": 1}, {"off": 0x3002, "len": 1}]
            assert [x["hit"] for x in h if x.get("checkpoint")] == [1, 4]
            assert reconstruct(h)[1][4099] == 0x42
        else:
            assert len(h) == 4 and [x["linked_hit"] for x in h[2:]] == [2, 1]
            assert h[2]["regs"]["rdi"] == h[2]["regs"]["rcx"] == "0x0"
            assert payload(h[2]) == b"BB" and payload(h[3]) == b"B"
    print("OK  examples/changes.ini and examples/flow.ini")


def lifetime_tests():
    run(os.getenv("CC", "cc"), "-O2", "-Wall", "-Wextra", "-no-pie", "-pthread",
        FIXTURES / "lifetime.c", "-o", "lifetime")
    enter, leave, before_fork = (symbol("lifetime", label) for label in ("enter", "leave", "before_fork"))
    args = (f"./libanchor.so,out={LOG},peb_walk=0,report=lifetime.html,control=lifetime.sock,"
            f"va={enter},once=0,save.ptr=rdi,enable=out,watch=rdi,watchlen=1,watch_scope=thread,"
            f"onchange=1,anchor=new,name=out,va={leave},enabled=0,once=0,dumpva=$ptr,dumplen=1,"
            f"anchor=new,va={before_fork},history=4,history_after=4096")
    run("qemu-x86_64", "-plugin", args, "./lifetime")
    events = read_log()
    accesses = [e for e in events if e["event"] == "memory_access"]
    assert len(accesses) == 80 and all(e["value_hex"] == "22" for e in accesses)
    assert len({e["hit"] for e in accesses}) == 80
    tail, = [e for e in events if e["event"] == "history_after"]
    assert tail["anchor"] == 2 and tail["host_pid"] == events[0]["pid"]
    for row in (e for e in events if e["event"] == "plugin_exit"):
        src, dst, fork = row["anchors"]
        assert src["hits"] == 80 and src["watching"] == src["unchanged"] == 0
        assert dst["hits"] == dst["pending"] == 0 and fork["hits"] == 1
    assert len(report_records("lifetime.html")) == len(events)
    assert not Path("lifetime.sock").exists()
    print("OK  80 successive threads, no stale samples, frames, watches or cross-fork history")


def fork_tests():
    run(os.getenv("CC", "cc"), "-O2", "-Wall", "-Wextra", "-no-pie",
        FIXTURES / "fork.c", "-o", "fork")
    addr = symbol("fork", "marker")
    for mode in [0, 1]:
        opts = (f"va={addr},once=0,control=fork.sock,stack=4096,async_write={mode},"
                f"dumpva=rip,dumplen=8,dumpdir=dumps,out={LOG},report=fork.html,report_bytes=8")
        run("qemu-x86_64", "-plugin", f"./libanchor.so,{opts}", "./fork", timeout=5)
        events = read_log()
        hits = [e for e in events if e["event"] == "anchor_hit"]
        summaries = [e for e in events if e["event"] == "plugin_exit"]
        assert len(hits) == len(summaries) == 2 and not Path("fork.sock").exists()
        processes = {e["host_pid"] for e in hits}
        assert len(processes) == 2 and processes == {e["host_pid"] for e in summaries}
        assert events[0]["pid"] in processes
        child, = [h for h in hits if h["host_pid"] != events[0]["pid"]]
        assert child["dump_path"].endswith(f"-p{child['host_pid']}.bin")
        assert hits[0]["dump_path"] != hits[1]["dump_path"]
        assert payload(hits[0]) == payload(hits[1])
        assert sum(h["report_embedded"] for h in hits) == 1
        assert sum(x["event"] == "snapshot_data" for x in report_records("fork.html")) == 1
    start = symbol("fork", "main")
    for graph, live in ((0, ""), (1, ""), (0, ",map_checkpoint=fork.map"), (1, ",map_checkpoint=fork.map")):
        arg = (f"./libanchor.so,exec_map=1,map_edges={graph},map_from={min(int(start,16),int(addr,16))},"
               f"map_to={max(int(start,16),int(addr,16))},out={LOG},profiler=1,control=fork.sock{live}")
        run("qemu-x86_64", "-plugin", arg, "./fork")
        events = read_log()
        blocks = [e for e in events if e["event"] == "exec_block"]
        assert [e["host_pid"] for e in blocks if e["pc"] == start] == [events[0]["pid"]], blocks
        assert len({e["host_pid"] for e in blocks if e["pc"] == addr}) == 2, blocks
        assert all(e["visits"] == 1 for e in blocks if e["pc"] == addr)
        by_host = {(e["host_pid"], e["id"]) for e in blocks}
        for e in (e for e in events if e["event"] == "exec_edge"):
            assert (e["host_pid"], e["src"]) in by_host and (e["host_pid"], e["dst"]) in by_host
    run("qemu-x86_64", "-plugin", f"./libanchor.so,crypto=1,crypto_cross_tb=1,crypto_path_bytes=1,"
        f"peb_walk=0,control=fork.sock,out={LOG}", "./fork", timeout=10)
    events = read_log()
    exits = [e for e in events if e["event"] == "plugin_exit"]
    parent, = [e for e in exits if e["host_pid"] == events[0]["pid"]]
    child, = [e for e in exits if e["host_pid"] != events[0]["pid"]]
    assert parent["crypto_path_overflow"] > child["crypto_path_overflow"]
    print("OK  fork, independent child writes, paths and maps, JSONL integrity, parent socket lifetime")


def loader_change_tests():
    for bits, target in [(32, "system-i386"), (64, "system-x86_64")]:
        assemble("context", bits, rom=True, define="MUTATE_LIST")
        arg = f"./libanchor.so,out={LOG},guest_bits={bits},{MARK},history_after=1,once=0"
        run(*system_command(target, arg), expected=1)
        tails = [r for r in read_log() if r["event"] == "history_after"]
        assert len(tails) == 7 and all(t["complete"] for t in tails)
        hits, stats = execute(target, f"guest_bits={bits},module=demo.dll,rva=0x1000,"
                              "expect=90??87db,once=0,anchor=new,module=demo.dll,rva=0x1000,"
                              "expect=90ff,once=0")
        assert len(hits) == 3 and stats[1]["expect_mismatch"] == 3
        assert stats[1]["reason"] == "expected_bytes_mismatch"
        for ttl in ("1h", "0"):
            opts = (f"guest_bits={bits},peb_ttl={ttl},{MARK},once=0,regs=0,"
                    "anchor=new,module=demo.dll,rva=0x1000,once=0,regs=0,"
                    f"anchor=new,{MARK},pid=1234,tid=777,regs=0,value.base=process_base")
            hits, stats = execute(target, opts)
            assert [a["hits"] for a in stats] == [7, 3, 1]
            assert [r.get("module") for r in hits[:7]] == [
                "demo.dll", "remo.dll", "demo.dll", None, "demo.dll", None, None]
            assert [r["rip"] for r in hits[7:10]] == ["0x31000", "0x41000", "0x41000"]
            assert hits[-1]["values"]["base"] == "0x50000"
            assert hits[-1]["tid"] == 777 and hits[-1]["pid"] == 1234
        assemble("context", bits, rom=True, define="MANY_MODULES")
        # Rejected thread filters and unchanged values need only the TEB.
        # The one accepted event must still have full module annotations.
        opts = (f"guest_bits={bits},peb_ttl=0,va=0x31000,pid=4321,once=0,"
                "anchor=new,va=0x31000,tid=501,once=0,"
                "anchor=new,va=0x31000,onchange=1,once=0,value.size=module_size")
        hits, stats = execute(target, opts)
        assert [a["hits"] for a in stats] == [0, 0, 1] and stats[2]["unchanged"] == 5
        assert hits[0]["module"] == "demo.dll" and hits[0]["values"]["size"] == "0x2000"
        assert read_log()[-1]["peb_walks"] == 1
        for ttl in ("1h", "0"):
            hits, stats = execute(target, f"guest_bits={bits},peb_ttl={ttl},va=0x31000,"
                                  "once=0,regs=0,anchor=new,module=demo.dll,rva=0x1000,once=0")
            assert [a["hits"] for a in stats] == [6, 4], stats
            assert [h.get("module") for h in hits[:6]] == ["demo.dll"] * 2 + [None] * 2 + ["demo.dll"] * 2
            assert all(h["process"] == "host.exe" for h in hits)
    print("OK  loader rename, relocation, unlink/relink, 387 images, invalid name and IDs without Ldr")


def system_tests():
    addr = assemble("fixture", 32, rom=True)
    for target in ("system-i386", "system-x86_64"):
        base = (f"guest_bits=32,{MARK},once=0,mode=pe,dumpva=edi,entropy=1,sha256=1,"
                f"anchor=new,va={addr},user_only=1,regs=0")
        for ttl in ("", ",peb_ttl=0", ",peb_ttl=10min"):
            hits, summary = execute(target, base + ttl)
            assert [a["hits"] for a in summary] == [3, 0]
            assert hits[0]["pe"]["size_of_image"] == hits[0]["dumped_len"] == 8192
            assert hits[0]["entropy"] == hits[0]["pe"]["entropy"]
            assert payload(hits[0])[:2] == b"MZ"
            mods = [h.get("module") for h in hits]
            assert mods == [None, "demo.dll", "demo.dll"], mods
            assert all(int(h["rva"], 16) == int(addr, 16) - 0xf0000 for h in hits[1:])
            assert read_log()[-1]["peb_walks"] == (3 if ttl == ",peb_ttl=0" else 2)
        print(f"OK  {target}  kernel filtering, PE, empty loader list, cache refresh")

    for bits, target in [(32, "system-i386"), (64, "system-x86_64")]:
        assemble("context", bits, rom=True)
        base = (f"guest_bits={bits},entropy=1,sha256=1,peb_ttl=1h,"
                f"{MARK},once=0,user_only=1,anchor=new,name=entry,module=DEMO.DLL,"
                "rva=0x1000,user_only=1,once=0,mode=pe,dumpva=module_base,"
                "cond=rip==module_base+rva && module_size==0x2000 && pid==1234,"
                "stack=16,value.thread=tid,value.image=process_base,process=HOST.EXE,pid=1234,"
                f"anchor=new,{MARK},module=demo.dll,tid=501,anchor=new,{MARK},pid=4321,"
                "anchor=new,module=demo.dll,rva=0x1000,process=wrong.exe,"
                "anchor=new,module=demo.dll,rva=0x1000,every=2,once=0,"
                "anchor=new,module=demo.dll,rva=0x1000")
        h, stats = execute(target, base)
        assert [s["hits"] for s in stats] == [3, 2, 1, 0, 0, 1, 1], stats
        assert [r["module"] for r in h[:3]] == ["host.exe", "demo.dll", "demo.dll"]
        assert [r["tid"] for r in h[:3]] == [500, 500, 501]
        assert all(r["rva"] == "0x1000" and r["process"] == "host.exe" and
                   r["pid"] == 1234 and int(r["regs"]["cs"], 16) & 3 == 3 for r in h)
        split = system_command(target, f"./libanchor.so,out={LOG},guest_bits={bits},"
                               f"{MARK},once=0,anchor=new,{MARK},cross_tb=0")
        split[split.index("tcg")] = "tcg,one-insn-per-tb=on"
        run(*split, expected=1)
        summary = read_log()[-1]["anchors"]
        assert [a["hits"] for a in summary] == [3, 0]
        assert summary[0]["boundary_checks"] >= 3
        second_base = 0x7f8000040000 if bits == 64 else 0x40000
        assert [r["module_base"] for r in h[3:5]] == ["0x30000", hex(second_base)]
        assert h[4]["rip"] == hex(second_base + 0x1000)
        assert all(r["dump_va"] == r["module_base"] and r["captured_len"] == 8192 for r in h[3:5])
        assert all(r["values"] == {"thread": hex(r["tid"]), "image": "0x50000"} for r in h[3:5])
        assert h[3]["pe"]["magic"] == ("0x20b" if bits == 64 else "0x10b")
        assert h[3]["stack"]["read_len"] == 16 and h[4]["dedup_hit"] == 1
        assert h[5]["tid"] == 501 and h[6]["tid"] == h[7]["tid"] == 500
        assert stats[5]["eligible"] == 2 and stats[5]["sampled_out"] == 1
        h, _ = execute(target, f"guest_bits={bits},module=demo.dll,rva=0x1000,once=0,"
                       "dumpva=module_base,mode=pe,diff=pages,dedup=0,regs=eip")
        assert len(h) == 2 and all(r["baseline"] and r["snapshot_kind"] == "full" for r in h)
        assert h[1]["regs"]["eip"] == "0x41000" and payload(h[0]) == payload(h[1])
        h, stats = execute(target, f"guest_bits={bits},module=demo.dll,rva=0x1000,"
                           "dump.image=module_base:pe,dump.opcode=rip:4,dump.bad=rip:pe")
        named = h[0]["dumps"]
        assert payload(named["image"])[:2] == b"MZ" and len(payload(named["image"])) == 8192
        assert payload(named["opcode"]) == bytes.fromhex("906687db")
        assert named["bad"]["dump_error"] == "invalid_pe_header" and stats[0]["stored"] == 2
        arg = f"./libanchor.so,out={LOG},guest_bits={bits},{MARK},history=32,history_after=2,callstack=8,once=0"
        run(*system_command(target, arg), expected=1)
        events = read_log()
        points = [r for r in events if r["event"] == "anchor_hit"]
        assert len(points) == 3 and all(r["callstack"][0]["module"] == r["module"] for r in points)
        assert any(p.get("module") == "host.exe" for p in points[1]["history"])
        assert len([r for r in events if r["event"] == "history_after"]) == 3
        for scope in ("process", "thread"):
            arg = (f"./libanchor.so,out={LOG},guest_bits={bits},{MARK},watch=0x29000,"
                   f"watchlen=1,watch_scope={scope},user_only=1")
            run(*system_command(target, arg), expected=1)
            events = [r for r in read_log() if r["event"] == "memory_access"]
            assert [r["tid"] for r in events] == ([500, 500, 501] if scope == "process" else [500, 500])
            assert [r["module"] for r in events[:2]] == ["host.exe", "demo.dll"]
            assert all(r["pid"] == 1234 and r["rva"] == "0x1004" and r["value_hex"] == "42" for r in events)
            if scope == "process":
                assert events[-1]["rip"] == hex(second_base + 0x1004)
        for report, tid in (("first", 500), ("second", 501)):
            execute(target, f"guest_bits={bits},module=demo.dll,rva=0x1000,tid={tid},"
                    f"regs=rip,dumpva=module_base,mode=pe,report={report}.html")
        report_engine("first.html", "system")
        print(f"OK  {bits}-bit ring 3, module+RVA relocation, process/PID/TID, expressions and PE")

    h, stats = execute("system-x86_64", "module=demo.dll,rva=0x1000,tid=500,enable=end,"
                       "anchor=new,name=end,enabled=0,module=demo.dll,rva=0x1000,tid=501")
    assert len(h) == 1 and stats[1]["no_frame"] == 1 and stats[1]["reason"] == "different_thread"

    # A full ring of high-address module records is larger than a typical
    # Unix socket send buffer. A stalled pause peer must not hang the guest.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind("slow.sock")
        listener.listen()
        opts = ("guest_bits=64,module=demo.dll,rva=0x1000,tid=501,history=4096,"
                "pause=1,sock=slow.sock,regs=0")
        h, _ = execute("system-x86_64", opts)
        assert len(h) == 1 and len(h[0]["history"]) == 4096 and h[0]["pause_requested"]
        assert sum(x.get("rva") == "0x1100" for x in h[0]["history"]) >= 4090
        listener.settimeout(3)
        with listener.accept()[0] as peer:
            assert peer.recv(1) == b"{"
    Path("slow.sock").unlink()
    print("OK  full 4096-block history and stalled notification reader")

    shutil.copyfile(FIXTURES.parents[1] / "examples" / "windows.ini", "example.ini")
    h, summary = execute("system-x86_64", f"config=example.ini,out={LOG}")
    assert [s["hits"] for s in summary] == [1, 0]
    assert h[0]["name"] == "image" and h[0]["module"] == "demo.dll"
    assert h[0]["values"] == {"thread": "0x1f4", "image_size": "0x2000"}
    assert h[0]["stack"]["read_len"] == 64 and payload(h[0])[:2] == b"MZ"
    print("OK  examples/windows.ini")
    system_control_test()

    assemble("context", 64, rom=True, define="MANY_TIDS")
    arg = (f"./libanchor.so,out={LOG},module=host.exe,rva=0x1000,onchange=1,once=0,regs=0,"
           "watch=0x29000,watchlen=1,watch_scope=thread")
    run(*system_command("system-x86_64", arg), expected=1)
    events = read_log()
    hits = [e for e in events if e["event"] == "anchor_hit"]
    stats = events[-1]["anchors"][0]
    assert [e["tid"] for e in hits] == list(range(1, 4099)) + [1]
    assert stats["unchanged"] == 1 and stats["watching"] == 64
    assert stats["watch_errors"] == 4098 - 64 and stats["watch_events"] == 66
    assert hits[64]["watch_error"] == "too_many_ranges"
    assert "watch_error" not in hits[-1] and hits[-1]["watch_shadow"]
    print("OK  KERNEL_GS_BASE, 4098 thread IDs, change eviction and saturated watch table")


def system_control_test():
    # The 64-bit context ROM is still installed. Enable the first anchor
    # before the first guest instruction, then let the VM resume over QMP.
    LOG.unlink(missing_ok=True)
    arg = (f"./libanchor.so,out={LOG},control=control.sock,dumpdir=dumps,name=image,"
           "module=demo.dll,rva=0x1000,enabled=0,user_only=1,mode=pe,dumpva=module_base")
    cmd = system_command("system-x86_64", arg) + ["-S", "-qmp", "stdio"]
    with sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE) as guest:
        try:
            assert select.select([guest.stdout], [], [], 5)[0], "no QMP greeting"
            greeting = guest.stdout.readline()
            assert greeting and "QMP" in json.loads(greeting), greeting
            # QEMU can send its greeting before plugin installation finishes.
            guest.stdin.write(b'{"execute":"qmp_capabilities"}\n')
            guest.stdin.flush()
            assert select.select([guest.stdout], [], [], 5)[0], "no QMP response"
            assert "return" in json.loads(guest.stdout.readline())
            assert not command("stats image")["anchors"][0]["active"]
            assert command("enable image")["anchors"][0]["active"]
            guest.stdin.write(b'{"execute":"cont"}\n')
            guest.stdin.flush()
            assert guest.wait(timeout=10) == 1, guest.stderr.read()
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait()
    _, hit, summary = read_log()
    assert hit["rip"] == "0x31000" and payload(hit)[:2] == b"MZ"
    assert summary["anchors"][0]["stored"] == 1 and not Path("control.sock").exists()
    print("OK  control socket with a paused VM and QMP resume")


def command(line):
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(4)
        channel.connect("control.sock")
        channel.sendall((line + "\n").encode())
        with channel.makefile("rb") as stream:
            return json.loads(stream.readline())


def wait_for_stat(field, minimum):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        status = command("stats 0")["anchors"][0]
        if status[field] >= minimum:
            return status
        time.sleep(0.005)
    raise AssertionError((field, minimum, status))


def ready(guest):
    assert select.select([guest.stdout], [], [], 5)[0], "guest timed out"
    if guest.stdout.read(1) != b"Q":
        raise RuntimeError(guest.stderr.read().decode())


def step(guest):
    guest.stdin.write(b"!")
    guest.stdin.flush()
    ready(guest)


def interactive(opts, test):
    LOG.unlink(missing_ok=True)
    arg = f"./libanchor.so,out={LOG},control=control.sock,{opts}"
    with sp.Popen(["qemu-x86_64", "-plugin", arg, "./control"],
                  stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE) as guest:
        try:
            ready(guest)
            assert Path("control.sock").stat().st_mode & 0o777 == 0o600
            test(guest)
            guest.stdin.close()
            assert guest.wait(timeout=5) == 0, guest.stderr.read()
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait()
    assert not Path("control.sock").exists()
    return read_log()


def control_tests():
    assemble("control", 64)

    def standalone(guest):
        assert command("checkpoint")["error"] == "checkpoint_disabled"
        for cmd in ("stats", "stats all", "why *"):
            reply = command(cmd)
            assert reply["ok"] and not reply["anchors"]
        for cmd in ("stats missing", "enable all", "why 0"):
            assert command(cmd)["error"] == "unknown_anchor"
        step(guest)

    interactive("exec_map=1", standalone)
    interactive("crypto=1", standalone)

    def highest(guest):
        assert len(command("stats all")["anchors"]) == 64
        assert command("why 63")["anchors"][0]["reason"] == "disabled"
        assert not command("stats 64")["ok"]
        step(guest)
        assert command("enable high")["anchors"][0]["active"]
        step(guest)
        status = command("stats 63")["anchors"][0]
        assert status["id"] == 63 and status["hits"] == 1
        assert command("stats 31")["anchors"][0]["hits"] == 0
        assert command("reset 63")["anchors"][0]["hits"] == 0
        step(guest)
        assert command("disable high")["anchors"][0]["hits"] == 1

    events = interactive("va=0xdeadbeef," * 63 + f"anchor=new,name=high,{MARK},enabled=0,"
                         "history=1,history_after=1,watch=rdi,watchlen=1,watch_count=1", highest)
    for event in ("anchor_hit", "memory_access", "history_after"):
        records = [r for r in events if r["event"] == event]
        assert [(r["anchor"], r["generation"]) for r in records] == [(63,0),(63,1)], records
        if event == "anchor_hit":
            assert records[0]["history"]
    print("OK  anchor 63, independent control by name and ID, watches and history in both directions")

    path = Path("progress/latest.jsonl")

    def snapshot(file=path):
        assert file.stat().st_mode & 0o777 == 0o600
        data = [json.loads(line) for line in file.read_text().splitlines()]
        assert data[0]["map_snapshot"] and data[-1]["event"] == "map_checkpoint" and data[-1]["partial"]
        assert not any(e["event"] == "plugin_exit" for e in data)
        blocks = {e["id"]: e for e in data if e["event"] == "exec_block"}
        edges = [e for e in data if e["event"] == "exec_edge"]
        assert blocks and all(e["src"] in blocks and e["dst"] in blocks and e["visits"] for e in edges)
        count = sum(b["visits"] for b in blocks.values())
        if data[0]["map_edges"]:
            assert sum(e["visits"] for e in edges) == count-1
        return count

    def manual(guest):
        assert command("checkpoint all")["error"] == "unexpected_argument"
        assert command("checkpoint")["map_checkpoints"] == 1
        before = snapshot()
        step(guest)
        assert command("checkpoint")["map_checkpoints"] == 2
        assert snapshot() > before
        # A failed atomic replacement must retain the previous good file.
        path.parent.rename("preserved")
        path.parent.write_text("not a directory")
        assert command("checkpoint")["error"] == "checkpoint_failed"
        assert command("stats")["map_checkpoint_errors"] == 1
        path.parent.unlink()
        Path("preserved").rename(path.parent)
        assert snapshot() > before

    opts = f"exec_map=1,map_edges=1,map_checkpoint={path}"
    records = interactive(opts+",map_interval=0", manual)
    assert records[-1]["map_checkpoints"] == 2 and records[-1]["map_checkpoint_errors"] == 1
    assert sum(e["visits"] for e in records if e["event"] == "exec_block") > snapshot()
    path.unlink()

    # Simulate a crash after a timer tick. The preceding complete checkpoint
    # must be readable even though no atexit callback can run.
    with sp.Popen(["qemu-x86_64", "-plugin", f"./libanchor.so,{opts},map_interval=100ms,out={LOG}",
                   "./control"], stdin=sp.PIPE, stdout=sp.PIPE) as guest:
        try:
            ready(guest)
            step(guest)
            deadline = time.monotonic()+5
            while not path.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert snapshot() > 0
        finally:
            guest.kill()
            guest.wait(timeout=5)
    assert snapshot() > 0
    assert [json.loads(line)["event"] for line in LOG.read_text().splitlines()] == ["plugin_start"]
    path.unlink()
    run("qemu-x86_64", "-plugin", f"./libanchor.so,exec_map=1,map_checkpoint={path},"
        f"map_interval=0,out={LOG},{MARK},exit=1", "./loop")
    assert snapshot() > 0
    print("OK  map-only stats, atomic manual/periodic checkpoints, SIGKILL and exit-on-hit")

    def toggle(guest):
        live = command("stats")
        assert not live["anchors"][0]["active"] and "translate" in live["profile"]["stages"]
        assert command("why test")["anchors"][0]["reason"] == "disabled"
        assert command("disable")["error"] == "missing_anchor"
        assert command("enable missing")["error"] == "unknown_anchor"
        assert command("unknown all")["error"] == "unknown_command"
        step(guest)  # translate the marker while its anchor is disabled
        assert command("enable test")["anchors"][0]["active"]
        step(guest)
        step(guest)
        assert command("disable 0")["anchors"][0]["hits"] == 1
        step(guest)
        assert command("stats test")["anchors"][0]["hits"] == 1
        assert command("enable all")["ok"]
        step(guest)
        assert not command("stats 0")["anchors"][0]["active"]
        assert command("why")["anchors"][0]["reason"] == "count_exhausted"
        step(guest)
        assert command("stats")["anchors"][0]["hits"] == 2
        state = command("reset test")["anchors"][0]
        assert state["generation"] == 1 and state["hits"] == 0 and state["active"]
        step(guest)
        assert wait_for_stat("stored", 1)["hits"] == 1
        assert command("disable test")["ok"]
        state = command("reset test")["anchors"][0]
        assert not state["active"] and not state["enabled"] and state["generation"] == 2
        step(guest)
        assert command("stats test")["anchors"][0]["hits"] == 0

    events = interactive(f"profiler=1,dumpdir=dumps,name=test,{MARK},enabled=0,count=2,every=2,"
                         "every_per_vcpu=1,dumpva=rdi,dumplen=16,dump.head=rdi:4,diff=pages", toggle)
    hits = events[1:-1]
    assert [(h["generation"], h["hit"]) for h in hits] == [(0, 1), (0, 2), (1, 1)]
    assert hits[0]["stored"] and hits[1]["dedup_skipped"] and hits[2]["stored"]
    assert hits[0]["baseline"] and hits[2]["baseline"]
    assert hits[1]["dumps"]["head"]["dedup_skipped"] and hits[2]["dumps"]["head"]["baseline"]
    assert events[-1]["anchors"][0]["hits"] == 0

    def armed(guest):
        step(guest)
        step(guest)
        state = command("why 0")["anchors"][0]
        assert state["watching"] == 1 and state["watch_events"] == 2
        assert state["reason"] == "watch_armed"
        assert not command("unwatch 0")["anchors"][0]["watching"]
        step(guest)
        assert command("stats")["anchors"][0]["watch_events"] == 2
        assert command("reset all")["anchors"][0]["watch_events"] == 0
        step(guest)
        assert command("disable 0")["anchors"][0]["watching"] == 0

    events = interactive(f"{MARK},watch=rdi,watchlen=1", armed)
    assert [r["generation"] for r in events if r["event"] == "memory_access"] == [0, 0, 1]

    def reset_flow(guest):
        state = command("why leave")["anchors"][0]
        assert not state["active"] and state["reason"] == "waiting_for_source"
        step(guest)
        step(guest)
        state = command("stats leave")["anchors"][0]
        assert state["pending"] == 1 and state["active"]
        assert command("why enter")["anchors"][0]["unchanged"] == 1
        command("reset enter")
        assert not command("stats leave")["anchors"][0]["pending"]
        step(guest)
        assert command("disable leave")["anchors"][0]["pending"] == 0
        command("reset all")
        assert command("why leave")["anchors"][0]["reason"] == "disabled"
        command("enable leave")
        step(guest)
        assert command("stats leave")["anchors"][0]["pending"] == 1
        assert command("reset leave")["anchors"][0]["pending"] == 0

    events = interactive(f"name=enter,{MARK},once=0,onchange=rdi,history=2,history_after=1024,"
                         "enable=leave,save.p=rdi,anchor=new,name=leave,enabled=0,va=0x40", reset_flow)
    hits = [e for e in events if e["event"] == "anchor_hit"]
    tails = [e for e in events if e["event"] == "history_after"]
    assert [e["generation"] for e in hits] == [0, 1, 2]
    assert [e["generation"] for e in tails] == [0, 1, 2]
    assert all(t["reason"] == "reset" and not t["complete"] for t in tails[:2])

    def retry(guest):
        # Remove the directory after install. Return it while the writer
        # still owns the original buffer, without another guest hit.
        Path("transient").rmdir()
        step(guest)
        wait_for_stat("write_retries", 1)
        Path("transient").mkdir()
        state = wait_for_stat("stored", 1)
        assert state["hits"] == 1 and state["write_errors"] == 0

    events = interactive(f"dumpdir=transient,{MARK},dumpva=rdi,dumplen=16,"
                         "retry_ms=100,write_retries=5", retry)
    assert len(events) == 3 and events[1]["write_attempts"] > 1 and payload(events[1]) == PAYLOAD

    def fail_then_recover(guest):
        Path("recover").rmdir()
        step(guest)
        wait_for_stat("write_errors", 1)
        Path("recover").mkdir()
        step(guest)
        wait_for_stat("stored", 1)

    events = interactive(f"dumpdir=recover,{MARK},dumpva=rdi,dumplen=16,diff=pages,"
                         "count=2,write_retries=0", fail_then_recover)
    assert events[1]["dump_error"] == "write_file_failed" and events[1]["write_errno"] > 0
    assert events[2]["baseline"] and events[2]["stored"] and payload(events[2]) == PAYLOAD

    # Legacy sock= remains an outgoing notification with an optional ack.
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind("notify.sock")
        listener.listen()
        listener.settimeout(4)
        notifications = []

        def notify(guest):
            for _ in range(2):
                guest.stdin.write(b"!")
                guest.stdin.flush()
                with listener.accept()[0] as peer:
                    peer.settimeout(4)
                    with peer.makefile("rb") as stream:
                        event = json.loads(stream.readline())
                    assert event["pause_requested"]
                    if event["stored"]:
                        assert payload(event) == PAYLOAD
                    notifications.append(event)
                    peer.sendall(b"ok")
                ready(guest)

        events = interactive(f"dumpdir=dumps,{MARK},count=2,dumpva=rdi,dumplen=16,"
                             "pause=1,sock=notify.sock", notify)
        assert events[1:-1] == notifications and notifications[1]["dedup_skipped"]
    Path("notify.sock").unlink()

    # exit=1 is an intentional early termination, so no plugin_exit event.
    run("qemu-x86_64", "-plugin", f"./libanchor.so,out={LOG},dumpdir=dumps,{MARK},"
        "dumpva=rdi,dumplen=16,control=control.sock,exit=1", "./loop")
    early = [json.loads(line) for line in LOG.read_text().splitlines()]
    assert len(early) == 2 and payload(early[1]) == PAYLOAD and not Path("control.sock").exists()
    print("OK  live toggle and reset, transient write retries, recovery, pause/ack and early exit")


def large_map_test():
    """Validate both sides of the inline/linux-user overflow boundary."""
    first = int(assemble("maplarge", 64), 16)
    start, repeat, finish = (int(symbol("maplarge", name), 16) for name in ("_start", "repeat", "finish"))
    assert repeat == first + 2 * 65544
    opts = f"./libanchor.so,out={LOG},exec_map=1,map_edges=1,map_limit=16777216,map_edge_limit=33554432"
    run("qemu-x86_64", "-plugin", opts, "./maplarge", timeout=60)
    addresses, pairs = {}, set()
    with LOG.open() as stream:
        for line in stream:
            row = json.loads(line)
            if row["event"] == "exec_block":
                pc = int(row["pc"], 16)
                assert row["id"] not in addresses
                addresses[row["id"]] = pc
                assert row["visits"] == (1 if pc in (start, finish) else 2), row
            elif row["event"] == "exec_edge":
                src, dst = addresses[row["src"]], addresses[row["dst"]]
                assert (src, dst) not in pairs
                pairs.add((src, dst))
                if src in (start, repeat):
                    assert row["visits"] == 1
                    assert dst in ((first,) if src == start else (first, finish))
                else:
                    assert dst == src + 2 and row["visits"] == 2, row
    assert row["event"] == "plugin_exit" and not row["map_missed"] and not row["map_edges_missed"]
    assert len(addresses) == len(pairs) == row["map_slots"] == row["map_edges"] == 65547
    assert set(addresses.values()) == {start, finish, repeat, *range(first, repeat, 2)}
    print("OK  65,547 unique blocks and edges across the inline counter boundary")


def large_test():
    """Optional dump beyond the default 512 MiB limit. Verify the entire file without a second large allocation."""
    assemble("large", 64)
    size = 544 << 20
    refused, _ = user(f"{MARK},regs=0,dumpva=rdi,dumplen={size}", "large")
    assert refused[0]["dump_error"] == "invalid_dumplen"
    h, stats = user(f"{MARK},regs=0,dumpva=rdi,dumplen={size},dump_limit=544MiB,compress=zstd,"
                    "queue_bytes=1MiB,history_bytes=0,sha256=1", "large")
    row, = h
    assert row["captured_len"] == row["dumped_len"] == size
    assert row["zero_holes_count"] == 18 and row["zero_holes_truncated"]
    assert row["zero_holes_bytes"] == 17 * 4096 + (17 << 20)
    assert row["read_len"] == size - row["zero_holes_bytes"]
    assert len(missing_pages(row)) == 17 + (17 << 20) // 4096
    assert len(row["zero_holes"]) == 16 and stats[0]["partial_reads"] == 1
    assert read_log()[-1]["queue_peak_bytes"] == 0
    digest = hashlib.sha256()
    with sp.Popen(["zstd", "-qdc", row["dump_path"]], stdout=sp.PIPE) as stream:
        for i in range(size >> 20):
            block = stream.stdout.read(1 << 20)
            digest.update(block)
            expected = bytearray(1 << 20)
            if i == 0:
                expected[0] = 0x51
            elif i == 18:
                expected[0] = 0x4d
            elif i == (size >> 20) - 1:
                expected[-1] = 0x5a
            assert block == expected, i
        assert not stream.stdout.read(1) and stream.wait(timeout=10) == 0
    assert digest.hexdigest() == row["sha256"]
    print("OK  544 MiB Zstd round trip, 17 MiB unmapped gap, truncated hole list")


def benchmark():
    assemble("throughput", 64)
    opts = f"{MARK},regs=0,peb_walk=0,once=0,async_write=1,dedup=1,dumpva=rdi,dumplen=0x1000000"
    samples = {"": [], ",sha256=1": [], ",entropy=1": [], ",sha256=1,entropy=1": []}
    elapsed = {key: [] for key in samples}
    for _ in range(3):
        for extra, values in samples.items():
            with tempfile.TemporaryDirectory(dir=".") as d:
                start = time.monotonic_ns()
                run("qemu-x86_64", "-plugin", f"./libanchor.so,out={LOG},dumpdir={d},{opts}{extra}",
                    "./throughput", timeout=30)
                elapsed[extra].append((time.monotonic_ns() - start) / 1e6)
                events = [json.loads(line) for line in LOG.read_text().splitlines()]
                assert events[-1]["event"] == "plugin_exit"
                hits = sorted(events[1:-1], key=lambda h: h["hit"])
                assert len(hits) == 8 and hits[0]["stored"]
                assert all(r["dedup_skipped"] for r in hits[1:])
                assert Path(hits[0]["dump_path"]).stat().st_size == 1 << 24
                values.extend((y["ts"] - x["ts"]) / 1000 for x, y in zip(hits[1:], hits[2:]))
    print("16 MiB, eight hits/run. Medians of 18 repeat intervals and 3 complete runs.")
    for extra, v in samples.items():
        print(f"    {extra[1:] or 'default':22s}  interval {statistics.median(v):6.2f} ms  "
              f"full run {statistics.median(elapsed[extra]):7.2f} ms")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=Path("anchor.c"),
                        help="anchor.c or a prebuilt plugin .so")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--system-only", action="store_true")
    group.add_argument("--user-only", action="store_true")
    group.add_argument("--bench-only", action="store_true")
    compression = parser.add_mutually_exclusive_group()
    compression.add_argument("--with-zstd", dest="zstd", action="store_true")
    compression.add_argument("--no-zstd", dest="zstd", action="store_false")
    parser.set_defaults(zstd=None)
    parser.add_argument("--large", action="store_true", help="verify 65,547 map entries and a sparse 544 MiB Zstd dump")
    parser.add_argument("--bench", action="store_true", help="time repeated 16 MiB captures")
    parser.add_argument("--browser", action="store_true", help="exercise the HTML viewer in headless Firefox")
    parser.add_argument("--coverage", action="store_true", help="build anchor.c with GCC and measure coverage")
    parser.add_argument("--checker", type=Path, help="path to anchor-check")
    args = parser.parse_args()
    if args.browser and (args.system_only or args.bench_only or not shutil.which("node") or not shutil.which("firefox")):
        parser.error("--browser requires the user-mode suite, Node.js 22+ and Firefox")
    if not __debug__:
        parser.error("Run Python without -O so assertions are enabled")
    src = args.source.resolve(strict=True)
    checker = args.checker.resolve(strict=True) if args.checker else None
    if args.coverage and (src.suffix != ".c" or checker or args.bench or args.bench_only):
        parser.error("--coverage builds its own plugin and checker from anchor.c, without benchmarks")
    original = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="anchor-check-") as work:
        try:
            os.chdir(work)
            build(src, args.zstd, args.coverage)
            if args.coverage:
                checker = Path.cwd() / "anchor-check"
                run(checker, "--help")
            if not (args.system_only or args.bench_only):
                user_tests()
                stride_tests()
                expression_tests()
                boundary_tests(checker)
                guard_tests()
                hole_tests()
                config_tests()
                zstd = snapshot_tests(args.zstd)
                trace_tests()
                watch_tests()
                multiple_dumps()
                repeat_tests()
                pattern_tests()
                patch_tests()
                link_tests()
                crypto_tests(checker)
                path_tests(checker)
                execution_map_tests(checker)
                report_tests(zstd, checker, args.browser)
                write_failure_tests()
                example_tests()
                thread_tests()
                fork_tests()
                lifetime_tests()
                control_tests()
            if not (args.user_only or args.bench_only):
                system_tests()
                loader_change_tests()
                crypto_system_tests()
                map_system_tests()
            if args.large:
                large_map_test()
                large_test()
            if args.bench or args.bench_only:
                benchmark()
            if args.coverage:
                print_coverage(src)
        finally:
            os.chdir(original)


if __name__ == "__main__":
    main()
