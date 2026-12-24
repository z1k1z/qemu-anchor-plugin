#!/usr/bin/env python3
"""Build a test guest in a temporary directory and verify actual QEMU plugin events."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import select
import shlex
import shutil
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


def build(src, zstd):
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
    run(os.getenv("CC", "cc"), "-std=gnu11", "-O2", "-fPIC", "-shared", "-Wall", "-Wextra",
        *defines, src, "-o", "libanchor.so", *flags, "-lm")


def symbol(name, label):
    return next(hex(int(s.split()[0], 16)) for s in run("nm", name).splitlines()
                if s.endswith(" " + label))


def assemble(name, bits, rom=False):
    defs = ["--defsym", "LONG_MODE=1"] if bits == 64 and rom else []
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
    h, _ = user(",".join([f"va={addr},regs=0"] * 32))
    assert len(h) == 32 and h[-1]["anchor"] == 31
    rejected(",".join([f"va={addr}"] * 33))
    run("qemu-x86_64", "-d", "plugin", "-D", "trace.log", "-plugin",
        f"./libanchor.so,{MARK},regs=0", "./loop")
    trace = [json.loads(line) for line in Path("trace.log").read_text().splitlines()]
    assert [row["event"] for row in trace] == ["plugin_start", "anchor_hit", "plugin_exit"]
    print("OK  conditions, short-circuit evaluation, timing, masks, 32 anchors and -d plugin")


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
    assert h[5]["dump_error"] == "read_memory_failed" and stats[5]["read_errors"] == 1
    assert not h[5]["stored"] and h[5]["read_len"] == 0
    h, _ = user(f"{MARK},dumpva=rsi,dumplen=8192,holes=legacy,"
                f"anchor=new,{MARK},dumpva=rdi,dumplen=8192,holes=trim", "holes")
    assert h[0]["dump_error"] == "read_memory_failed" and payload(h[1]) == a
    print("OK  leading, middle, trailing and unaligned holes, total failure, legacy policy")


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
    for opts in ["va=1,every=0", "sig=9?", "sig=" + "01" * 129, "guest_bits=48,va=1",
                 "va=0,dumpva=rdi", "va=1,cond=bad_reg", "va=1,mode=pe", "va=1,cond=(1",
                 "rva=1", "module=test.dll,rva=0,peb_walk=0", "va=1,regs=foo:rax",
                 "va=1,stack=4097", "va=1,value.x=rax,value.x=eax", "va=1,name=all",
                 "va=1,name=x,anchor=new,name=x,va=2", "va=1,queue_bytes=10xyz",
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


def thread_tests():
    run(os.getenv("CC", "cc"), "-O2", "-Wall", "-Wextra", "-pthread", "-no-pie",
        FIXTURES / "threads.c", "-o", "threads")
    addr = symbol("threads", "marker")
    base = f"va={addr},peb_walk=0,regs=0"
    for extra, expected in [(",once=0,every=10,every_per_vcpu=1", 44),
                            (",once=0,every=10", 41), (",count=17,every=2,every_per_vcpu=1", 17)]:
        hits, _ = user(base + extra, "threads")
        assert len(hits) == expected
        if expected == 44:
            assert sorted(Counter(h["vcpu"] for h in hits).values()) == [11] * 4
    for extra in ["", ",diff=pages", ",async_write=0", ",queue_bytes=1"]:
        h, stats = user(base + ",count=100,dumpva=rip,dumplen=8,sha256=1" + extra, "threads")
        assert len(h) == 100 and stats[0]["stored"] == 1 and stats[0]["duplicates"] == 99
        assert len({r["sha256"] for r in h}) == 1
        assert len({r["dedup_of"] for r in h if not r["stored"]}) == 1
    print("OK  four threads, shared and per-vCPU sampling, atomic count, concurrent dedup")


def fork_tests():
    run(os.getenv("CC", "cc"), "-O2", "-Wall", "-Wextra", "-no-pie",
        FIXTURES / "fork.c", "-o", "fork")
    addr = symbol("fork", "marker")
    for mode in [0, 1]:
        opts = (f"va={addr},once=0,control=fork.sock,stack=4096,async_write={mode},"
                f"dumpva=rip,dumplen=8,dumpdir=dumps,out={LOG}")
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
    print("OK  fork, independent child writes, JSONL integrity, parent socket lifetime")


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
        print(f"OK  {bits}-bit ring 3, module+RVA relocation, process/PID/TID, expressions and PE")

    shutil.copyfile(FIXTURES.parents[1] / "examples" / "windows.ini", "example.ini")
    h, summary = execute("system-x86_64", f"config=example.ini,out={LOG}")
    assert [s["hits"] for s in summary] == [1, 0]
    assert h[0]["name"] == "image" and h[0]["module"] == "demo.dll"
    assert h[0]["values"] == {"thread": "0x1f4", "image_size": "0x2000"}
    assert h[0]["stack"]["read_len"] == 64 and payload(h[0])[:2] == b"MZ"
    print("OK  examples/windows.ini")
    system_control_test()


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

    def toggle(guest):
        assert not command("stats")["anchors"][0]["active"]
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

    events = interactive(f"dumpdir=dumps,name=test,{MARK},enabled=0,count=2,every=2,"
                         "every_per_vcpu=1,dumpva=rdi,dumplen=16,diff=pages", toggle)
    hits = events[1:-1]
    assert [(h["generation"], h["hit"]) for h in hits] == [(0, 1), (0, 2), (1, 1)]
    assert hits[0]["stored"] and hits[1]["dedup_skipped"] and hits[2]["stored"]
    assert hits[0]["baseline"] and hits[2]["baseline"]
    assert events[-1]["anchors"][0]["hits"] == 0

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


def large_test():
    """Optional real 512 MiB limit test. Verify the entire file without a second large allocation."""
    assemble("large", 64)
    size = 512 << 20
    h, stats = user(f"{MARK},regs=0,dumpva=rdi,dumplen={size},compress=zstd,"
                    "queue_bytes=1MiB,history_bytes=0,sha256=1", "large")
    row, = h
    assert row["captured_len"] == row["dumped_len"] == size
    assert row["zero_holes_count"] == 18 and row["zero_holes_truncated"]
    assert row["zero_holes_bytes"] == 17 * 4096 + (17 << 20)
    assert row["read_len"] == size - row["zero_holes_bytes"]
    assert len(row["zero_holes"]) == 16 and stats[0]["partial_reads"] == 1
    assert read_log()[-1]["queue_peak_bytes"] == 0
    digest = hashlib.sha256()
    with sp.Popen(["zstd", "-qdc", row["dump_path"]], stdout=sp.PIPE) as stream:
        for i in range(512):
            block = stream.stdout.read(1 << 20)
            digest.update(block)
            expected = bytearray(1 << 20)
            if i == 0:
                expected[0] = 0x51
            elif i == 18:
                expected[0] = 0x4d
            elif i == 511:
                expected[-1] = 0x5a
            assert block == expected, i
        assert not stream.stdout.read(1) and stream.wait(timeout=10) == 0
    assert digest.hexdigest() == row["sha256"]
    print("OK  512 MiB Zstd round trip, 17 MiB unmapped gap, truncated hole list")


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
    parser.add_argument("--large", action="store_true", help="verify a sparse 512 MiB Zstd dump")
    parser.add_argument("--bench", action="store_true", help="time repeated 16 MiB captures")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run Python without -O so assertions are enabled")
    src = args.source.resolve(strict=True)
    original = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="anchor-check-") as work:
        try:
            os.chdir(work)
            build(src, args.zstd)
            if not (args.system_only or args.bench_only):
                user_tests()
                hole_tests()
                config_tests()
                snapshot_tests(args.zstd)
                thread_tests()
                fork_tests()
                control_tests()
            if not (args.user_only or args.bench_only):
                system_tests()
            if args.large:
                large_test()
            if args.bench or args.bench_only:
                benchmark()
        finally:
            os.chdir(original)


if __name__ == "__main__":
    main()
