#!/usr/bin/env python3
"""Boot a disposable, offline WinPE test from a local read-only installer ISO.
Requires QEMU x86-64 TCG, a PC BIOS and installation media supplied by the
operator. No virtual hard disk, host directory, clipboard or NIC is attached.
"""
import argparse
from array import array
from collections import Counter
import json
import os
import re
import shutil
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time


class Monitor:
    def __init__(self, process):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(30)
        deadline = time.monotonic() + 30
        while process.poll() is None:
            try:
                self.socket.connect("qmp")
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() > deadline:
                    raise TimeoutError("QMP did not start")
                time.sleep(0.1)
        else:
            raise RuntimeError(f"QEMU exited early ({process.returncode})")
        self.stream = self.socket.makefile("rb")
        if "QMP" not in json.loads(self.stream.readline()):
            raise ValueError("Invalid QMP greeting")
        self.call("qmp_capabilities")

    def call(self, cmd, **kwargs):
        request = {"execute": cmd}
        if kwargs:
            request["arguments"] = kwargs
        self.socket.sendall((json.dumps(request) + "\n").encode())
        while True:
            result = json.loads(self.stream.readline())
            if "return" in result:
                return result["return"]
            if "error" in result:
                raise RuntimeError(result["error"])

    def keys(self, *keys):
        self.call("send-key", keys=[{"type": "qcode", "data": k} for k in keys], **{"hold-time": 40})
        time.sleep(0.12)

    def line(self, text):
        for c in text:
            self.keys(*{":": ("shift", "semicolon"), "\\": ("backslash",), ".": ("dot",)}.get(c, (c,)))
        self.keys("ret")

    def close(self):
        self.stream.close()
        self.socket.close()


def control(cmd):
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(60)
        channel.connect("control")
        channel.sendall((cmd + "\n").encode())
        with channel.makefile("rb") as stream:
            reply = json.loads(stream.readline())
    if not reply.get("ok"):
        raise ValueError(reply)
    return reply


def totals(log, partial=False):
    names, sources, processes = Counter(), Counter(), set()
    spaces = {}
    blocks = visits = edges = transitions = 0
    roots = incoming = outgoing = None
    with log.open() as stream:
        for line in stream:
            row = json.loads(line)
            if row["event"] == "plugin_start" and row["map_edges"]:
                roots = array("Q", [0]) * row["map_limit"]
                if not partial:
                    incoming, outgoing = roots[:], roots[:]
            if row["event"] == "exec_edge":
                src, dst, n = row["src"], row["dst"], row["visits"]
                assert n > 0 and roots[src] and roots[src] == roots[dst], row
                if not partial:
                    assert outgoing[src] >= n and incoming[dst] >= n, row
                    outgoing[src] -= n
                    incoming[dst] -= n
                edges += 1
                transitions += n
            if row["event"] == "exec_space":
                spaces[row["cr3"], row["pid"]] = row["process"].casefold()
            if row["event"] != "exec_block":
                continue
            if roots is not None:
                index = row["id"]
                assert not roots[index]
                roots[index] = int(row["cr3"], 16) | 1
                if not partial:
                    incoming[index] = outgoing[index] = row["visits"]
            blocks += 1
            visits += row["visits"]
            if row.get("pid"):
                processes.add((row["cr3"], row["pid"]))
            if "module" not in row:
                sources["unknown"] += 1
                continue
            names[row["module"].casefold()] += 1
            sources[row.get("module_source", "direct")] += 1
            base = int(row["pc"], 16) - int(row["rva"], 16)
            assert base > 0 and not (base & 4095), row
            if row.get("module_source") == "peb_range":
                assert row.get("pid") and int(row["cr3"], 16)
    if partial:
        assert row["event"] == "map_checkpoint" and row["partial"]
    else:
        assert row["event"] == "plugin_exit" and row["status"] == "graceful"
        assert visits + row["map_missed"] == row["profile"]["stages"]["exec_map"]["calls"]
        assert row["map_slots"] == blocks and not row["map_missed"]
        assert row["map_edges"] == edges and not row["map_edges_missed"]
        assert roots is None or 0 < transitions < visits
        assert row["map_recovered"] == sources["peb_range"] and row["map_unknown"] == sources["unknown"]
        assert spaces and set(spaces).issubset(processes)
        for image in ("notepad.exe", "cmd.exe"):
            if image in names:
                assert image in spaces.values(), spaces
    print(f"{log}: {blocks:,} blocks, {visits:,} visits, {edges:,} edges, {transitions:,} transitions, "
          f"{len(names)} image names, "
          f"{len(processes)} PID/CR3 pairs, {dict(sources)}")
    return names


ROOT = Path(__file__).resolve().parents[1]
MSVC_MODES = ("Od", "O1", "O2", "Ox")


def build_path_probe(output):
    # Reuse the split-path fixture with a Windows x64 entry and return.
    # No CRT, imports or external dependencies in the resulting image.
    source = Path(__file__).resolve().with_name("fixtures") / "path.s"
    code = b".set WINPE,1\n.set WIDE,1\n" + source.read_bytes()
    sp.run(["clang", "--target=x86_64-pc-windows-msvc", "-x", "assembler", "-c",
            "-o", "split.obj", "-"], input=code, check=True)
    sp.run(["lld-link", "/nodefaultlib", "/subsystem:console", "/machine:x64", "/dynamicbase",
            "/entry:_start", "/out:"+str(output), "split.obj"], check=True)


def fixture_cd(directory, paths):
    # Only the selected project binaries and a fixed runner go onto this disc.
    folder = Path("fixtures")
    folder.mkdir()
    lines = ["@echo off", "echo Anchor compiler fixtures"]
    for mode in MSVC_MODES:
        output = folder / mode
        output.mkdir()
        shutil.copyfile(directory / f"compiler-{mode}.exe", output / "probe.exe")
        lines.extend([f"%~dp0{mode}\\probe.exe", f"if errorlevel 1 echo FAIL {mode}", f"echo {mode} completed"])
    if paths:
        (folder / "path").mkdir()
        build_path_probe(folder / "path" / "probe.exe")
        lines.extend([r"%~dp0path\probe.exe", "if errorlevel 1 echo FAIL Path", "echo Path completed"])
    lines.append("echo Done")
    (folder / "atest.cmd").write_bytes(("\r\n".join(lines)+"\r\n").encode("ascii"))
    sp.run(["xorriso", "-as", "mkisofs", "-quiet", "-iso-level", "1", "-J", "-V", "ANCHOR",
            "-o", "fixtures.iso", str(folder)], check=True)


def check_msvc(directory, paths):
    from validation import disassembly, verify_motif

    with Path("events.jsonl").open() as stream:
        hits = [json.loads(line) for line in stream if line.startswith('{"event":"crypto_match"')]
    assert len(hits) == len(MSVC_MODES) + paths, [(r.get("process"), r["rip"]) for r in hits]
    for mode, row in zip(MSVC_MODES, hits):
        exe = directory / f"compiler-{mode}.exe"
        listing = exe.with_suffix(".map").read_text(encoding="utf-8", errors="replace")
        preferred = int(re.search(r"Preferred load address is ([\da-fA-F]+)", listing)[1], 16)
        labels = {name: int(addr, 16) for name, addr in re.findall(
            r"^\s*\w+:\w+\s+(motif|ordinary|anchor_entry)\s+([0-9a-fA-F]+)\b", listing, re.M)}
        start = labels["motif"]
        end = min([n for n in labels.values() if n > start] + [preferred + 0x2000])
        base = int(row["module_base"], 16)
        assert row["process"].casefold() == row["module"].casefold() == "probe.exe"
        assert int(row["rva"], 16) == int(row["rip"], 16) - base and row["pid"]
        assert verify_motif(f"WinPE MSVC /{mode}", [row], disassembly(exe), start, end, base-preferred) == (1, 0)

    if paths:
        sys.path.insert(0, str(ROOT / "tools"))
        from anchor_report import pe_indexes, symbolize

        row = hits[-1]
        exe = Path("fixtures/path/probe.exe")
        header = sp.check_output(["objdump", "-h", exe], text=True)
        start = int(re.search(r"\.text\s+\w+\s+([0-9a-fA-F]+)", header)[1], 16)
        base = int(row["module_base"], 16)
        assert row["process"].casefold() == row["module"].casefold() == "probe.exe"
        assert verify_motif("WinPE split path", [row], disassembly(exe), start, start+4096,
                            base + 4096 - start) == (1, 0)
        crypto = row["crypto"]
        assert crypto["path_blocks"] == len(crypto["tb_path"]) >= 4
        assert int(row["rva"], 16) == int(row["rip"], 16) - base and row["pid"]
        indexes = pe_indexes([f"probe.exe@{base:#x}={exe}"])
        symbolize(row, {}, indexes)
        assert row["range_source"] == "pe_exception" and int(row["range_start"], 16) == 4096
        assert all(4096 <= int(pc, 16)-base < int(row["range_end"], 16) for pc in crypto["tb_path"])
        for earlier in hits[:-1]:
            if earlier["module_base"] != row["module_base"]:
                symbolize(earlier, {}, indexes)
                assert "range_source" not in earlier


def boot(args):
    opts = ("out=events.jsonl,control=control,profiler=1,exec_map=1,map_modules=1,"
            f"map_from=0x100000000,map_to=0x7fffffffffff,map_limit={args.limit}")
    if args.edges:
        opts += f",map_edges=1,map_edge_limit={args.edge_limit}"
    if args.checkpoint:
        opts += ",map_checkpoint=progress.jsonl,map_interval=30s"
    if args.html:
        opts += ",report=report.html"
    if args.msvc:
        fixture_cd(args.msvc, args.cross_tb)
        opts += (f",crypto=1,crypto_from={args.code_from},crypto_to={args.code_to},crypto_min=strong,"
                 "crypto_module=probe.exe,crypto_process=probe.exe,crypto_site_limit=65536")
        if args.cross_tb:
            opts += ",crypto_cross_tb=1,crypto_path_bytes=128MiB"
    cmd = ["qemu-system-x86_64", "-machine", "pc", "-accel", "tcg,thread=multi", "-cpu", "max",
           "-smp", "2", "-m", "2600M", "-nic", "none", "-serial", "none", "-parallel", "none",
           "-display", "none", "-vga", "std", "-monitor", "none", "-qmp", "unix:qmp,server=on,wait=off",
           "-no-reboot", "-boot", "order=d", "-drive", f"file={str(args.iso).replace(',', ',,')},"
           "media=cdrom,format=raw,readonly=on", "-plugin", f"{args.plugin},{opts}"]
    if args.firmware:
        cmd += ["-L", str(args.firmware)]
    if args.msvc:
        cmd += ["-drive", "file=fixtures.iso,media=cdrom,format=raw,readonly=on"]
    with sp.Popen(cmd) as proc:
        monitor = None
        try:
            monitor = Monitor(proc)
            deadline = time.monotonic() + args.boot_seconds
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f"QEMU exited early ({proc.returncode})")
                time.sleep(min(10, max(0, deadline - time.monotonic())))
                status = control("stats")
                print(f"{status['profile']['wall_us']/1e6:6.1f} s, {status['map_slots']:,} blocks, "
                      f"{status['map_missed']:,} missed", flush=True)
            monitor.call("screendump", filename="setup.png", format="png")
            if args.notepad or args.msvc:
                monitor.keys("shift", "f10")
                time.sleep(6)
            if args.msvc:
                for drive in "edcf":
                    monitor.line(drive + r":\atest.cmd")
                    time.sleep(5)
                    if control("stats")["crypto_matches"]:
                        break
                time.sleep(3)
                monitor.call("screendump", filename="compiler.png", format="png")
            if args.notepad:
                monitor.line("notepad")
                time.sleep(6)
                for key in "anchor":
                    monitor.keys(key)
                time.sleep(1)
                monitor.call("screendump", filename="notepad.png", format="png")
            if args.checkpoint:
                assert control("checkpoint")["map_checkpoints"] > 0
            monitor.call("quit")
            if proc.wait(timeout=90):
                raise RuntimeError(f"QEMU exited with {proc.returncode}")
        finally:
            if monitor:
                monitor.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except sp.TimeoutExpired:
                    proc.kill()
    names = totals(Path("events.jsonl"))
    if args.checkpoint:
        totals(Path("progress.jsonl"), True)
    if args.msvc:
        check_msvc(args.msvc, args.cross_tb)
    if args.cross_tb:
        with Path("events.jsonl").open("rb") as stream:
            stream.seek(-min(65536, os.fstat(stream.fileno()).st_size), os.SEEK_END)
            end = json.loads(stream.read().splitlines()[-1])
        print("Executed paths", {k: v for k, v in end.items() if k.startswith("crypto_path")})
        assert end["crypto_path_matches"] >= 1 and not end["crypto_path_overflow"]
        assert not end["crypto_limit_reached"] and not end["crypto_site_overflow"]
    required = {"ntdll.dll", "kernelbase.dll", "smss.exe"}
    if args.notepad:
        required.update(("cmd.exe", "notepad.exe"))
    assert not required.difference(names), (
        "Check setup.png, language, WinPE contents and --boot-seconds", required.difference(names))
    print("OK", {name: names[name] for name in sorted(required)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugin", type=Path)
    parser.add_argument("iso", type=Path)
    parser.add_argument("--firmware", type=Path, help="override QEMU -L firmware search path")
    parser.add_argument("--boot-seconds", type=int, default=120, help="wait for the setup screen")
    parser.add_argument("--limit", type=int, default=2097152)
    parser.add_argument("--edges", action="store_true", help="collect and verify every directed map edge")
    parser.add_argument("--edge-limit", type=int, default=4194304)
    parser.add_argument("--notepad", action="store_true", help="open Notepad on the English installer screen")
    parser.add_argument("--msvc", type=Path, help="directory with the trusted outputs of tests/build-msvc.cmd")
    parser.add_argument("--cross-tb", action="store_true", help="enable path tracking in the MSVC test region")
    parser.add_argument("--code-from", type=lambda s: int(s, 0), default=0x100000000)
    parser.add_argument("--code-to", type=lambda s: int(s, 0), default=0x7fffffffffff)
    parser.add_argument("--html", action="store_true", help="also save the full offline report")
    parser.add_argument("--checkpoint", action="store_true", help="enable periodic and on-demand map snapshots")
    parser.add_argument("--keep", type=Path, help="create a new private directory and retain results")
    args = parser.parse_args()
    if args.cross_tb and not args.msvc:
        parser.error("--cross-tb needs --msvc")
    if not __debug__ or args.boot_seconds < 1:
        parser.error("enable assertions and supply a positive boot time")
    for key in ("plugin", "iso", "firmware", "msvc"):
        if getattr(args, key):
            setattr(args, key, getattr(args, key).resolve(strict=True))
    if not args.iso.is_file() or not args.plugin.is_file() or "," in str(args.plugin):
        parser.error("supply regular files and a plugin path without commas")
    original = Path.cwd()
    if args.keep:
        args.keep.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="anchor-pe-") as work:
        try:
            os.chdir(args.keep or work)
            boot(args)
        finally:
            os.chdir(original)


if __name__ == "__main__":
    main()
