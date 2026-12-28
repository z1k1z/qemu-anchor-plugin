#!/usr/bin/env python3
"""Exercise the data-only report bridge and fixed importers. No disassembler required."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess as sp
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"


def module(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


report = module("anchor_report")
ida = module("ida_anchor")


def check_bundle():
    name = "anchor0-0001-vcpu0-0x400-800.bin"
    primary = {"event": "anchor_hit", "anchor": 0, "hit": 1, "ts": 11, "name": "</script><b>проверка\u2028",
               "dump_path": "../../escape/" + name, "dumped_len": 3, "captured_len": 3, "report_embedded": True,
               "rip": "0xffffffffffffffff", "history": [{"pc": "0x4500", "module": "DEMO.DLL", "rva": "0x500"}]}
    log = Path("demo.jsonl")
    log.write_text("\n".join(map(json.dumps, [{"event": "plugin_start", "ts": 10}, primary,
                                              {"event": "exec_block", "id": 0, "visits": 3, "pc": "0x7010",
                                               "module": "demo.dll", "rva": "0x510"}])))
    Path("names").write_text("00000500 00000010 T function name\n00006f00 t no_size\n")
    Path("absolute").write_text("fffffffffffffff0 10 final\n")
    options = ["python3", TOOLS / "anchor_report.py", log, "--symbols", "demo.dll=names",
               "--symbols", "@=absolute", "--annotations", "annotations.json", "--dumps", ".", "-o", "result.html"]
    out = Path("result.html")
    out.write_text("unchanged")
    # Never follow a link selected by imported data. Fail without replacing prior output.
    Path(name).symlink_to("names")
    assert sp.run(options, capture_output=True).returncode and out.read_text() == "unchanged"
    Path(name).unlink()
    Path(name).write_bytes(b"abc")
    sp.run(options, check=True)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert "</script><b>" not in out.read_text()
    _, _, chunk, hit, block = report.records(out)
    assert chunk["data"] == "YWJj"
    assert hit["symbol"] == "final" and hit["history"][0]["symbol"] == "function name"
    assert "symbol" not in block  # upper bound is exclusive
    notes = ida.read_annotations("annotations.json")
    assert len(notes) == 1 and notes[0]["comment"] == primary["name"]
    assert sp.run([*options, "-o", log], capture_output=True).returncode
    assert sp.run([*options, "--symbols", "@=names"], capture_output=True).returncode
    Path("bad").write_text("1 10 one\n2 40 two\n")
    assert sp.run([*options, "--symbols", "other=bad"], capture_output=True).returncode
    sp.run([*options, "--embed-mib", "0"], check=True)
    assert not list(report.records(out))[2]["report_embedded"]
    assert not list(Path(".").glob(".anchor-*"))


def check_pe_ranges():
    data = bytearray(0x600)
    data[:2] = b"MZ"
    put = lambda fmt, at, *values: struct.pack_into("<" + fmt, data, at, *values)
    put("I", 60, 0x80)
    put("4sHH12xH", 0x80, b"PE\0\0", 0x8664, 2, 0xf0)
    opt = 0x98
    put("H", opt, 0x20b)
    put("I", opt+56, 0x3000)
    put("I", opt+108, 16)
    put("II", opt+136, 0x2000, 24)
    put("8sIIII12xI", opt+240, b".text", 0x200, 0x1000, 0x200, 0x200, 0x60000020)
    put("8sIIII12xI", opt+280, b".pdata", 0x200, 0x2000, 0x200, 0x400, 0x40000040)
    put("IIIIII", 0x400, 0x1000, 0x1010, 0x2100, 0x1010, 0x1035, 0x2104)
    image = Path("real.exe")
    image.write_bytes(data)
    maps = report.pe_indexes(["Real.EXE@0x700000=real.exe"])
    def point(rva, base=0x700000):
        return dict(pc=hex(base+rva), module=r"C:\test\REAL.exe", rva=hex(rva))

    for rva, start in [(0xfff, None), (0x1000, 0x1000), (0x100f, 0x1000),
                       (0x1010, 0x1010), (0x1034, 0x1010), (0x1035, None)]:
        row = dict(point(rva), range_source="pe_exception", range_start="0x1", range_end="0xfff")
        report.symbolize(row, {}, maps)
        assert row.get("range_start") == (hex(start) if start else None)
        assert ("range_source" in row) == ("range_end" in row) == bool(start)
    elsewhere = point(0x100f, 0x900000)
    report.symbolize(elsewhere, {}, maps)
    assert "range_start" not in elsewhere
    report.symbolize(elsewhere, {}, report.pe_indexes(["real.exe=real.exe"]))
    assert elsewhere["range_end"] == "0x1010"
    log, output = Path("ranges.jsonl"), Path("ranges.html")
    rows = [dict(event="plugin_start", ts=10), dict(event="anchor_hit", **point(0x1010),
            history=[point(0x1000)], callstack=[point(0x1010)]),
            dict(event="exec_block", id=0, visits=1, **point(0x1020))]
    log.write_text("\n".join(map(json.dumps, rows)))
    Path("names.pe").write_text("1000 0010 t named_function\n")
    cmd = ["python3", TOOLS / "anchor_report.py", log, "--pe-ranges", "real.exe=real.exe",
           "--symbols", "real.exe=names.pe", "-o", output]
    sp.run(cmd, check=True)
    _, _, hit, block = report.records(output)
    assert hit["range_start"] == "0x1010" and hit["range_end"] == "0x1035"
    assert hit["history"][0]["symbol"] == "named_function" and "range_source" not in hit["history"][0]
    assert hit["callstack"][0]["range_source"] == block["range_source"] == "pe_exception"
    assert sp.run(cmd + ["-o", image], capture_output=True).returncode and image.read_bytes() == data
    assert sp.run(cmd + ["--pe-ranges", "REAL.exe=real.exe"], capture_output=True).returncode
    previous = output.read_bytes()
    for offset, fmt, value in [(0, "H", 0), (0x84, "H", 0x14c), (opt+140, "I", 20),
                               (opt+292, "I", 0x1000), (0x408, "I", 0),
                               (0x40c, "I", 0x100f), (0x410, "I", 0x1800)]:
        bad = bytearray(data)
        struct.pack_into("<" + fmt, bad, offset, value)
        image.write_bytes(bad)
        try:
            report.pe_table(image)
        except ValueError:
            continue
        raise AssertionError(f"invalid PE accepted at {offset:#x}")
    image.write_bytes(data[:0x408])
    assert sp.run(cmd, capture_output=True).returncode and output.read_bytes() == previous


def check_map_selection():
    log, out = Path("map.jsonl"), Path("slice.html")
    args = ["python3", TOOLS / "anchor_report.py", log, "-o", out]
    start = dict(event="plugin_start", ts=100, exec_map=True, map_edges=True)
    identity = dict(pid=42, cr3="0x5000")
    space = dict(event="exec_space", process="Example.exe", **identity)
    block = dict(event="exec_block", id=0, pc="0x4000", visits=10, module="a.dll", **identity)
    edge = dict(event="exec_edge", src=0, dst=65537, visits=3)
    hit = dict(event="anchor_hit", ts=110, anchor=1, hit=1, rip="0x4000")
    end = dict(event="plugin_exit", ts=121, map_slots=6)
    rows = [start, hit, space, dict(space, process="Other.exe", pid=43, cr3="0x6000"), block,
            dict(block, pc="0x4100", id=1, visits=2),
            dict(block, pc="0x4200", id=2, module="b.dll"),
            dict(block, pc="0x4300", id=3, pid=43, cr3="0x6000"),
            dict(block, pc="0x4500", id=65537), dict(block, id=0, host_pid=99), edge,
            dict(edge, dst=1), dict(edge, src=2), dict(edge, host_pid=99),
            dict(event="map_checkpoint", partial=True), end]
    log.write_text("\n".join(map(json.dumps, rows)))
    sp.run([*args, "--map-module", "A.DLL", "--map-process", "example.EXE",
            "--map-pid", "42", "--map-min-visits", "10"], check=True)
    saved = list(report.records(out))
    assert saved[1]["map_selection"]["pids"] == [42]
    assert [r["event"] for r in saved] == ["run_boundary", "plugin_start", "anchor_hit", "exec_space",
                                           "exec_block", "exec_block", "exec_edge", "map_checkpoint", "plugin_exit"]
    assert saved[2:4] == [hit, space] and saved[-1] == end
    assert [r["id"] for r in saved[4:6]] == [0, 65537] and saved[6]["dst"] == 65537
    sp.run([*args[:2], out, "-o", "again.html", "--map-module", "b.dll"], check=True)
    assert not any(r["event"].startswith("exec_") for r in report.records(Path("again.html")))
    sp.run([*args, "--map-module", "a.dll", "--map-module", "b.dll"], check=True)
    kept = list(report.records(out))
    assert len([r for r in kept if r["event"] == "exec_edge"]) == 3
    assert len([r for r in kept if r["event"] == "exec_block"]) == 6
    sp.run([*args, "--no-map"], check=True)
    _, meta, original, totals = report.records(out)
    assert meta["map_selection"]["omit"] and not meta["exec_map"] and original == hit and totals == end
    for extra in (["--map-pid", "0"], ["--no-map", "--map-module", "a"], ["--map-min-visits", "-1"]):
        assert sp.run([*args, *extra], capture_output=True).returncode
    previous = out.read_bytes()
    for kind, data in [("exec_block", []), ("exec_edge", [hit]), ("anchor_hit", [{}]),
                       ("exec_block", [None]), ("exec_block", [{}] * 1025)]:
        log.write_text(json.dumps(dict(event="exec_batch", kind=kind, records=data)))
        assert sp.run(args, capture_output=True).returncode
        assert out.read_bytes() == previous


def check_ida():
    class FakeBytes:
        comments = {0x140001000: "Existing comment"}

        @staticmethod
        def is_mapped(ea):
            return 0x140001000 <= ea <= 0x140001100 or ea == 0x401000

        @classmethod
        def get_cmt(cls, ea, repeatable):
            assert not repeatable
            return cls.comments.get(ea)

        @classmethod
        def set_cmt(cls, ea, comment, repeatable):
            assert not repeatable
            cls.comments[ea] = comment
            return True

    rows = [{"module": "demo.dll", "rva": "0x1000", "va": "0xdead", "comment": "first\nline"},
            {"module": None, "va": "0x401000", "comment": "absolute"},
            {"va": "0x401000", "comment": "missing module field"},
            {"module": "other.dll", "rva": "0x1010", "comment": "foreign"},
            {"module": "demo.dll", "rva": "0x2000", "comment": "unmapped"},
            {"module": "demo.dll", "va": "0x401000", "comment": "no RVA"},
            {"module": "demo.dll", "rva": "0xffffffffffffffff", "comment": "overflow"}]
    args = (rows, "C:\\Test\\DEMO.DLL", 0x140000000, FakeBytes)
    assert ida.apply_annotations(*args) == (1, 6)
    assert ida.apply_annotations(*args, absolute=True) == (1, 6)
    assert ida.apply_annotations(*args, absolute=True) == (0, 7)
    assert FakeBytes.comments == {0x140001000: "Existing comment\n[Anchor] first line", 0x401000: "[Anchor] absolute"}


def check_ghidra(exe):
    sp.run(["as", "--64", "-o", "loop.o", ROOT / "tests" / "fixtures" / "loop.s"], check=True)
    sp.run(["ld", "--build-id=none", "-o", "loop", "loop.o"], check=True)
    items = [{"module": "LOOP", "rva": "0x1000", "va": "0x0", "comment": "named"},
             {"module": None, "va": "0x40100f", "comment": "absolute"},
             {"module": "other", "rva": "0x1001", "comment": "foreign"}]
    notes = Path("notes.json").absolute()
    notes.write_text(json.dumps({"format": "anchor.annotations", "version": 1, "items": items}))
    post = ["-postScript", "AnchorImport.java", notes, "absolute"]
    home = Path("ghome").absolute()
    home.mkdir()
    cmd = [exe, Path.cwd(), "check", "-import", Path("loop").absolute(), "-noanalysis",
           "-scriptPath", TOOLS, *post, *post, "-deleteProject"]
    run = sp.run(cmd, text=True, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=180, check=True,
                 env={**os.environ, "GHIDRA_HEADLESS_JAVA_OPTIONS": "-Duser.home=" + str(home)})
    assert "appended 2 comments, skipped 1" in run.stdout and "appended 0 comments, skipped 3" in run.stdout, run.stdout
    print("OK  Ghidra headless, image base, module filter and repeated import")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra", nargs="?", const="ghidra-analyzeHeadless", help="also test with a local Ghidra installation")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without -O")
    headless = shutil.which(args.ghidra) if args.ghidra else None
    if args.ghidra and not headless:
        parser.error("missing Ghidra headless executable")
    original = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="anchor-offline-") as work:
        try:
            os.chdir(work)
            check_bundle()
            check_pe_ranges()
            check_map_selection()
            check_ida()
            print("OK  offline reports, symbols, x64 PE ranges, data handling and IDA API test double")
            if headless:
                check_ghidra(headless)
        finally:
            os.chdir(original)


if __name__ == "__main__":
    main()
