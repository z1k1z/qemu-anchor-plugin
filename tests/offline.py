#!/usr/bin/env python3
"""Exercise the data-only report bridge and fixed importers. No disassembler required."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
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
            check_ida()
            print("OK  offline reports, symbols, data handling and IDA API test double")
            if headless:
                check_ghidra(headless)
        finally:
            os.chdir(original)


if __name__ == "__main__":
    main()
