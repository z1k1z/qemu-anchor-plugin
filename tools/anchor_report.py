#!/usr/bin/env python3
"""Build a portable Anchor report from one or more logs without running QEMU.

Input is always data. Only the local, versioned viewer supplies HTML or JS.
Symbol ranges: hex START SIZE [t|T|w|W] NAME. START is an RVA for a named
module or a virtual address for @. Sizes are mandatory; no guessed extents.
"""
import argparse
import base64
from bisect import bisect_right
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import stat
import tempfile

VIEWER = Path(__file__).resolve().parents[1] / "viewer" / "report.html"
OPEN = '<script type="application/json" data-anchor>'
CLOSE = '</script>'
ADDRESS = re.compile(r'0x[0-9a-f]{1,16}', re.I)
DUMP = re.compile(r'anchor\d+-\d+-vcpu\d+-0x[0-9a-f]+-\d+(?:-p\d+)?(?:-[\w.-]+)?\.bin(?:\.delta)?(?:\.zst)?')
RANGE = re.compile(r'((?:0x)?[0-9a-fA-F]+)\s+((?:0x)?[0-9a-fA-F]+)\s+(?:(\S)\s+)?(.+)')
CHUNK = 192 << 10
LEVELS = {"exact": "Точная инструкция", "strong": "Сильное сходство",
          "partial": "Частичное сходство", "hint": "Общий признак"}


def basename(name):
    return name.replace("\\", "/").rsplit("/", 1)[-1]


def symbols(specs):
    indexes = {}
    for spec in specs:
        module, sep, path = spec.partition("=")
        if not sep or not module or not path:
            raise ValueError("--symbols expects MODULE=PATH or @=PATH")
        key = basename(module).casefold()
        if key in indexes:
            raise ValueError(f"duplicate symbol map for {module}")
        data = []
        with open(path, encoding="utf-8-sig") as src:
            for n, line in enumerate(src, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = RANGE.fullmatch(line)
                if not m:
                    # GNU nm -S can list undefined or zero-length labels without a size.
                    if re.fullmatch(r'(?:[0-9a-fA-F]+\s+)?[a-zA-Z?]\s+.+', line):
                        continue
                    raise ValueError(f"{path}:{n}: expected hex START SIZE [type] SYMBOL")
                start, size, kind, name = m.groups()
                if kind and kind not in "tTwW":
                    continue
                lo, length = int(start, 16), int(size, 16)
                if not length:
                    continue
                if lo + length > 1 << 64 or len(name) > 1024:
                    raise ValueError(f"{path}:{n}: invalid range or long name")
                data.append((lo, lo + length, name))
        entries = []
        for item in sorted(data):
            if entries and entries[-1][:2] == item[:2]:
                continue  # aliases, choose deterministically
            if entries and entries[-1][1] > item[0]:
                raise ValueError(f"{path}: overlapping functions at {hex(item[0])}")
            entries.append(item)
        if not entries:
            raise ValueError(f"{path}: no sized functions")
        indexes[key] = ([x[0] for x in entries], entries)
    return indexes


def symbolize(row, indexes):
    if not indexes or not isinstance(row, dict):
        return
    module = row.get("module")
    key = basename(module).casefold() if module else "@"
    addr = row.get("rva") if module else row.get("rip") or row.get("pc")
    if key not in indexes or not isinstance(addr, str) or not ADDRESS.fullmatch(addr):
        return
    starts, entries = indexes[key]
    va = int(addr, 16)
    i = bisect_right(starts, va) - 1
    if i >= 0 and va < entries[i][1]:
        start, end, name = entries[i]
        row.update(symbol=name, symbol_start=hex(start), symbol_size=end-start)


def records(path):
    html = False
    count = 0
    with path.open(encoding="utf-8-sig") as src:
        for i, line in enumerate(src, 1):
            line = line.strip()
            if not line:
                continue
            if not count and line.lower().startswith("<!doctype html>"):
                html = True
            if line.startswith(OPEN) and line.endswith(CLOSE):
                line = line[len(OPEN):-len(CLOSE)]
            elif html:
                continue
            try:
                row = json.loads(line)
                if not isinstance(row, dict) or not isinstance(row.get("event"), str):
                    raise ValueError("missing event")
            except ValueError as exc:
                raise ValueError(f"{path}:{i}: {exc}") from exc
            count += 1
            yield row
    if not count:
        raise ValueError(f"{path}: no Anchor records")


def annotation(row):
    va = row.get("rip")
    if row["event"] not in ("anchor_hit", "memory_access", "crypto_match") or not isinstance(va, str) or not ADDRESS.fullmatch(va):
        return None
    c = row.get("crypto")
    if row["event"] == "crypto_match" and isinstance(c, dict):
        parts = [c.get("rule_id"), c.get("algorithm"), LEVELS.get(c.get("confidence")), c.get("reason")]
    else:
        parts = [row.get("name") or f"#{row.get('anchor')}", row.get("access"), row.get("disas")]
    rva = row.get("rva")
    return {"module": row.get("module") or None, "rva": rva if isinstance(rva, str) and ADDRESS.fullmatch(rva) else None,
            "va": va, "comment": " · ".join(str(x) for x in parts if x)[:2000]}


def emit(out, row):
    data = json.dumps(row, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    # splitlines() must agree between JS and Python, including unusual labels.
    for c in "<\u0085\u2028\u2029":
        data = data.replace(c, f"\\u{ord(c):04x}")
    out.write(OPEN + data + CLOSE + "\n")


def embed_dump(directory, d, out, budget, embedded):
    if not d.get("dump_path") or d.get("dump_error") or basename(d["dump_path"]) in embedded:
        return 0
    name = basename(d["dump_path"])
    size = d.get("dumped_len")
    if not DUMP.fullmatch(name) or type(size) is not int or size < 0 or size > 512 << 20:
        raise ValueError(f"unexpected dump name or size: {name}")
    if size > budget:
        d["report_embedded"] = False
        return 0
    # A log cannot choose a directory. Require ordinary files, no symlinks,
    # and never follow the original guest- or report-supplied path.
    fd = os.open(directory / name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f, ExitStack() as stack:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"not a regular dump: {name}")
        src = f
        if d.get("compression") == "zstd":
            try:
                from compression import zstd
            except ImportError as exc:
                raise ValueError("embedding .zst files requires Python 3.14+ with compression.zstd") from exc
            src = stack.enter_context(zstd.ZstdFile(f))
        for pos in range(0, size, CHUNK):
            length = min(CHUNK, size-pos)
            raw = src.read(length)
            if len(raw) != length:
                raise ValueError(f"truncated dump: {name}")
            emit(out, {"event": "snapshot_data", "file": name, "offset": pos,
                       "data": base64.b64encode(raw).decode("ascii")})
        if src.read(1):
            raise ValueError(f"dump is longer than declared: {name}")
    d["report_embedded"] = True
    return size


@contextmanager
def output(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".anchor-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            yield out
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def build(args):
    targets = [p.resolve() for p in (args.output, args.annotations) if p]
    inputs = [p.resolve() for p in args.logs] + [VIEWER.resolve()]
    inputs += [Path(s.partition("=")[2]).resolve() for s in args.symbols]
    if len(set(targets)) != len(targets) or set(targets).intersection(inputs):
        raise ValueError("inputs and outputs need distinct paths")
    if args.dumps and not args.output:
        raise ValueError("--dumps requires --output")
    if args.dumps and any(name.parent == args.dumps.resolve() and DUMP.fullmatch(name.name) for name in targets):
        raise ValueError("cannot replace a dump with a report")
    indexes = symbols(args.symbols)
    items = {}
    remaining = args.embed_mib << 20
    with ExitStack() as stack:
        html = stack.enter_context(output(args.output)) if args.output else None
        if html:
            html.write(VIEWER.read_text(encoding="utf-8").rstrip() + "\n")
        for path in args.logs:
            if html:
                emit(html, {"event": "run_boundary", "name": path.name})
            embedded = set()
            for row in records(path):
                if row["event"] in ("run_boundary", "plugin_start"):
                    embedded.clear()
                if row["event"] == "snapshot_data":
                    embedded.add(row["file"])
                if args.annotations:
                    item = annotation(row)
                    if item:
                        items[json.dumps(item, sort_keys=True)] = item
                if not html:
                    continue
                symbolize(row, indexes)
                for key in ("history", "history_after", "callstack"):
                    for point in row.get(key) or []:
                        symbolize(point, indexes)
                if args.dumps and row["event"] == "anchor_hit":
                    for d in [row, *row.get("dumps", {}).values()]:
                        remaining -= embed_dump(args.dumps, d, html, remaining, embedded)
                emit(html, row)
        if args.annotations:
            dest = stack.enter_context(output(args.annotations))
            json.dump({"format": "anchor.annotations", "version": 1, "items": list(items.values())},
                      dest, ensure_ascii=False, indent=2)
            dest.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("logs", nargs="+", type=Path, help="Anchor HTML or JSONL")
    parser.add_argument("-o", "--output", type=Path, help="standalone HTML file")
    parser.add_argument("--symbols", action="append", default=[], metavar="MODULE=FILE", help="repeatable, @ for absolute addresses")
    parser.add_argument("--dumps", type=Path, help="embed missing payloads from this explicit directory only")
    parser.add_argument("--embed-mib", type=int, default=128, help="combined limit for new embedded data")
    parser.add_argument("--annotations", type=Path, help="write JSON for the fixed IDA/Ghidra importers")
    args = parser.parse_args()
    if not (args.output or args.annotations) or args.embed_mib < 0:
        parser.error("specify --output or --annotations, and a non-negative --embed-mib")
    try:
        build(args)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, EOFError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
