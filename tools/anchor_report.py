#!/usr/bin/env python3
"""Build a portable Anchor report from one or more logs without running QEMU.

Input is always data. Only the local, versioned viewer supplies HTML or JS.
Symbol ranges: hex START SIZE [t|T|w|W] NAME. START is an RVA for a named
module or a virtual address for @. Sizes are mandatory; no guessed extents.
"""
import argparse
from array import array
import base64
from bisect import bisect_right
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import stat
import struct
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


def pe_table(path):
    """Read x64 RUNTIME_FUNCTION entries without loading or running the image."""
    if not Path(path).is_file():
        raise ValueError(f"{path}: expected a regular PE file")
    with open(path, "rb") as src:
        length = os.fstat(src.fileno()).st_size

        def read(offset, size):
            if offset < 0 or offset + size > length:
                raise ValueError(f"{path}: truncated PE structure")
            src.seek(offset)
            data = src.read(size)
            if len(data) != size:
                raise ValueError(f"{path}: incomplete PE read")
            return data

        dos = read(0, 64)
        if dos[:2] != b"MZ":
            raise ValueError(f"{path}: missing DOS header")
        pe = struct.unpack_from("<I", dos, 60)[0]
        coff = read(pe, 24)
        machine, count, opt_size = struct.unpack_from("<HH12xH", coff, 4)
        if (pe < 64 or coff[:4] != b"PE\0\0" or machine != 0x8664 or
                not 0 < count <= 96 or opt_size < 144):
            raise ValueError(f"{path}: expected an x86-64 PE image")
        opt = read(pe+24, opt_size)
        if opt[:2] != b"\x0b\x02" or struct.unpack_from("<I", opt, 108)[0] < 4:
            raise ValueError(f"{path}: missing PE32+ exception directory")
        image_size = struct.unpack_from("<I", opt, 56)[0]
        rva, size = struct.unpack_from("<II", opt, 112+3*8)
        if not rva or not size or rva % 4 or size % 12 or rva+size > image_size:
            raise ValueError(f"{path}: missing or invalid x64 exception table")
        sections = read(pe+24+opt_size, count*40)
        table, executable, virtual = None, [], []
        for off in range(0, len(sections), 40):
            mem, va, raw, pos = struct.unpack_from("<IIII", sections, off+8)
            flags = struct.unpack_from("<I", sections, off+36)[0]
            end = va + (mem or raw)
            if end > image_size or (raw and pos + raw > length):
                raise ValueError(f"{path}: section outside image or file")
            if va == end:
                continue
            if any(lo < end and va < hi for lo, hi in virtual):
                raise ValueError(f"{path}: overlapping PE sections")
            virtual.append((va, end))
            if flags & 0x20000000:
                executable.append((va, end))
            if va <= rva and rva+size <= end and rva+size <= va+raw:
                table = pos+rva-va
        if table is None or not executable:
            raise ValueError(f"{path}: missing code or unbacked exception table")
        starts, ends = array("I"), array("I")
        executable.sort()
        region = 0
        # The directory consists of sorted 12-byte entries. Read it in
        # bounded chunks, retaining just two 32-bit RVAs per range.
        for off in range(0, size, 12*4096):
            chunk = read(table+off, min(size-off, 12*4096))
            for lo, hi, unwind in struct.iter_unpack("<III", chunk):
                while region < len(executable) and lo >= executable[region][1]:
                    region += 1
                if (lo >= hi or not 0 < unwind < image_size or (ends and lo < ends[-1]) or
                        region == len(executable) or lo < executable[region][0] or hi > executable[region][1]):
                    raise ValueError(f"{path}: invalid or overlapping code range at {lo:#x}")
                starts.append(lo)
                ends.append(hi)
    return starts, ends


def pe_indexes(specs):
    indexes = {}
    for spec in specs:
        module, sep, path = spec.partition("=")
        name, at, address = module.rpartition("@")
        if not at:
            name = module
        if not sep or not basename(name) or not path or (at and not ADDRESS.fullmatch(address)):
            raise ValueError("--pe-ranges expects MODULE=PATH or MODULE@0xBASE=PATH")
        key = basename(name).casefold(), int(address, 16) if at else None
        if key in indexes:
            raise ValueError(f"duplicate PE ranges for {module}")
        indexes[key] = pe_table(path)
    return indexes


def symbolize(row, indexes, pe=None):
    if (not indexes and not pe) or not isinstance(row, dict):
        return
    module = row.get("module")
    key = basename(module).casefold() if module else "@"
    addr = row.get("rva") if module else row.get("rip") or row.get("pc")
    if not isinstance(addr, str) or not ADDRESS.fullmatch(addr):
        return
    va = int(addr, 16)
    if key in indexes:
        starts, entries = indexes[key]
        i = bisect_right(starts, va) - 1
        if i >= 0 and va < entries[i][1]:
            start, end, name = entries[i]
            row.update(symbol=name, symbol_start=hex(start), symbol_size=end-start)
            return
    if not module or not pe or row.get("symbol"):
        return
    pc = row.get("rip") or row.get("pc")
    base = int(pc, 16)-va if isinstance(pc, str) and ADDRESS.fullmatch(pc) else None
    table = pe.get((key, base)) or pe.get((key, None))
    if table:
        for field in ("range_source", "range_start", "range_end"):
            row.pop(field, None)
        starts, ends = table
        i = bisect_right(starts, va)-1
        if i >= 0 and va < ends[i]:
            row.update(range_source="pe_exception", range_start=hex(starts[i]), range_end=hex(ends[i]))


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
            if row["event"] == "exec_batch":
                data, kind = row.get("records"), row.get("kind")
                if (kind not in ("exec_block", "exec_edge") or not isinstance(data, list) or
                        not 0 < len(data) <= 1024 or any(not isinstance(e, dict) or "event" in e for e in data)):
                    raise ValueError(f"{path}:{i}: invalid map batch")
                for event in data:
                    yield {**event, "event": kind, "schema_version": 2}
            else:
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
    if not DUMP.fullmatch(name) or type(size) is not int or size < 0 or size > 2 << 30:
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


class MapSelection:
    """Filter the ordered block/edge stream. Never keep a block object alive."""
    def __init__(self, args):
        self.modules = {name.casefold() for name in args.map_module}
        self.processes = {name.casefold() for name in args.map_process}
        self.pids = set(args.map_pid)
        self.minimum = args.map_min_visits
        self.skip = args.no_map
        self.options = {key: value for key, value in {
            "modules": args.map_module, "processes": args.map_process,
            "pids": args.map_pid, "min_visits": self.minimum, "omit": self.skip
        }.items() if value}
        self.clear()

    def clear(self):
        self.pages = {}
        self.spaces = {}
        self.emitted = set()

    @staticmethod
    def identity(row):
        return row.get("host_pid", 0), row.get("cr3"), row.get("pid")

    def rows(self, stream):
        self.clear()
        if not self.options:
            yield from stream
            return
        for row in stream:
            if not self.keep(row):
                continue
            if row["event"] == "exec_block" and self.spaces:
                identity = self.identity(row)
                if identity in self.spaces and identity not in self.emitted:
                    yield self.spaces[identity]
                    self.emitted.add(identity)
            yield row

    def keep(self, row):
        event = row["event"]
        if event in ("plugin_start", "run_boundary"):
            self.clear()
            if event == "plugin_start":
                row["map_selection"] = self.options
                if self.skip:
                    row["exec_map"] = row["map_edges"] = False
            return True
        if event not in ("exec_block", "exec_edge", "exec_space", "map_checkpoint"):
            return True
        if self.skip:
            return False
        if event == "map_checkpoint":
            return True
        host = row.get("host_pid", 0)
        if event == "exec_edge":
            for key in ("src", "dst"):
                slot = row[key]
                if type(slot) is not int or slot < 0:
                    raise ValueError("invalid map endpoint")
                page = self.pages.get((host, slot >> 15))
                if not page or not (page[(slot >> 3) & 4095] & (1 << (slot & 7))):
                    return False
            return True
        if self.pids and row.get("pid") not in self.pids:
            return False
        if event == "exec_space":
            identity = self.identity(row)
            if identity in self.spaces and row != self.spaces[identity]:
                raise ValueError("conflicting process identities")
            # Only emit a process when its first surviving block is written.
            self.spaces[identity] = row
            return False
        if self.processes:
            space = self.spaces.get(self.identity(row))
            if not space or space["process"].casefold() not in self.processes:
                return False
        if self.modules and row.get("module", "").casefold() not in self.modules:
            return False
        if row["visits"] < self.minimum:
            return False
        slot = row["id"]
        if type(slot) is not int or slot < 0:
            raise ValueError("invalid map block ID")
        # A dense million IDs costs ~122 KiB. Sparse IDs allocate only the
        # pages they touch. Each forked QEMU process gets its own namespace.
        key = (host, slot >> 15)
        if key not in self.pages:
            self.pages[key] = bytearray(4096)
        self.pages[key][(slot >> 3) & 4095] |= 1 << (slot & 7)
        return True


def build(args):
    targets = [p.resolve() for p in (args.output, args.annotations) if p]
    inputs = [p.resolve() for p in args.logs] + [VIEWER.resolve()]
    inputs += [Path(s.partition("=")[2]).resolve() for s in args.symbols + args.pe_ranges]
    if len(set(targets)) != len(targets) or set(targets).intersection(inputs):
        raise ValueError("inputs and outputs need distinct paths")
    if args.dumps and not args.output:
        raise ValueError("--dumps requires --output")
    if args.dumps and any(name.parent == args.dumps.resolve() and DUMP.fullmatch(name.name) for name in targets):
        raise ValueError("cannot replace a dump with a report")
    selection = MapSelection(args)
    if selection.options and not args.output:
        raise ValueError("map selection requires --output")
    if selection.skip and len(selection.options) > 1:
        raise ValueError("--no-map cannot be combined with map filters")
    if args.pe_ranges and not args.output:
        raise ValueError("--pe-ranges requires --output")
    indexes = symbols(args.symbols)
    pe = pe_indexes(args.pe_ranges)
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
            batch = []

            def flush_map():
                if batch:
                    emit(html, {"event": "exec_batch", "schema_version": 2, "kind": batch[0]["event"],
                                "records": [{k: v for k, v in e.items() if k not in ("event", "schema_version")}
                                            for e in batch]})
                    batch.clear()

            for row in selection.rows(records(path)):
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
                symbolize(row, indexes, pe)
                if batch and (len(batch) == 512 or batch[0]["event"] != row["event"]):
                    flush_map()
                if row["event"] in ("exec_block", "exec_edge"):
                    batch.append(row)
                    continue
                for key in ("history", "history_after", "callstack"):
                    for point in row.get(key) or []:
                        symbolize(point, indexes, pe)
                if args.dumps and row["event"] == "anchor_hit":
                    for d in [row, *row.get("dumps", {}).values()]:
                        remaining -= embed_dump(args.dumps, d, html, remaining, embedded)
                emit(html, row)
            flush_map()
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
    parser.add_argument("--pe-ranges", action="append", default=[], metavar="MODULE[@0xBASE]=FILE",
                        help="read x64 PE exception ranges from a matching image (repeatable)")
    parser.add_argument("--dumps", type=Path, help="embed missing payloads from this explicit directory only")
    parser.add_argument("--embed-mib", type=int, default=128, help="combined limit for new embedded data")
    parser.add_argument("--no-map", action="store_true", help="omit execution maps from the generated HTML")
    parser.add_argument("--map-module", action="append", default=[], metavar="NAME", help="keep blocks of this image (repeatable)")
    parser.add_argument("--map-process", action="append", default=[], metavar="NAME", help="filter by exec_space name (repeatable)")
    parser.add_argument("--map-pid", action="append", default=[], type=int, help="filter map by guest PID (repeatable)")
    parser.add_argument("--map-min-visits", type=int, default=0, help="minimum visits per displayed block")
    parser.add_argument("--annotations", type=Path, help="write JSON for the fixed IDA/Ghidra importers")
    args = parser.parse_args()
    if args.map_min_visits < 0 or any(pid <= 0 for pid in args.map_pid) or any(
            not name.strip() for name in args.map_process + args.map_module):
        parser.error("invalid map selector")
    if not (args.output or args.annotations) or args.embed_mib < 0:
        parser.error("specify --output or --annotations, and a non-negative --embed-mib")
    try:
        build(args)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, EOFError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
