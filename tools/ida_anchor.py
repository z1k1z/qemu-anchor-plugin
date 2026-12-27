"""IDA 9 / IDAPython importer for Anchor annotation JSON.

Run via File > Script file. Only comments are appended. Named modules need
an exact basename match and use the database image base plus RVA. Bare VAs
are ignored unless explicitly selected for an identically loaded image.
"""
import json
from pathlib import Path
import re

HEX = re.compile(r"0x[0-9a-f]{1,16}", re.I)


def basename(name):
    return name.replace("\\", "/").rsplit("/", 1)[-1].casefold()


def read_annotations(path):
    if Path(path).stat().st_size > 64 << 20:
        raise ValueError("Annotation file exceeds 64 MiB")
    with open(path, encoding="utf-8-sig") as src:
        doc = json.load(src)
    if (not isinstance(doc, dict) or doc.get("format") != "anchor.annotations" or
            type(doc.get("version")) is not int or doc["version"] != 1 or not isinstance(doc.get("items"), list)):
        raise ValueError("Expected Anchor annotations v1")
    return doc["items"]


def apply_annotations(items, filename, image_base, api, absolute=False):
    added = skipped = 0
    for item in items:
        skipped += 1
        if not isinstance(item, dict):
            continue
        module, text = item.get("module"), item.get("comment")
        if not isinstance(text, str) or not text.strip() or len(text) > 4000:
            continue
        if isinstance(module, str) and module:
            if basename(module) != basename(filename):
                continue
            offset, base = item.get("rva"), image_base
        elif absolute and "module" in item and module is None:
            offset, base = item.get("va"), 0
        else:
            continue
        if not isinstance(offset, str) or not HEX.fullmatch(offset):
            continue
        addr = base + int(offset, 16)
        if addr >= 1 << 64 or not api.is_mapped(addr):
            continue
        line = "[Anchor] " + " ".join("".join(c if c.isprintable() else " " for c in text).split())
        old = api.get_cmt(addr, False) or ""
        if line not in old.splitlines() and api.set_cmt(addr, (old + "\n" if old else "") + line, False):
            added += 1
            skipped -= 1
    return added, skipped


def main():
    import ida_bytes
    import ida_kernwin
    import ida_nalt

    path = ida_kernwin.ask_file(False, "*.json", "Open Anchor annotations")
    if not path:
        return
    try:
        items = read_annotations(path)
    except (OSError, ValueError) as exc:
        ida_kernwin.warning(str(exc))
        return
    absolute = False
    if any(isinstance(i, dict) and "module" in i and i["module"] is None for i in items):
        choice = ida_kernwin.ask_yn(ida_kernwin.ASKBTN_NO,
            "Import absolute addresses without a module? Only choose Yes if the image is loaded at the same addresses.")
        if choice == ida_kernwin.ASKBTN_CANCEL:
            return
        absolute = choice == ida_kernwin.ASKBTN_YES
    added, skipped = apply_annotations(items, ida_nalt.get_root_filename() or "",
                                       ida_nalt.get_imagebase(), ida_bytes, absolute)
    print(f"[Anchor] appended {added} comments, skipped {skipped}")


if __name__ == "__main__":
    main()
