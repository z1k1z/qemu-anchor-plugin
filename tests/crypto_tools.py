#!/usr/bin/env python3
"""Independent end-to-end checks on ordinary x86-64 utilities, using synthetic stdin."""
import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess as sp
import tempfile

from crypto_bench import family

# Do not link the library harness into these programs. Use their installed
# dispatch logic and compare the entire stdout with an uninstrumented run.
DIGESTS = {
    "md5sum": "md5", "sha1sum": "sha1", "sha224sum": "sha2-32",
    "sha256sum": "sha2-32", "sha384sum": "sha2-64", "sha512sum": "sha2-64",
    "b2sum": "blake64",
}
CONTROLS = [
    "gzip -cn", "bzip2 -c", "xz -c -T1", "zstd -cq -T1", "brotli -c", "lz4 -cq",
    "cksum", "basenc --base32", "tr a-z A-Z", "wc", "sort", "uniq -c", "rev", "fold -w 20",
    "cut -f 1", "od -A n -t x1", "xxd", "strings", "grep -c anchor", "sed s/alpha/beta/g",
    "base64", "jq -R length", "awk '{print length()}'", "cat", "nl", "iconv -f UTF-8 -t UTF-16LE",
    "head -n 25", "tail -n 100", "paste -s", "expand -t 4", "tac", "fmt -w 72",
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugin", type=Path)
    parser.add_argument("--cpu", default="max")
    args = parser.parse_args()
    plugin = args.plugin.resolve(strict=True)
    env = dict(os.environ, LC_ALL="C")
    sample = b"".join(f"{i:06}\tanchor\talpha beta gamma {i % 29}\n".encode() for i in range(4096))
    with tempfile.TemporaryDirectory(prefix="anchor-utils-") as work:
        log = Path(work) / "observed.jsonl"
        opt = f"{plugin},out={log},crypto=1,peb_walk=0"
        passed = controls = positives = clean = 0
        for label in [*DIGESTS, *CONTROLS]:
            cmd = shlex.split(label)
            path = shutil.which(cmd[0])
            if not path:
                print("Missing:", label)
                continue
            with open(path, "rb") as binary:
                if binary.read(5) != b"\x7fELF\x02":
                    print("Not ELF64:", label)
                    continue
            cmd[0] = path

            def execute(prefix):
                return sp.check_output([*prefix, *cmd], input=sample, timeout=30, cwd=work, env=env)

            native = execute([])
            observed = execute(["qemu-x86_64", "-cpu", args.cpu, "-plugin", opt])
            if native != observed:
                raise RuntimeError(f"Different stdout for {label}")
            events = [json.loads(line) for line in log.read_text().splitlines()]
            if events[-1]["event"] != "plugin_exit" or events[-1]["crypto_limit_reached"] or events[-1]["crypto_site_overflow"]:
                raise RuntimeError(f"Incomplete run for {label}")
            found = {family(x) for x in events if x["event"] == "crypto_match"}
            if label in DIGESTS:
                positives += 1
                passed += found == {DIGESTS[label]}
            else:
                controls += 1
                clean += not found
            print(f"{label:30s} {', '.join(sorted(found)) or '-'}", flush=True)
        print(f"Correct families {passed}/{positives}. Clean controls {clean}/{controls}. "
              f"Missing {len(DIGESTS)+len(CONTROLS)-positives-controls}.")


if __name__ == "__main__":
    main()
