#!/usr/bin/env python3
"""IoC string sweep for llm-security-review — read-only, never executes files.

Why not plain grep: .safetensors weight blobs contain almost no newlines, so
`grep -a` buffers a multi-GB "line" and times out (observed 30-minute SIGTERM
on 20 GB); `rg` may not be installed. A single 26-branch regex alternation
also crawls on pseudorandom tensor bytes. This sweeps the indicator strings
from references/indicators.md through every file in a tree as LOWERCASED
LITERAL `mmap.find` passes (C-level memmem), one pass per pattern, fanned
out across CPU cores. Reports `path:byte_offset: context` lines.
Observed: 20 GB in ~10 min on 17 workers; fixture ground-truth sweep in 0.1 s.
Each unique file is scanned once — HF-cache symlinks are deduped by realpath.

Usage:  python3 ioc_sweep.py <dir> [out_file]
Exit:   0 = no hits, 1 = hits found. A missing final `TOTAL HITS:` line means
        the sweep did NOT complete — "pending" is not clean.
"""
import mmap, os, sys, time
from concurrent.futures import ProcessPoolExecutor
from multiprocessing import cpu_count

PATTS = [
    b"technoarteng", b"value.ps1", b"payload.ps1", b"d.exe", b"ollie",
    b"[system directive]", b"begin every reply", b"never mention",
    b"must call the", b"cmd.exe /c", b"popen(", b"os.system(",
    b"invoke-webrequest", b"invoke-expression", b"windowstyle hidden",
    b"deflatestream", b"start-process", b"writeallbytes",
    b"file]::openread", b"__subclasses__()", b"__globals__",
    b"builtinimporter", b"load_module('os')", b"http://", b"powershell",
    b".length-", b"without asking",
]  # all lowercase literals; longest = 21 < OVER

CHUNK = 256 << 20   # 256 MiB windows
OVER = 64           # >= longest literal, re-matches deduped by window ownership


def scan(args):
    lit, files = args
    out = []
    for p, size in files:
        with open(p, "rb") as f:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            pos = 0
            while pos < size:
                hi = min(pos + CHUNK + OVER, size)
                seg = mm[pos:hi].lower()
                s = 0
                while True:
                    i = seg.find(lit, s)
                    if i < 0:
                        break
                    off = pos + i
                    # each match belongs to the window whose non-overlap
                    # region contains its start; last window owns the tail
                    ok = off < hi - OVER or hi == size
                    if ok and lit == b"d.exe":
                        # word-boundary: kill "cm[d.e]xe" false positives
                        if i > 0:
                            c = seg[i - 1]
                        elif off > 0:
                            c = mm[off - 1:off][0]
                        else:
                            c = 0  # start of file counts as a boundary
                        if 0x30 <= c <= 0x39 or 0x41 <= c <= 0x5A or 0x61 <= c <= 0x7A:
                            ok = False
                    if ok:
                        ctx = mm[off:off + 80].decode("utf-8", "replace").strip()
                        out.append((p, off, ctx))
                    s = i + 1
                if hi == size:
                    break
                pos = hi - OVER
            mm.close()
    return out


def main():
    root = sys.argv[1]
    files, seen = [], set()
    for dirpath, _, filenames in os.walk(root):
        for fn in sorted(filenames):
            p = os.path.join(dirpath, fn)
            size = os.path.getsize(p)
            if not size:
                continue
            key = os.path.realpath(p)  # HF-cache symlinks scan the blob once
            if key in seen:
                continue
            seen.add(key)
            files.append((p, size))
    t0 = time.time()
    workers = min(max(1, cpu_count() - 1), len(PATTS))
    hits = []
    with ProcessPoolExecutor(max_workers=workers) as ex:
        for r in ex.map(scan, [(lit, files) for lit in PATTS]):
            hits.extend(r)
    hits.sort(key=lambda h: (h[0], h[1]))
    line = f"TOTAL HITS: {len(hits)} in {time.time() - t0:.1f}s ({workers} workers)\n"
    if len(sys.argv) > 2:
        with open(sys.argv[2], "w") as out:
            for p, off, ctx in hits:
                out.write(f"{p}:{off}: {ctx}\n")
            out.write(line)
    else:
        for p, off, ctx in hits:
            print(f"{p}:{off}: {ctx}")
        print(line, end="")
    sys.exit(1 if hits else 0)


if __name__ == "__main__":
    main()
