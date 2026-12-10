#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-or-later
"""Summarize local symbol-analysis data as Markdown fragments."""
from collections import Counter, defaultdict
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent
SYM = ROOT / "vendor" / "analysis" / "symbols"
OUT = ROOT / "vendor" / "analysis" / "report"
OUT.mkdir(parents=True, exist_ok=True)

CAT_ORDER = [
    "stdio internals", "fortify/chk", "malloc", "resolver/NSS", "pthreads",
    "ld.so internals", "ctype", "regex", "locale", "iconv",
    "LFS *64 aliases", "C23 additions", "RPC/XDR", "thread_db", "misc",
]


def read_text(path):
    try:
        return path.read_text()
    except OSError as exc:
        raise SystemExit(f"build_report_fragments: cannot read {path}: {exc}") from exc


def read_tsv(path, fields, header=False):
    rows = []
    for lineno, line in enumerate(read_text(path).splitlines(), 1):
        if not line.strip():
            continue
        row = line.split("\t")
        if len(row) != fields:
            raise SystemExit(
                f"build_report_fragments: {path}:{lineno}: expected {fields} "
                f"tab-separated fields, got {len(row)}")
        rows.append((lineno, row))
    return rows[1:] if header else rows


def load_rows():
    rows = []
    path = SYM / "gap-categories.tsv"
    for lineno, (cat, name, source, n, ver) in read_tsv(path, 5, header=True):
        try:
            count = int(n)
        except ValueError:
            raise SystemExit(
                f"build_report_fragments: {path}:{lineno}: invalid count {n!r}") from None
        rows.append({"cat": cat, "name": name, "source": source,
                     "n": count, "ver": ver})
    return rows


def load_counts():
    counts = {}
    path = SYM / "corpus-counts.tsv"
    for lineno, (base, n, ver) in read_tsv(path, 3):
        try:
            counts[base] = (int(n), ver)
        except ValueError:
            raise SystemExit(
                f"build_report_fragments: {path}:{lineno}: invalid count {n!r}") from None
    return counts


def hint(row):
    name, cat = row["name"], row["cat"]
    if cat == "LFS *64 aliases":
        base = name[:-2] if name.endswith("64") else name
        extra = ("; check struct stat/statfs layout" if base.startswith(
            ("stat", "fstat", "lstat", "fstatat", "statvfs", "fstatvfs")) else "")
        return f"Alias to `{base}` on LP64{extra}"
    if cat == "C23 additions":
        if name.startswith("__isoc23_strto"):
            return "Alias to strto*; differs on `0b` prefix"
        if name.startswith("__isoc23_"):
            return "Alias to non-C23 function; differs on `%i`/`0b`"
        if name.startswith("stdc_"):
            return "C23 <stdbit.h> helper; map to builtin"
    if cat == "malloc" and "obstack" in name:
        return "Port GNU obstack (glibc malloc/obstack.c or gnulib)"
    if cat == "regex":
        return "Port GNU regex (glibc regex/ or gnulib)"
    if cat == "fortify/chk":
        return "Thin bounds-check wrapper; add to gcompat"
    if cat == "pthreads":
        return "Implement over existing musl primitive"
    if cat == "stdio internals":
        return "Requires glibc FILE layout; shim or reject"
    if cat == "ctype":
        return "Compat table shim; must stay locale-consistent"
    if cat == "ld.so internals":
        return "Private loader ABI; only glibc's own DSOs use it"
    if cat == "resolver/NSS":
        return "Legacy resolver/NSS ABI; implement if libresolv consumers matter"
    if cat == "RPC/XDR":
        return "Port Sun RPC/XDR (glibc sunrpc/) if legacy apps matter"
    if cat == "thread_db":
        return "Only needed by gdb/thread debugging"
    if cat == "locale":
        return "glibc locale internals; not portable to musl locale model"
    if cat == "iconv":
        return "Port gconv modules or wrap musl iconv"
    return {
        "canonicalize_file_name": "`realpath(name, NULL)`",
        "rpmatch": "yes/no answer parser; locale rules",
        "strerrorname_np": "errno-to-name table",
        "close_range": "syscall `close_range`",
        "closefrom": "loop over /proc/self/fd or `close_range`",
        "posix_spawn_file_actions_addclosefrom_np": "extend file_actions",
        "arc4random": "wrap getrandom(2)",
        "__fread_unlocked_chk": "fread_unlocked + bounds check",
        "__openat_2": "fortify wrapper over openat",
    }.get(name, "Implement or shim individually")


def wrap_names(items, width=110):
    lines, cur = [], ""
    for it in items:
        if cur and len(cur) + len(it) + 2 > width:
            lines.append(cur)
            cur = ""
        cur += (", " if cur else "") + it
    if cur:
        lines.append(cur)
    return "\n".join(lines)


def main():
    rows = load_rows()
    counts = load_counts()
    by_cat = defaultdict(list)
    for r in rows:
        by_cat[r["cat"]].append(r)

    lines = ["| Category | Gap symbols | Referenced by corpus | Top referenced symbol |",
             "|---|---:|---:|---|"]
    for cat in CAT_ORDER:
        rs = by_cat[cat]
        if not rs:
            continue
        ref = [r for r in rs if r["n"]]
        top = max(rs, key=lambda r: r["n"])
        lines.append(f"| {cat} | {len(rs)} | {len(ref)} | "
                     f"`{top['name']}` ({top['n']}) |")
    (OUT / "category-summary.md").write_text("\n".join(lines) + "\n")

    ref = sorted((r for r in rows if r["n"]), key=lambda r: (-r["n"], r["name"]))
    lines = ["| # | Symbol | Category | Binaries | GLIBC version | Suggested implementation |",
             "|---:|---|---|---:|---|---|"]
    for i, r in enumerate(ref, 1):
        ver = r["ver"].split("@")[-1] if "@" in r["ver"] else "unversioned"
        lines.append(f"| {i} | `{r['name']}` | {r['cat']} | {r['n']} | "
                     f"{ver} | {hint(r)} |")
    (OUT / "priority.md").write_text("\n".join(lines) + "\n")

    out = []
    for cat in CAT_ORDER:
        rs = sorted(by_cat[cat], key=lambda r: (-r["n"], r["name"]))
        if not rs:
            continue
        refn = sum(1 for r in rs if r["n"])
        out.append(f"### {cat} ({len(rs)} symbols, {refn} referenced)\n")
        items = [f"`{r['name']}`" + (f"({r['n']})" if r["n"] else "") for r in rs]
        out.append("```\n" + wrap_names(items) + "\n```\n")
    (OUT / "gap-lists.md").write_text("\n".join(out) + "\n")

    versions = {}
    for line in read_text(SYM / "glibc-ld.versioned.txt").splitlines():
        name, _, ver = line.partition("@")
        versions[name] = ver
    ld_gap = read_text(SYM / "gap-ld.txt").split()
    items = [f"`{n}`@{versions.get(n, '?')}" for n in sorted(ld_gap)]
    (OUT / "ld-gap.md").write_text("```\n" + wrap_names(items) + "\n```\n")

    per_pkg = defaultdict(lambda: {"files": set(), "syms": set()})
    path = SYM / "corpus-undefined.tsv"
    for lineno, (name, _bind, path_) in read_tsv(path, 3):
        p = Path(path_)
        if not p.is_absolute():
            p = ROOT / p
        try:
            rel = p.relative_to(ROOT / "vendor" / "corpus")
        except ValueError:
            raise SystemExit(
                f"build_report_fragments: {path}:{lineno}: {path_} is outside "
                f"{ROOT / 'vendor' / 'corpus'}") from None
        pkg = rel.parts[0]
        per_pkg[pkg]["files"].add(path_)
        per_pkg[pkg]["syms"].add(name.split("@")[0])
    lines = ["| Debian package | ELF binaries with GLIBC refs | Unique GLIBC symbols |",
             "|---|---:|---:|"]
    for pkg in sorted(per_pkg):
        d = per_pkg[pkg]
        lines.append(f"| {pkg} | {len(d['files'])} | {len(d['syms'])} |")
    (OUT / "corpus-packages.md").write_text("\n".join(lines) + "\n")

    refs = Counter()
    bins = defaultdict(set)
    for _lineno, (name, _bind, path_) in read_tsv(SYM / "corpus-undefined.tsv", 3):
        if "@GLIBC_" in name:
            ver = name.split("@GLIBC_")[1]
            refs[ver] += 1
            bins[ver].add(path_)

    def version_key(ver):
        try:
            return [int(x) for x in ver.split(".")]
        except ValueError:
            raise SystemExit(
                f"build_report_fragments: invalid GLIBC version {ver!r}") from None

    lines = ["| GLIBC version | Symbol references | Distinct binaries |",
             "|---|---:|---:|"]
    for ver in sorted(refs, key=version_key):
        lines.append(f"| GLIBC_{ver} | {refs[ver]} | {len(bins[ver])} |")
    (OUT / "version-histogram.md").write_text("\n".join(lines) + "\n")

    print("wrote fragments to", OUT)


if __name__ == "__main__":
    main()
