#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-or-later
"""Categorize glibc-exported symbols that musl+gcompat do not provide.

Reads the symbol lists produced under vendor/analysis/symbols/ and writes
vendor/analysis/symbols/gap-categories.tsv plus a small summary to stdout.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SYM = ROOT / "vendor" / "analysis" / "symbols"

# Ordered rules: first match wins.  Names are unversioned base names.
RULES = [
    ("fortify/chk", r"(^__.*_chk$|_chk$|^__chk_fail$|^__fortify_fail$|"
                    r"^__open(_64)?_2$|^__openat(_64)?_2$|^__fdelt_(chk|warn)$|"
                    r"^__longjmp_chk$|^__readlink_chk$|^__readlinkat_chk$)"),
    ("ld.so internals", r"^(_dl_|_r_debug$|__libc_dl|__libc_stack_end$|"
                        r"__libc_argv$|__libc_argc$|__libc_enable_secure$)"),
    ("pthreads", r"^((__)?pthread_|_pthread_|(__)?sem_|__libc_pthread|__nptl_)"),
    ("resolver/NSS", r"^((__)?res_|_res$|__res|_nss_|__nss_|_nsl_|(__)?ns_|"
                     r"(__)?dn_|getaddrinfo|freeaddrinfo|gai_|__gai_|"
                     r"gethostby|getnetby|getservby|getproto|getnameinfo|"
                     r"herror$|hstrerror$|_sethtent|_gethtent|_endhtent|"
                     r"__h_errno|__libc_res|iruserok|ruserok)"),
    ("malloc", r"^((__)?(malloc|free|calloc|realloc|memalign|valloc|pvalloc|"
               r"posix_memalign|mallopt|mallinfo|malloc_usable_size|"
               r"malloc_trim|malloc_stats|mcheck|mtrace|muntrace|"
               r"malloc_get_state|malloc_set_state)(_|$)|"
               r"__libc_(malloc|free|calloc|realloc|memalign)$|"
               r"__.*(malloc|free|morecore|memalign).*hook$|__morecore$|"
               r"__default_morecore$|_?obstack_)"),
    ("stdio internals", r"^(_IO_|__stdio|__f(read|write|getc|putc|seek|tell|"
                        r"open|close|flush|ileno)|__printf|__fprintf|"
                        r"__vfprintf|__snprintf|__vsnprintf|__sprintf|"
                        r"__vsprintf|__asprintf|__vasprintf|__dprintf|"
                        r"__vdprintf|__getdelim|__overflow$|__underflow$|"
                        r"__uflow$|__popen|__pclose|__fseeko|__ftello|"
                        r"__fgetws|__fputws|__fwide|__fwprintf|__swprintf|"
                        r"__vfwprintf|__vswprintf|__wprintf|__open_memstream|"
                        r"__fmemopen|__old_)"),
    ("ctype", r"^(__ctype|_tolower$|_toupper$|__isctype|__toascii$)"),
    ("regex", r"^((__)?re_|reg(comp|exec|error|free)|__reg(comp|exec|error|free)|"
              r"re_max_failures$|re_syntax_options$)"),
    ("locale", r"^(_nl_|__nl_|__locale|__libc_tsd_LOCALE|__mb|__wc|__collate|"
               r"__numeric|__monetary|__time_|__strfmon|strfmon|__gettext|"
               r"__dcgettext|__dgettext|__ngettext|__textdomain|"
               r"__bindtextdomain)"),
    ("iconv", r"^_*(gconv|iconv)"),
    ("C23 additions", r"^(__isoc23_|stdc_)"),
    ("LFS *64 aliases", r"(64|64v2)$"),
    ("RPC/XDR", r"^(xdr_|svc_|clnt_|pmap_|authdes_|_?key_|__rpc_|__libc_rpc_|"
                 r"xencrypt|xdecrypt|_xdecrypt|xprt_|ntp_|getnetconfig|"
                 r"getnetpath|getpublickey|getsecretkey|svcauth|svcudp|svcerr|"
                 r"registerrpc)"),
    ("thread_db", r"^_thread_"),
]


def categorize(name: str) -> str:
    for cat, pat in RULES:
        if re.search(pat, name):
            return cat
    return "misc"


def read_text(path: Path) -> str:
    try:
        return path.read_text()
    except OSError as exc:
        raise SystemExit(f"categorize_symbols: cannot read {path}: {exc}") from exc


def read_tsv(path: Path, fields: int) -> list[tuple[int, list[str]]]:
    rows = []
    for lineno, line in enumerate(read_text(path).splitlines(), 1):
        if not line.strip():
            continue
        row = line.split("\t")
        if len(row) != fields:
            raise SystemExit(
                f"categorize_symbols: {path}:{lineno}: expected {fields} "
                f"tab-separated fields, got {len(row)}")
        rows.append((lineno, row))
    return rows


def load_counts() -> dict[str, tuple[int, str]]:
    counts: dict[str, tuple[int, str]] = {}
    path = SYM / "corpus-counts.tsv"
    if path.exists():
        for lineno, (base, n, ver) in read_tsv(path, 3):
            try:
                counts[base] = (int(n), ver)
            except ValueError:
                raise SystemExit(
                    f"categorize_symbols: {path}:{lineno}: invalid count {n!r}") from None
    return counts


def main() -> None:
    counts = load_counts()
    rows = []
    for source, fname in (("libc", "gap-libc.txt"), ("ld", "gap-ld.txt")):
        for name in read_text(SYM / fname).split():
            n, ver = counts.get(name, (0, ""))
            rows.append((categorize(name), name, source, n, ver))
    rows.sort(key=lambda r: (r[0], -r[3], r[1]))

    out = SYM / "gap-categories.tsv"
    try:
        with out.open("w") as fh:
            fh.write("category\tsymbol\tsource\tcorpus_binaries\tversioned_ref\n")
            for r in rows:
                fh.write("\t".join(map(str, r)) + "\n")
    except OSError as exc:
        raise SystemExit(f"categorize_symbols: cannot write {out}: {exc}") from exc

    cats: dict[str, list] = {}
    for r in rows:
        cats.setdefault(r[0], []).append(r)
    print(f"{'category':20} {'gap':>5} {'referenced':>10} {'top symbol'}")
    for cat, rs in sorted(cats.items(), key=lambda kv: -sum(1 for r in kv[1] if r[3])):
        ref = [r for r in rs if r[3]]
        top = max(rs, key=lambda r: r[3])
        print(f"{cat:20} {len(rs):5} {len(ref):10} {top[1]} ({top[3]})")
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main()
