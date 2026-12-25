"""CLI for bpfwarden."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import render_text, scan_path


DEMO_C = r'''#include <bpf/bpf_helpers.h>
#define UNPRIVILEGED 1
struct { __uint(type, BPF_MAP_TYPE_HASH); } counts SEC(".maps");
SEC("kprobe/do_sys_open")
int trace_open(struct pt_regs *ctx) {
    char buf[64];
    bpf_probe_read(buf, sizeof(buf), (void *)PT_REGS_PARM1(ctx));
    bpf_map_update_elem(&counts, &key, &val, BPF_ANY);
    bpf_override_return(ctx, 0);
    bpf_trace_printk("opened\n");
    return 0;
}
'''


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="bpfwarden", description="eBPF C program security audit")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("path")
    s.add_argument("--format", choices=("text", "json"), default="text")
    s.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"), default="none")
    d = sub.add_parser("demo")
    d.add_argument("--dir", required=True)
    d.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.cmd == "demo":
        os.makedirs(args.dir, exist_ok=True)
        with open(os.path.join(args.dir, "trace.bpf.c"), "w", encoding="utf-8") as fh:
            fh.write(DEMO_C)
        args.path = args.dir

    rep = scan_path(args.path)
    if args.format == "json":
        print(json.dumps(rep.as_dict(), ensure_ascii=False, indent=2))
    else:
        print(render_text(rep))
    if rep.errors:
        return 2
    if getattr(args, "fail_on", "none") != "none":
        rank = ("critical", "high", "medium", "low")
        threshold = rank.index(args.fail_on)
        if any(rank.index(f.severity) <= threshold for f in rep.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
