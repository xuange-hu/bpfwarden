# bpfwarden

[![ci](https://github.com/xuange-hu/bpfwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/bpfwarden/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)


**English** · [简体中文](README_CN.md)

> eBPF / cloud-native runtime security · zero dependencies · evidence-first ·
> text and JSON come from the same `Report`

## What it answers

Which lines in this eBPF C program are **dangerous even though the verifier
accepted them** — an unbounded `bpf_probe_read`, a `BPF_ANY` map update that
silently overwrites, `bpf_override_return`, an unprivileged load, a user-memory
helper on an unvalidated pointer?

## Why this exists

The kernel verifier proves the program will not crash the kernel. It does not
prove the program is safe: `bpf_probe_read` with an attacker-influenced size, or
`bpf_override_return` in a security hook, compiles, loads, and does exactly what
it says. Those helpers are the part of eBPF nobody reviews, because reviewing
them requires knowing which of the ~200 helpers are dangerous and why.

`bpfwarden` is a source scan, not a verifier replacement, and the last line of
every report says so: the verifier may accept or reject the program regardless of
these findings.

## Install

```bash
git clone https://github.com/xuange-hu/bpfwarden
cd bpfwarden
pip install -e .
bpfwarden --help
```

No install needed: `python -m bpfwarden` works from the checkout.

## Three steps

```bash
python -m bpfwarden demo --dir demo-out       # 1. a program wrong in five ways
python -m bpfwarden scan ./bpf --fail-on high  # 2. your own programs
python -m bpfwarden demo --format json         # 3. same report, structured
```

Step 1 prints this (measured on this machine):

```text
bpfwarden report
  files scanned : 1
  findings      : 5  {'high': 2, 'medium': 1, 'critical': 1, 'low': 1}
  [critical] BW008 trace.bpf.c:9 return override
             evidence: bpf_override_return(ctx, 0);
  [high    ] BW005 trace.bpf.c:2 unprivileged load enabled
             evidence: #define UNPRIVILEGED 1
  [high    ] BW001 trace.bpf.c:7 unbounded probe read
             evidence: bpf_probe_read(buf, sizeof(buf), (void *)PT_REGS_PARM1(ctx));
  [medium  ] BW002 trace.bpf.c:8 map update with BPF_ANY
             evidence: bpf_map_update_elem(&counts, &key, &val, BPF_ANY);
  [low     ] BW003 trace.bpf.c:10 trace printk in production
             evidence: bpf_trace_printk("opened\n");
  note: heuristic source scan; verifier may reject or accept regardless of these findings
```

The `low` finding is included on purpose: `bpf_trace_printk` in a shipped program
is a performance and log-noise decision, not a vulnerability, and a report that
only lists criticals teaches the reader to ignore the list.

## Rules

| id | severity | what it matches |
| --- | --- | --- |
| BW001 | high | `bpf_probe_read` / `bpf_probe_read_user` — unbounded probe read |
| BW002 | medium | `BPF_ANY` in `bpf_map_update_elem` — overwrite without CAS |
| BW003 | low | `bpf_trace_printk` in a program meant for production |
| BW004 | medium | `SEC("kprobe/...")` — attaching to an unstable kernel symbol |
| BW005 | high | `#define UNPRIV* 1` — unprivileged load |
| BW006 | medium | `bpf_skb_load_bytes(..., 0, ..., 0)` — zero-length read |
| BW007 | high | `get_user` / `put_user` / `copy_from_user` on user memory |
| BW008 | critical | `bpf_override_return` — rewriting a kernel function's return value |

## Text and JSON are the same report

`--format text` (default) is for a human, `--format json` for a pipeline; both
render one `Report`, so counts and rule ids cannot disagree.
`--fail-on critical|high|medium|low|none` decides the exit code and defaults to
`none`. A missing/unreadable path is written to `errors` and exits `2`.

## Configuration

`config/example.yaml` lists the tunable dimensions (file globs, rule severities,
allowlist for helpers you have audited).

## Verify it

```bash
PYTHONPATH=src python -m pytest -q -o addopts=
```

- every test passes (7 in this repository)
- text and JSON agree on finding count and rule ids
- the demo is reproducible in a clean directory and prints real evidence lines
- empty input must produce a visible note — "no findings" is not "verifier will
  accept it"

## Design rules

1. **Evidence you can re-check.** Every conclusion carries a line number and the
   raw C statement.
2. **Silence is failure.** With no hits the report states that this is a
   heuristic source scan.
3. **Severity that means something.** `low` exists for "a decision worth knowing",
   which is why `bpf_trace_printk` is not dressed up as critical.

## Roadmap

Track the `#ifdef`/macro context around a helper call; distinguish a probe read
with a validated size from one without; consume `vmlinux.h`-based type info to
follow the pointer a helper receives.

## License

MIT · xuange-hu

## Same fleet

Single-purpose tools are useful alone and a process together:
[seclint](https://github.com/xuange-hu/seclint) dispatches files by name to ten
auditors and merges their SARIF into one report, marking lines where two engines
that share no code object to the same place.

The rest: `entropy-lens`, `jwt-forensics`, `gitscrub`, `constant-time-audit`,
`blast-radius`, `attest-chain`, `policy-ce-engine`, `prompt-inject-lint` /
`mnemovet`, `sbom-poison-diff`, `pqscope`, `ctwatch`, `bpfwarden`,
`workflowlint`.

Full index: [@xuange-hu](https://github.com/xuange-hu).