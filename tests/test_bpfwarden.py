import json
import subprocess
import sys

from bpfwarden import RULES, render_text, scan_path, scan_text


BAD_C = r'''#define UNPRIVILEGED 1
SEC("kprobe/do_sys_open")
int f(struct pt_regs *ctx) {
    bpf_probe_read(buf, 64, ptr);
    bpf_map_update_elem(&m, &k, &v, BPF_ANY);
    bpf_override_return(ctx, 0);
    bpf_trace_printk("x\n");
    return 0;
}
'''


def test_rules_unique():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))


def test_scan_text_detects_all_severities():
    fs = scan_text(BAD_C, "x.c")
    codes = {f.rule for f in fs}
    assert {"BW001", "BW002", "BW003", "BW005", "BW008"} <= codes
    assert any(f.severity == "critical" for f in fs)


def test_clean_c_no_findings():
    assert scan_text('SEC("tracepoint/syscalls")\nint f(void *ctx){return 0;}\n', "x.c") == []


def test_scan_path_only_c_h_files(tmp_path):
    (tmp_path / "a.c").write_text(BAD_C, encoding="utf-8")
    (tmp_path / "b.md").write_text("bpf_probe_read here", encoding="utf-8")
    rep = scan_path(str(tmp_path))
    assert rep.files_scanned == 1
    assert rep.findings


def test_empty_dir_honest_note(tmp_path):
    rep = scan_path(str(tmp_path))
    assert rep.findings == []
    assert "verifier acceptance is not checked" in " ".join(rep.notes)


def test_two_formats_same_conclusion(tmp_path):
    (tmp_path / "a.c").write_text(BAD_C, encoding="utf-8")
    rep = scan_path(str(tmp_path))
    data = rep.as_dict()
    text = render_text(rep)
    assert str(data["finding_count"]) in text
    for f in data["findings"]:
        assert f["rule"] in text and f["evidence"] in text


def test_cli_demo_and_gate(tmp_path):
    out = tmp_path / "demo"
    base = [sys.executable, "-m", "bpfwarden", "demo", "--dir", str(out)]
    j = subprocess.run(base + ["--format", "json"], capture_output=True, text=True)
    assert j.returncode == 0
    payload = json.loads(j.stdout)
    assert payload["finding_count"] >= 4
    gate = [sys.executable, "-m", "bpfwarden", "scan", str(out), "--fail-on", "critical"]
    assert subprocess.run(gate, capture_output=True).returncode == 1

def test_missing_path_reports_error_and_cli_exits_two(tmp_path):
    from bpfwarden.__main__ import main
    missing = str(tmp_path / "does-not-exist")
    assert scan_path(missing).errors
    assert main(["scan", missing]) == 2
