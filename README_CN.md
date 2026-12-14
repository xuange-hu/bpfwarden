# bpfwarden

[English](README.md) · **简体中文**

[![ci](https://github.com/xuange-hu/bpfwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/bpfwarden/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)


> **eBPF / 云原生运行时安全** · 零依赖 · 证据式输出 · 两种格式同一结论

## 定位（一句话）
静态审计 eBPF C 程序，揪出无界 probe read、BPF_ANY 覆盖、unprivileged 加载、return override 等风险模式。

## 市场痛点
eBPF 程序跑在内核态，verifier 只保证不崩溃不保证安全； dangerous helper 混进代码没人审。

## 安装

```bash
git clone https://github.com/xuange-hu/bpfwarden
cd bpfwarden
pip install -e .
bpfwarden --help
```

装完就有 `bpfwarden` 命令；也可以不装，直接 `python -m bpfwarden`。

## 三步跑通

```bash
cd bpfwarden
python -m bpfwarden demo --dir demo-out --format text
```

真实输出要点：BW001/BW002/BW003/BW005/BW008 命中；bpf_override_return 判 critical

不传 `--format` 默认 text；传 `--format json` 得到结构化结果，两种格式**共用同一 Report**，结论一致。
`--fail-on` 可设门禁（默认 none，不拦截）；有发现时按严重级返回 exit 1。

## 配置文件
`config/example.yaml` 给出关键可调参数（本工具本体零依赖，配置示例用于说明可调维度与集成方式）。

## 验证标准

```bash
PYTHONPATH=src python -m pytest -q -o addopts=
```

- 全部测试通过（本仓 7 项）
- text 与 json 的 finding 数与规则号一致
- demo 在干净目录可复现，输出含真实证据行
- 空输入必须产出可见 note（「无发现 ≠ 安全」）

## 设计身份

1. **证据可复核**：每条结论带行号 + 原始证据行，能自己验证而非被信任。
2. **静默即失败**：无命中时显式说明检测边界，不让用户误以为通过即安全。
3. **异常兜底宽**：解析失败给明确错误，不吞掉、不裸栈。

## 可扩展方向
解析 BTF 与 CO-RE 重定位；对接 cilium/ebpf 生态；运行时行为基线对比

## 许可
MIT · xuange-hu

## 同一支工具箱

单点工具各自好用，合起来才是流程：[seclint](https://github.com/xuange-hu/seclint)
按文件名把配置分派给十个审计器（Dockerfile / compose / .env / TLS / sshd /
sudoers / crontab / GitHub Actions / 密钥 / 镜像层），把各自的 SARIF 归并成一份报告，
并标出「两个不共享代码的引擎在同一行上都反对」的那几行。

其余工具：`entropy-lens`（熵扫描）、`jwt-forensics`（JWT 拆解）、
`gitscrub`（历史里的密钥）、`constant-time-audit`（时序侧信道候选点）、
`blast-radius`（凭据可达性）、`attest-chain`（声明与产物一致）、
`policy-ce-engine`（工具调用序列策略）、`prompt-inject-lint` / `mnemovet`
（注入诱导模式）、`sbom-poison-diff`（SBOM 投毒信号）、`pqscope`（后量子迁移）、
`ctwatch`（CT 新证书）、`bpfwarden`（eBPF 静态审计）、`workflowlint`（CI 配置）。

全库索引在 [@xuange-hu](https://github.com/xuange-hu)。
