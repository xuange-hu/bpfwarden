# bpfwarden · 设计说明

## 定位
静态审计 eBPF C 程序，揪出无界 probe read、BPF_ANY 覆盖、unprivileged 加载、return override 等风险模式。

## 核心机制
BW001/BW002/BW003/BW005/BW008 命中；bpf_override_return 判 critical

## 数据流
输入 → 解析/归一 → 规则匹配/状态机 → Report（单一数据源） → text/json 两种渲染。

## 约定
- 两格式同结论：渲染层只读同一个 Report，不各自判断。
- 静默可见：无 finding 时写 note 说明检测边界。
- 零第三方依赖：全部用 Python 标准库实现解析器。

## 后续
解析 BTF 与 CO-RE 重定位；对接 cilium/ebpf 生态；运行时行为基线对比
