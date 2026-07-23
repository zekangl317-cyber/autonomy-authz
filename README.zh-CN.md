# autonomy-authz

[English](README.md) | [简体中文](README.zh-CN.md)

面向机器人与车辆服务图的最小权限分析、合成与证书生成工具。它把“谁能通过哪些服务调用触达转向、制动、底盘运动或夹爪”等物理效果转化为可重复计算和独立核验的问题。

## 核心能力

- 严格解析并规范化版本化授权策略；
- 验证必需路径和禁止路径，输出最短路径与割集证据；
- 在有界规模内精确合成全局最小授权集合；
- 比较策略版本之间的语义权限漂移；
- 给出确定性的最小修改修复候选；
- 生成带 SHA-256 绑定、可由小型独立检查器复核的规范证书。

## 快速开始

```powershell
$env:PYTHONPATH = "$PWD\src"
python -m autonomy_authz validate examples/vehicle-policy.json
python -m autonomy_authz verify examples/vehicle-policy.json
python -m autonomy_authz synthesize examples/robot-policy.json
python -m unittest discover -s tests -v
```

运行时仅依赖 Python 3.11+ 标准库，不需要 GPU、网络服务、容器、付费接口或硬件设备。完整命令、退出码、策略模型和安全边界见[英文说明](README.md)及[架构文档](docs/architecture.md)。

## 工程边界

结果只覆盖输入服务图表达的系统边界，不等同于形式化证明、安全认证或量产车辆认证。精确合成具有指数级最坏复杂度，因此工具对授权项数量设置了明确上限，并在超限时拒绝给出启发式“最优”结论。

## 协作

刘泽康负责总体设计与主要实现；史浩轩参与集成接口和文档核验。职责说明见 [CONTRIBUTORS.md](CONTRIBUTORS.md)。

采用 [MIT License](LICENSE)。
