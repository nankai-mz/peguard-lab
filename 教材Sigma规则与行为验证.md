# 教材 Sigma 规则与行为验证

2026-12-22 · 离线复核 · [逐文件覆盖表](rules/course/evidence/textbook-coverage.csv) · [可复算记录](rules/course/evidence/textbook-replay.json) · [回归日志](results/textbook-sigma-tests.log)

**第 3 章和第 7 章已取得可回查到原始记录的行为命中。第 11 章有一条受控组件写文件的摘录命中。现有原始 Sysmon XML 中没有教材命中。** 本轮未运行样本，未把其他工具的记录包装成 Sysmon XML，也未向静态判定或自动隔离流程注入回放结果。

## 一、资料核查

| 实验 | 可用材料及处理 |
|---|---|
| 一、二 | 第 1 章静态分析、YARA 和样本清单。第 1 章文件落地规则为静态假设 |
| 三 | 工具部署报告及 procmon_lab3.CSV。选用一次完整的无害文件操作记录作对照，排除重复导出 |
| 四 | 第 3 章动态报告、原件清单和 17 份 Procmon CSV。按 evidence_manifest.json 核对每份输入长度与 SHA-256 |
| 五 | 五个指定真实样本的 Sysmon 事件。lab5_capture.xml 与 legacy_capture.xml 的 SHA-256 相同，只计一次。另计 appcontainer_attempts.xml。配置文件不参与回放 |
| 六 | 第 7 章原生调试 10 轮。按 SHA256SUMS.csv 核对样本清单、run.json 和 debug_events.jsonl，逐轮比较两种事件表示。排除 Unicorn 模拟结果 |
| 七 | R77 可见性对照，未作为教材样本标签 |
| 八 | 第 11 章报告、上次核验动态版 ZIP 时留存的 [6 行事件摘录](rules/course/evidence/lab11-event-excerpt.csv)。当前未找到原 ZIP，无法重新校验其成员或完整事件 |

八份报告的文件摘要保存在 JSON 的 files 中。实验四与六的各四条样本清单均与教材清单逐项核对。清单上的摘要不能自动证明某次运行的映像字节相同，尤其要区分 DLL 宿主、解出的载荷和重定向路径。

## 二、覆盖口径

- [23 条 Windows 行为规则](rules/course/sigma/textbook)按进程创建、模块加载、文件创建、注册表值写入分类。[5 条原生调试规则](rules/course/native_sigma)使用本项目自定义日志类别 peguard_api_return，由专门的离线适配器加载。合计 28 条行为规则涉及 24 个清单条目，其中包含共享条件、静态假设和受控组件。
- [61 条身份规则](rules/course/sigma/textbook_identity)覆盖 52 个 EXE、11 个 DLL、2 个 SYS 条目的 61 个不同 SHA-256。分别要求事件 1、7、6 的 Hashes 字段存在完整摘要。须实际采集相应事件并启用 SHA-256。Lab18_05.exe 仅验证匹配条件。驱动加载缺乏 ProcessGuid 时不能直接关联到根进程。
- 4 对同摘要条目共用身份规则。Lab03-04 与 Lab09-01、Lab03-03 与 Lab12-02、Lab01-03 与 Lab18-02、Lab01-01.dll 与 Lab07-03.dll 各保留两个名称。某章日志不会重复计为另一章实测。
- 其余 7 个脚本、配置、PDF 和二进制数据文件保留静态清单身份。不将解释器或阅读器进程摘要当作输入文件摘要。
- GUI 课程组共 94 条，包含上述 84 条 Windows 规则和实验五既有 10 条。原生调试规则不传给 Sysmon 解析器。

## 三、回放结果

| 来源 | 原记录数 | 进入适配或匹配的记录 | 命中 |
|---|---:|---:|---|
| 实验四 Procmon | 26,759 | 99 | 8 条规则共 16 次 |
| 实验六原生调试 | 730 | 55 对调用与返回 | 5 条规则共 7 次 |
| 实验八摘录 | 6 | 6 | 1 条受控组件规则命中 1 次 |
| 实验三无害对照 | 676 | 2 | 0 次 |
| 实验五去重 XML | 17,345 | 6,133 | 教材 0 次。原有规则复现 5 次身份命中和 2 次 WannaCry 文件创建 |

次数按记录统计。重复运行、共享规则和同一进程的不同操作均会影响次数。这些数据用于已知样本回归，不能据此计算总体检出率或误报率。

### 实验四

Procmon 仅投影 SUCCESS 的 Process Create、RegSetValue 和明确标记 OpenResult: Created 的非目录 CreateFile。仅有打开或写入不当作创建。进程名只提供后缀，时间保留原时分秒。下列序号按 CSV 逻辑记录从 1 开始，不含表头。完整相对路径、PID、记录序号和规则 ID 见 JSON 的 hits。

| 样本 | 命中与原始定位 | 结论边界 |
|---|---|---|
| Lab03-01 | r4_lab1_controlled_compat 第 308、316 条，创建 vmx32to64.exe 并写 VideoDriver | 受控兼容轮次，未证明重启后生效 |
| Lab03-02 | lab2_compat 第 665 条及 lab2_network 第 666 条，rundll32 写 Irmon 的 ServiceDll，值指向 Lab03-02.dll | 支持服务配置写入 |
| Lab03-03 | 3 次创建 svchost 子进程。lab3_payload_keylog 第 347 条另见日志文件创建 | 前者不能单凭进程名证明替换，后者属于提取载荷测试 |
| Lab03-04 | lab4_second_clean 第 6092、6896 条分别为删除请求与文件创建。4 份日志另有 6 次 XPS 配置值写入 | 保留 Microsoft 后的空格。写入包括清空配置，未将命令行当作删除成功 |

### 实验六

校验同一轮次、PID、线程、API 名和调用序号后，比较返回值。下列数字均为原始事件序号。

| 样本 | 核查结果 |
|---|---|
| Lab07_01.exe | PID 6036 创建互斥体取得句柄，两个重复实例也取得句柄。服务调用 38 → 41 返回 0，错误 6。命中的是创建尝试 |
| Lab07-02.exe | PID 6940，56 → 58 导航返回 0。目标已指向本地，不能证明外部访问 |
| Lab07-03.exe | PID 3132，30 → 39 复制成功。有效目标在私有 deploy 目录，系统部署规则未命中 |
| Lab07-03.dll | PID 3772 的受控宿主有模块加载记录，53 → 55 回环连接成功。另一次 PID 1748 返回失败，错误 10061，成功规则未命中 |

### 实验八

2026-12-07 的归档核验输出记录了动态版 ZIP 摘要 `fe78710eca4fe6cfc90aa1a5b90b07d9ead8c1de672c4c824ebe068a5f2613bb`。这是历史记录，未在本轮重新计算。摘录仅有时间、事件号、记录号、PID、映像与目标基本名。未补造完整路径、哈希或进程 GUID。

记录 3089505 的 PID 12892 为 dllloadharness.exe，目标为 kernel64x.dll，符合手动加载组件测试。3087888、3088010、3089496 和 3090060 均为 PowerShell 取证复制，全部排除。3088598 仅记录 Outlook 测试进程创建，不能替代事件 7。GinaDLL、AppInit_DLLs 和文件变化有报告支持，仍待原始事件验证。没有证据证明真实登录回调、邮件外传或索引服务激活。

## 四、复算

在项目根目录使用 PowerShell 7。默认从上一级的“实验”目录读取原始资料，目录变化可加 `--archive`。核对模式不改写证据。

```powershell
.\.venv\Scripts\python.exe -X utf8 scripts\replay-textbook-sigma.py --check rules\course\evidence\textbook-replay.json
```

成功时首行显示 `Verified archived replay`。需要另存一轮可把 `--check` 换成 `--output` 并指定新文件。代码、规则及项目内文本按 LF 比较，原始归档按字节比较。回放脚本保留各来源独立统计，原始证据包无需随项目分发。

仅有项目源码时可执行下列测试。测试检查合成正反例、摘要分隔符、错误事件类型、调用配对、覆盖表和既有回放记录的一致性，不替代原始归档复算。

```powershell
$env:PYTHONPATH = 'src;tests'
.\.venv\Scripts\python.exe -X utf8 -m unittest -v test_textbook_sigma
```
