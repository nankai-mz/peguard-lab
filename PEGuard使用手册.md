# PEGuard 使用手册

2026-12-22 源码修订版，课程原型。历史候选版已在 Win10 来宾通过 104 项回归，并完成桌面操作复核和 209 个文件的静态联合评测。评测指标与适用范围见[技术报告](PEGuard技术报告.md)。

## 1. 启动和工作目录

宿主命令使用 PowerShell 7，从项目目录运行：

```powershell
Set-Location -LiteralPath 'D:\缪臻\日常应用\南开大学\大三上\恶意代码分析与防治\杀毒软件开发'
.\.venv\Scripts\python.exe -m peguard --help
.\.venv\Scripts\python.exe -m peguard gui
```

本机已经配置 Python 3.12 环境。新机器先创建 Windows x64 的 Python 3.12 虚拟环境，再按 README 的锁文件安装并执行 `pip check`；历史候选版完成过来宾离线验证，本次修订尚未在新机器上全流程验收。默认功能无需管理员权限；来宾安装 Sysmon 是另一个需要管理员权限的步骤。

软件支持手动 PE 静态扫描、模糊指纹比较、导出日志规则匹配、样本关联和隔离恢复；当前没有实时文件拦截服务，也不会自动启动虚拟机执行未知文件。

## 2. 图形界面扫描

界面有“查杀中心”“隔离区”“引擎资源”“历史记录”和“Sysmon 日志”五个页面。

1. 在“引擎资源”选择“内置实验规则”“课程自编规则”或“公开规则 (Signature-Base)”，可多选。默认勾选内置组和公开组，共 42 条。可用“浏览…”选择资源，SHA-256 库可单独关闭。自有 YARA 文件可填在附加路径框，多个路径用分号隔开。点击“验证引擎资源”检查实际可编译的规则及条数。
2. 在“查杀中心”选择文件或目录。递归扫描、模糊指纹和 YARA 默认开启；AI、自动隔离默认关闭。
3. 可勾选“启用 EMBER2024 AI 智能研判”。在引擎资源页确认加载 models/ember-pe.txt，保留同目录的 ember-pe.txt.json。候选阈值约 0.98433，以 JSON 全精度值为准。单独使用模型时达到阈值会标记为可疑。选中的引擎资源加载失败会中止扫描，不会静默跳过该引擎。
4. 点击“开始全面扫描”。查看每个文件的判定、跳过原因及命中证据。勾选“仅显示告警和未完成项”可隐藏未检出行，导出仍含全部记录。自动隔离失败原因显示在对应行，结束时汇总次数。正在执行的原生引擎调用结束后，取消才会完成。
5. 扫描结束或取消完成后，可将已处理文件的逐条结果导出为 JSONL。选择新文件名，已有文件会保留。
6. 在“历史记录”选中会话，点“查看结果”。双击文件行可回查证据，也可重新导出 JSONL。取消会话只保留已处理结果。新版 CLI 加 `--record-history` 也会保存逐文件记录。旧版摘要会话只能查看已有信息。

图形界面的静态扫描只读取输入 PE。可在“Sysmon 日志”页匹配已有事件，使用 `correlate` 命令关联静态结果与进程树。

## 3. 无需真实样本的关联演示

以下脚本只生成不完整、不可执行的 PE 头部 `.bin` 和虚构 XML，不运行其中任何进程。输出目录必须尚不存在：

```powershell
.\.venv\Scripts\python.exe scripts\prepare-association-demo.py --output-dir results\association-demo
.\.venv\Scripts\python.exe -m peguard correlate --events results\association-demo\events.xml --analysis-manifest results\association-demo\analysis-manifest.json --scan-results results\association-demo\static.jsonl --rule rules\sigma\proc_creation_ransomware_shadowcopy_delete.yml --rule rules\sigma\proc_creation_suspicious_powershell.yml --allow-synthetic --output results\association-demo\report.json
```

预期退出码为 0；报告 `source_kind=synthetic_fixture`、`association_status=bound`，进程树有 2 个进程，关联 Sigma 告警有 1 条，另一个相同 PID 的背景进程不参与关联。原静态判定仍为 `no_detection`，建议为 `review`，自动处置为 `none`。

不带 `--allow-synthetic` 会拒绝该示例。这些文件不能用作真实采集证据、训练数据或检出率评测数据。重跑时选择新目录，保留旧报告。

## 4. 静态扫描命令

已有演示目录后，可只读扫描其中的 `.bin`：

```powershell
.\.venv\Scripts\python.exe -m peguard scan results\association-demo\inert-format-gate.bin --hash-db rules\hashes\malware_hashes.json --fuzzy-db rules\fuzzy\fuzzy_signatures.json --yara-rule rules\yara\hacktools.yar --yara-rule rules\yara\packers.yar --yara-rule rules\yara\ransomware.yar --output results\manual-static.jsonl
```

扫描实际目录时换成自己的目录并加 `--recursive`。默认 4 线程；可用 `--workers 8 --completion-order` 先输出完成的任务。完成顺序下应按结果的 `path` 对应输入，不按行号对应。

`scan` 需指定 YARA、非空指纹库或 AI。仅计算摘要时显式加 `--hash-only`，计算模糊指纹可用 `--fuzzy-hashes`。纯指纹模式输出 `unknown`，不能用于检测指标或静动态关联。GUI 和上述完整 CLI 示例的默认资源选择不同。`scan --output` 会覆盖已有非输入结果文件，请使用新的文件名；它会拒绝覆盖输入文件。

`scan` 和 `benchmark` 都可用 `--yara-group public` 加载公开组。重复使用 `--yara-group builtin` 或 `--yara-group course` 可合用多组。`--yara-rule` 仍可追加自有规则文件。 [公开规则版本及许可](rules/public/signature-base/manifest.json)

默认最大文件大小为 512 MiB、YARA 单文件超时为 10 秒、AI 最大文件大小为 64 MiB。可用对应的 `--max-file-mib`、`--yara-timeout`、`--ai-max-file-mib` 调整。CLI 自动隔离和历史记录需要显式启用 `--quarantine-malicious`、`--record-history`。

## 5. 阅读扫描结果

| 字段或取值 | 含义 |
|---|---|
| `status=scanned` | 本次所选静态路径已完成；不代表所有可能引擎均启用 |
| `verdict=no_detection` | 所选引擎未告警，不能判定为良性 |
| `verdict=suspicious` | 有可疑证据，需查看来源和规则的适用范围 |
| `verdict=malicious` | 当前配置的精确命中或融合策略判定；仍需结合库/模型质量理解 |
| `status=partial_scan` | AI 超限后仍保留其他引擎的告警，无告警时为 unknown。仅供复核，不自动隔离。evaluate 在 partial_alerts 中单列已有告警，完整扫描指标排除此类记录 |
| `not_pe`、`skipped_oversize`、`io_error`、`engine_error`、`changed_during_scan` | 未完成有效扫描；不能算作未检出的良性文件 |
| `sha256`、`ssdeep`、`tlsh` | 内容身份及模糊指纹；短小/低变异文件可能没有有效 TLSH |
| `ai_status` | disabled 未启用，not_scored 未评分，hash_short_circuit 精确命中后停止，skipped_oversize 超限，scored 已评分 |
| `action_recommendation` | review 需复核，quarantine 建议隔离，pass 未告警。建议不表示操作已经执行 |
| `ai_score` | 模型分数；`threat_score` 为启发式风险分，两者不能当作已校准恶意概率 |
| `evidence` | 命中的规则或指纹、证据等级和说明。YARA 证据还包含规则组、namespace、规则源文件与 SHA-256，以及可用的上游链接和作者 |

加壳、反调试、注入 API 和凭据工具的能力特征不能单独证明恶意。正式规则的状态及来源缺口见 `规则与指纹来源登记表.md`。

## 6. Sysmon XML 匹配和样本关联

在“Sysmon 日志”页点击“选择日志”，选取导出的事件 XML。勾选内置或课程 Sigma，也可点击“选择 YAML”附加自有规则文件。点击“匹配日志”后查看读取的事件数、加载的规则数和命中数。双击结果行可查看规则 ID、记录号及进程 GUID，点击“导出 JSONL”保存结果。停止或匹配失败时，界面会显示当前状态并禁用当次导出。

课程组共 94 条规则，匹配进程创建（1）、驱动加载（6）、模块加载（7）、文件创建（11）和注册表值写入（13）。身份规则依赖对应事件中的 SHA-256。模块或驱动未采集时，身份规则无从验证。需要核查历史 Procmon、调试器记录和实验八摘录时，请按[离线回放说明](教材Sigma规则与行为验证.md)操作。原生调试规则仅供专门的回放工具使用。

日志导出文件以 `Events` 或 `Event` 为根节点。若选择了以 `Sysmon` 为根节点的采集配置，界面会提示更换事件 XML。匹配只使用导入的日志。将告警与具体文件绑定时，使用下文的 `correlate` 流程。

仅匹配整份 XML 的规则，不建立样本归属：

```powershell
.\.venv\Scripts\python.exe -m peguard sigma-scan --events results\association-demo\events.xml --rule rules\sigma\proc_creation_ransomware_shadowcopy_delete.yml --rule rules\sigma\proc_creation_suspicious_powershell.yml
```

当前支持 Windows `process_creation`（Sysmon ID 1）、`file_event`（ID 11）和 `registry_set`（ID 13）的有限 Sigma 条件语法。规则只在对应 ID 上匹配，告警记录实际 `event_id`。Sysmon 的进程 GUID 用于事件关联。 [微软 Sysmon 说明](https://learn.microsoft.com/zh-cn/sysinternals/downloads/sysmon)

教材特征 YARA 位于 `rules/course/yara/`，可用 `--yara-group course`。课程的进程身份及行为规则位于 `rules/course/sigma/`，使用 `--rule` 选用。关联以 ID 1 建立进程树，ID 11 和 13 归属要求同一主机、有效时间窗、树内进程 GUID 和一致映像路径。 [课程规则说明](rules/course/README.md)

`correlate` 需要三份文件：静态 JSONL、原始 Sysmon XML、样本关联清单。真实清单应由已记录的分析运行信息整理，字段如下：

| 必填字段 | 要求 |
|---|---|
| `schema_version` | 整数 1；与三用例自测的 schema 2 清单不同 |
| `source_kind` | 新分析为 `guest_sysmon_analysis`；从已有来宾采集选择根进程为 `existing_guest_capture`；合成例仅为 `synthetic_fixture` |
| `run_id` | 32 个小写十六进制字符 |
| `sample_sha256` | 被分析 PE 的 SHA-256；静态 JSONL 中必须恰有一条相同摘要的完整记录 |
| `guest_image` | 来宾 Event ID 1 中的完整本地映像路径；不允许相对路径或 `..` |
| `root_process_guid` | 被分析文件此次启动的非零 ProcessGuid；不能用 PID 代替 |
| `computer_name` | 与 XML 中 Computer 完整名称一致，不忽略域名后缀 |
| `start_utc`、`end_utc` | 带 UTC 偏移的时间戳，正时间窗口不超过五分钟 |
| `events_sha256` | 原始 XML 的 SHA-256 |
| `static_results_sha256` | 整份静态 JSONL 的 SHA-256 |

关联时，根事件的 `Hashes` 必须恰有一个 SHA256，且与选定文件一致；检查根进程 GUID、映像路径、Computer、日志时间及存在时的进程创建 UTC 时间。子孙进程按 ParentProcessGuid 追踪，背景进程不按 PID 或路径“猜测”归属。重复 GUID/记录号、矛盾时间、摘要不符等会拒绝关联。

报告分别保留原始静态结果、观察到的进程树、候选与正式关联的 Sigma 告警：

| 报告状态 | 阅读方式 |
|---|---|
| `bound` | 文件摘要与所观察进程树的内部一致性检查通过 |
| `unbound` | 查看 `issues`；`associated_sigma_matches` 为空，候选告警不能当作样本告警 |
| `review` | 有关联告警或原静态判定为可疑/恶意，建议人工查看 |
| `no_alert_in_observed_scope` | 当前有限静态/动态证据未告警，不等于文件安全 |
| `insufficient_evidence` | 不能完成可靠关联 |

`correlate` 不重新计算融合风险分，不改变静态判定，不自动隔离。摘要一致性不能验证采集者身份或证明日志完整；缺失父子边、其他行为及伪造遥测不在当前可验证范围。输入上限为清单 64 KiB、XML 100 MiB/10 万事件、JSONL 512 MiB/20 万记录，单条静态记录最大 1 MiB。

无害 Win10 自测已将在来宾静态扫描的系统 `powershell.exe` 与同摘要的归档 Sysmon 根事件关联，返回 `bound`。复核时同时使用静态 JSONL、匹配的根 GUID 和原始事件日志。 [已归档的来宾验收](results/course-rules-2026-11-30/guest-benign-association-reported.json)

## 7. 隔离和恢复

GUI 自动隔离默认关闭。手动隔离前查看证据，软件会重新核对扫描 SHA-256；原文件发生变化时拒绝按旧结果隔离。封装和清单持久化、完整性检查成功后才删除原文件。

隔离区默认位于 `%USERPROFILE%\.peguard\quarantine`，历史数据库为 `%USERPROFILE%\.peguard\history.db`。GUI 支持恢复原路径或另存；默认不覆盖同名文件，覆盖恢复需要明确确认。可用以下只读命令查看记录：

```powershell
.\.venv\Scripts\python.exe -m peguard quarantine list
.\.venv\Scripts\python.exe -m peguard history list --limit 20
```

隔离采用 XOR 混淆封装，便于减少直接误执行，不提供安全加密、执行权限隔离或安全擦除。删除/清空会永久删除封装；本手册不需要执行这些操作。中断或磁盘故障可能留下待清理副本，先保留完整数据再处理。

## 8. 性能与指标重算

```powershell
.\scripts\run-static-baseline.ps1 -OutputDirectory '.\results\static-next-run'
.\.venv\Scripts\python.exe -m peguard evaluate --manifest results\static-baseline-2026-10-13\references\reference-manifest.csv --results results\static-baseline-2026-10-13\yara-fuzzy\workers-4-repeat-1.jsonl
```

性能脚本只读采集本机微软签名 EXE 的路径与摘要，再顺序运行三组引擎及交错调度对照。已有输出目录会拒绝覆盖。Windows 更新后旧清单可能失效，应新建目录重新采集。

指标重算包含缺失、未完成和覆盖率；没有恶意标签时 Recall 为 `null`。本轮参考集 41 个文件的无告警结果不能作为总体误报率。整批墙钟耗时包含扫描与 JSONL 写出，初始化与校验另计；预读后的缓存测量不能当作冷盘性能。详见 `静态负例与性能基准实测记录.md`。

## 9. 退出码和常见问题

| 命令 | 退出码 |
|---|---|
| `scan` | 0：扫描流程结束；逐文件失败仍需检查 JSONL 和计数。1：遍历目录遇错，其他可访问路径继续扫描，检查标准错误和 directory_errors。130：用户取消；2：命令/资源/整体流程错误 |
| `correlate` | 0：关联检查通过；1：完成检查但证据未通过；2：参数、格式、资源或输出错误 |
| `benchmark` | 0：完整扫描且语义结果一致；1：扫描不完整或结果不同；2：资源/子进程等错误 |
| `verify-sysmon` | 0：三用例自测验收通过；1：用例/摘要等检查失败；2：输入或资源错误 |

模型加载失败：请检查 `models/ember-pe.txt` 和匹配的 `.txt.json` 是否齐全，以及 thrember 与 LightGBM 是否已安装。关联找不到静态记录：比较文件 SHA-256，不要仅比较文件名；相同摘要多条记录也会拒绝，请提供该样本的唯一记录。输出已存在：换新目录或文件名。XML 没有 SHA256：当前不能确认根文件身份，下次采集需配置映像 SHA-256。

宿主和来宾中的路径互不通用。旧来宾入口在光盘 `D:\run.cmd`，不要在宿主创建同名文件猜测修复；当前三用例自测无需重跑，也无需重开临时共享。

## 10. 当前证据

本版见[宿主回归](results/textbook-sigma-tests.log)与[审核复核](PEGuard技术报告.md#审核复核与修订)。以下为历史关联回归与截图：`results/association-2026-10-13/validation-final/`；合成关联示例：`results/association-2026-10-13/synthetic/`；真实旧采集的拒绝关联报告：`results/association-2026-10-13/existing-capture/`。完整阶段记录见 `静态动态样本关联实施记录.md`。
