# PEGuard Lab

PEGuard 是面向用户文件和目录的 Windows PE 检测软件原型，支持多引擎静态扫描、导入 Sysmon 日志及查看检测证据。教材 Lab 与课程指定的 5 个真实样本用于固定回归。公开规则与 VirusShare 批测、独立良性评测和交付版 GUI 是独立验收项。 [使用手册](PEGuard使用手册.md) · [开发手册](PEGuard后续开发手册.md) · [技术报告初稿](PEGuard技术报告.md)

[AI 历史回放](results/ember-20261217/replay-131/verified-summary.json)已核验。相对 36 条公开规则，模型新增 10 个可疑告警，均来自 21 个参考阳性，110 个良性对照未告警。融合组与 AI 单独组的判定一致。已核对 [v2 评分包](results/ember-20261217/guest-scores-v2/audit.json)。[同源时间外验证](results/ember-20261217/external-v1/报告.md)覆盖 5,643 条特征。新来源原始 PE 的端到端对照仍待执行。

本次[审核复核与修订](PEGuard技术报告.md#审核复核与修订)调整了扫描入口。GUI 默认启用内置和公开 YARA。CLI 检测需显式选择引擎，例如 `--yara-group public`。仅生成摘要使用 `--hash-only`。桌面基础依赖可用 `pip install -e ".[desktop]"` 安装，含 AI 的完整环境仍按锁文件配置。

[教材 Sigma 规则与行为验证](教材Sigma规则与行为验证.md) · [72 个条目覆盖表](rules/course/evidence/textbook-coverage.csv) · [逐事件回放](rules/course/evidence/textbook-replay.json)

第 3 章 Procmon 记录命中 16 次，第 7 章原生调试记录命中 7 次，第 11 章受控组件摘录命中 1 次。归档 Sysmon XML 未发现教材命中。详见验证记录中的来源与限制。

## 当前能力与状态

| 课程检测路径 | 当前实现 | 验证范围 |
|---|---|---|
| 哈希与模糊匹配 | SHA-256、SSDeep 分桶、TLSH 距离；按各自指标分级 | 合成文件功能测试；可信默认哈希/指纹库均为 0 条 |
| 静态规则 | 内置实验规则、课程自编规则、36 条公开 YARA，可自行指定规则文件 | 64 个可扫描教材 PE 和 5 个指定真实样本命中预期自编规则。36 条公开规则在来宾独立复测中检出 0/21，误报 0/110。另有 [2777 条规则候选版](results/public-20261217/README.md)，同批回放检出 0/21，误报 0/110 |
| AI 检测 | EMBER2024 2568 维特征适配、LightGBM 训练/推理、模型摘要校验 | [候选模型](models/ember-pe.txt)已接入，默认关闭。校准集召回率 62.17%，误报率 0.0886%，[独立评测待执行](EMBER2024训练与独立评测计划.md) |
| 动态规则 | Sysmon XML 离线导入，支持事件 1、6、7、11、13。内置 2 条，选配课程组 94 条 | 无害 PowerShell 的静态结果与归档根事件已关联为 `bound`。实验五归档回放复现 5 条样本识别命中和 2 条文件创建命中 |

`rules/course/` 收录课程自编规则和教材回归证据。使用时按需指定文件，详细范围见[课程规则说明](rules/course/README.md)。

`scan` 和 `benchmark` 支持重复传入 `--yara-group builtin`、`--yara-group course`、`--yara-group public`，也可叠加 `--yara-rule`。GUI 在「引擎资源」中选择同一组规则，并从扫描页导出本次已处理记录的 JSONL。公开组包含 10 个文件和 36 条规则，逐条命中保留规则名称、组别、namespace、源文件摘要、上游链接和作者。 [公开规则来源及许可清单](rules/public/signature-base/manifest.json)

GUI 默认关闭 AI。勾选 AI 后必须提供模型及匹配的 JSON 元数据；任何已选引擎加载失败都会中止扫描。相对资源路径按项目根目录解析，启动目录不会改变默认规则位置。

原先缺乏来源凭证的 5 条哈希和 4 条模糊指纹保存在 `rules/unverified/`，不进入默认检测库。逐条状态、证据类别和补齐要求见 `规则与指纹来源登记表.md`。

`no_detection` 表示已启用引擎没有告警，不能据此判定良性。风险分是启发式数值，不是校准后的恶意概率。加壳、反调试、注入和凭据工具能力规则不作为融合升级所需的独立恶意证据。

## 启动与验证

从项目目录执行：

```powershell
.\.venv\Scripts\python.exe -m peguard gui
.\.venv\Scripts\python.exe scripts\validate_stage1.py --output-dir results\validation-next-run
```

验证脚本使用无害临时文件、不可执行的最小 PE 头部和合成 Sysmon 日志。当前源码的完整宿主回归为 **128 项测试通过、0 跳过**，覆盖规则来源追踪、GUI 扫描和历史导出、离线 Sigma 匹配、行为归属及评测证据的复算。 [本轮回归日志](results/textbook-sigma-tests.log) · [历史宿主回归与 GUI 离屏截图](results/evaluation-evidence-20261201/validation/)

宿主命令默认使用 PowerShell 7；来宾采集器同时验证 Windows PowerShell 5.1 兼容性。

如需重新安装，先建立 Python 3.12 的 Windows x64 虚拟环境，再从项目目录执行：

```powershell
python -m pip install -r requirements-windows.lock
python -m pip check
```

锁文件记录当前环境，包括 PySide6/Qt 和 pySigma 的依赖。当前环境的依赖检查通过；新机器上的完整安装尚待验证。`third_party/EMBER2024-main` 需保留，锁文件通过相对路径安装该特征提取器。

## 扫描与日志分析

```powershell
# 当前静态基线：空的可信哈希/指纹库与实验性 YARA 规则
.\.venv\Scripts\python.exe -m peguard scan .\待扫描目录 --recursive --hash-db rules\hashes\malware_hashes.json --fuzzy-db rules\fuzzy\fuzzy_signatures.json --yara-rule rules\yara\ransomware.yar --yara-rule rules\yara\hacktools.yar --yara-rule rules\yara\packers.yar --output results\scan.jsonl

# 导出的 Sysmon XML：两条正式发布的实验性规则
.\.venv\Scripts\python.exe -m peguard sigma-scan --events results\peguard-sysmon-events.xml --rule rules\sigma\proc_creation_ransomware_shadowcopy_delete.yml --rule rules\sigma\proc_creation_suspicious_powershell.yml --output results\sigma.jsonl

# 只读检查虚拟机配置；此命令不会启动或恢复虚拟机
.\.venv\Scripts\python.exe -m peguard vm-check --vmx 'D:\PEGuard-Isolated\Win10-Malware-Lab.vmx'
```

`scan` 不执行输入 PE。`correlate` 可按清单将静态摘要与 Sysmon 根/子孙进程关联，保留独立行为证据；尚未自动采集或接入融合决策。GUI 会话保存实际启用引擎、威胁证据和完成/取消/失败状态；CLI 扫描中断返回 130，并保存已处理记录。GUI 取消时保留进度；已运行的原生引擎调用需要结束后才能关闭窗口。

## 静态与动态结果关联

```powershell
# 只生成不可执行的 PE 头部和虚构 XML；输出目录必须不存在
.\.venv\Scripts\python.exe scripts\prepare-association-demo.py --output-dir results\association-demo
.\.venv\Scripts\python.exe -m peguard correlate --events results\association-demo\events.xml --analysis-manifest results\association-demo\analysis-manifest.json --scan-results results\association-demo\static.jsonl --rule rules\sigma\proc_creation_ransomware_shadowcopy_delete.yml --rule rules\sigma\proc_creation_suspicious_powershell.yml --allow-synthetic --output results\association-demo\report.json
```

真实关联需要同一文件 SHA-256 的唯一完整静态记录，以及 XML 内匹配的根 GUID、映像摘要、主机和五分钟内 UTC 窗口。子孙进程按父 GUID 追踪。证据不足返回 `unbound`，关联入口没有自动处置。来宾的无害 `powershell.exe` 静态记录已经与既有 Sysmon 根事件绑定，归档记录号为 1397。 [来宾无害关联验收](results/course-rules-2026-11-30/guest-benign-association-reported.json)

## 动态自测 v3

来宾已安装 Sysmon；v2 自测导出因时间筛选问题失败。v3 将轮询和导出查询转换为本地时间，清单仍记录 UTC；在宿主 PowerShell 5.1 与 7 的真实事件对比及模拟采集到验收器中验证通过。本次真实自测已完成，无需重跑；隔离副本当前已关机。

本次真实运行编号为 `c24b4df7bbc44f9e9de4cdf20b3732a6`。为避免在来宾手输长命令，制作了回传光盘与 `return.cmd` 双击入口；随后宿主收到 3724 字节 ZIP，核对两文件条目、CRC、XML 摘要和 v3 工具摘要，并用 `verify-sysmon` 正式验收通过。22 条事件中，编码 PowerShell 正例命中规则，普通 PowerShell 与记事本两个负例不命中，三个 PID 各关联唯一 Event ID 1。

临时共享已关闭并清理残留配置，HGFS、剪贴板与拖放已恢复禁用，网卡未启用；隔离副本现已关机。回传光盘仍保留配置，未知样本分析前需断开。真实日志和验收 JSON 位于 `results/guest-selftest/RUN_c24b4df7bbc44f9e9de4cdf20b3732a6/`，详见 `动态自测实测验收记录.md`。这不代表真实恶意代码检出率、总体误报率、AI 模型训练或自动分析闭环已完成。

## 隔离与恢复

自动隔离默认关闭。GUI/CLI 对扫描结果隔离前重新核对 SHA-256；Windows 在读写期间锁定源文件，验证封装和清单持久化后，按同一文件句柄移除原文件。清单越界、损坏和链接重定向会拒绝操作；并发更新使用线程锁和进程文件锁。

默认恢复采用独占创建，避免覆盖新出现的同名文件。封装元数据、文件大小和 SHA-256 都必须通过校验；覆盖恢复需要明确指定。删除失败会报错并保留清单记录。

XOR 封装用于降低直接误执行风险，不是安全加密；当前没有执行权限隔离、隐私保护或安全擦除。磁盘故障、进程崩溃等中断可能留下未登记封装或待清理记录；保留完整副本并报错，自动恢复清单尚未实现。

## 样本到位后的训练与评测

```powershell
# 仅在真实 PE 特征数据、标签和拆分已登记后执行
.\.venv\Scripts\python.exe -m peguard train-ember --data-dir data\ember2024-pe-vectors --model-out models\ember-pe.txt --max-samples 200000 --target-fpr 0.001
.\.venv\Scripts\python.exe -m peguard scan .\测试目录 --recursive --ai-model models\ember-pe.txt --output results\scan-ai.jsonl
.\.venv\Scripts\python.exe -m peguard evaluate --manifest results\labels.csv --results results\scan-ai.jsonl
```

`--target-fpr 0.001` 是校准目标，不是性能承诺。训练、阈值选择和最终评测必须使用分开的数据；最终测试集不参与建库或调参。目前不生成真实检出率、误报率或全量扫描耗时结论。

## 静态性能基准

```powershell
# 一次性采集本机签名参考清单，顺序运行三组静态引擎和调度对照；输出目录必须不存在
.\scripts\run-static-baseline.ps1 -OutputDirectory '.\results\static-next-run'

# 完成任务先输出，保持有界预取；默认扫描仍按输入顺序输出
.\.venv\Scripts\python.exe -m peguard scan .\待扫描目录 --recursive --workers 8 --completion-order --fuzzy-hashes --output results\scan-completion.jsonl
```

`benchmark` 支持冻结清单、线程数/轮次数、YARA/哈希/模糊库及正式 AI 模型参数；`--compare-order` 在同一代码与资源下交错对照调度顺序。每轮新进程输出 JSONL，并校验覆盖率、文件摘要和完整结果的一致性。输出目录存在则拒绝覆盖。整批耗时含结果写出，内容校验及引擎加载另计；逐文件耗时之和不能用于计算吞吐。

本轮 41 个签名参考文件约 17.95 MiB，三个静态配置均完整扫描且无告警。全部静态引擎的同版本交错对照中，8 线程耗时中位数从 0.260 秒降至 0.242 秒；这只是本机小规模、受预读缓存影响的结果，不能外推为总体检测效果或大数据吞吐。保留现有 4 线程及输入顺序默认值，记录见 [静态负例与性能基准实测记录.md](静态负例与性能基准实测记录.md)。

后续在隔离来宾以真实无害 PE 完成同一摘要的静态/动态绑定，扩展独立良性回归集、分析规模瓶颈并补齐设计文档；候选模型已完成训练与校准，独立样本评测待执行。详细任务见 `阶段1实施与验证记录.md` 和 `项目检查与下一步执行方案.md`。
