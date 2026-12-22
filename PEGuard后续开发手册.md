# PEGuard 后续开发手册

编制日期为 2026 年 11 月 30 日，更新于 2026 年 12 月 17 日。项目在 Windows x64 来宾中构建和评测。恶意样本及其原始路径留在存放样本的虚拟机内，宿主保留源码、开发文档和经过检查的验收证据。

## 12 月 17 日 AI 历史回放

[同批核验](results/ember-20261217/replay-131/verified-summary.json)已完成。36 条公开 YARA 未告警，AI 单独与融合均对同一批 10/21 个参考阳性发出可疑告警，误报 0/110。三组严格口径均为 0/21。保留阈值和历史批次，不据此调参。下一轮按[独立评测方案](EMBER2024训练与独立评测计划.md)另建留出集；建议在脱敏输出中增加评分状态及有限数值分数，以便逐项复核。可用项目环境运行 results/ember-20261217/verify-ember-replay.py 复核归档。

## 12 月 17 日同批复测结论

[2777 条候选版](results/public-20261217/README.md)已完成历史回放。与 36 条版相比，131 个判定均未改变，公开组检出 0/21、误报 0/110。收据中 447 项资源摘要及两种口径指标已由宿主复核。[来宾原生对照](results/public-20261217/guest-native-results/verification.json)显示两条路径均未命中这 131 个文件，合成对照均命中 4/6。保留原默认配置。下一轮先以独立开发用例验证规则覆盖与端到端命中，再冻结配置并使用新的留出集评测。 [脱敏证据](results/public-20261217/public-2777-evidence.zip) · [复算](results/public-20261217/verified-summary.json)

## 1. 大作业要求与开发缺失项

交付目标是一个可处理用户提供的 Windows PE 文件或目录、可配置检测规则、可说明检测结果的恶意代码检测软件。静态扫描面向 PE 文件，已有的动态入口面向导入的 Sysmon XML。最终交付包含可操作的 GUI、可复核的评测记录、技术报告、用户手册、完整代码和全部自编规则。以最新的[大作业要求及最终提交内容](大作业要求及最终提交内容.txt)为准。早期课件中的 AI 复现和 20 万 PE 规模按课程实际口径另行核对。

### 样本在验收中的作用

| 输入与证据 | 用途 | 能支持的结论 |
|---|---|---|
| 教材 Lab 样本及课程指定的 5 个真实样本 | 自编规则开发与固定回归，覆盖 EXE、DLL、驱动、x86/x64 及特殊格式。使用可归因的历史日志核对 Sigma | 已知用例的解析、规则命中、证据输出和回归结果 |
| 与规则编写、调参数据按 SHA-256 去重的 VirusShare 样本 | 冻结独立恶意评测集，以公开规则及交付配置批量扫描 | 在该评测集上的恶意检出、漏报、扫描覆盖和耗时 |
| 来源可核对的良性程序 | 冻结独立良性评测集，覆盖常用软件、系统程序和开源工具 | 在该评测集上的误报与规则归因 |
| 无害文件、合成夹具及无害 Sysmon 记录 | 验证构建、GUI、异常处理、取消和静动态关联 | 软件链路和结果语义的正确性 |

教材 Lab 样本用于验证通用扫描器对不同 PE 类型与结构的处理，以及自编规则是否仍能复现预期命中。课程指定的 5 个真实样本用于验证自编规则在已知真实恶意文件上的静态命中，以及可用事件日志中的身份和行为证据。两类样本都参与了规则开发，只计入固定课程回归。SHA-256 命中证明文件身份，特征 YARA 命中记录静态特征，Sigma 行为结论需要对应日志事件。产品准确率、误报率和漏报率使用独立的恶意与良性评测集计算。辅助文件保留实际类型与处理状态。

| 课程要求 | 当前已有 | 缺失项与验收件 |
|---|---|---|
| 自编 YARA、Sigma 检测教材 Lab 样本和 5 个真实样本 | 72/72 个教材条目通过身份核对，64/64 个可扫描教材 PE 和实验五的 5 个真实样本命中预期特征 YARA。实验五历史日志有 5 条 Sigma 身份命中和 2 条文件创建命中 | 保留固定回归。[教材回放](教材Sigma规则与行为验证.md)已覆盖第 3、7 章原始记录及第 11 章摘录，仍需补齐原始 Sysmon 事件。其余 8 个教材条目有身份命中及格式记录 |
| 公开规则库与 VirusShare 扫描 | 23 条规则基线命中 0/89。36 条规则的独立复测完整扫描 21 个参考阳性和 110 个良性 PE，公开组命中 0/21、误报 0/110 | 补充适用于独立真实阳性样本的公开规则覆盖，保留实际命中的规则名称及来源 |
| 易用 GUI | 来宾已核对公开 YARA 阳性命中、静态导出、重启后的历史回查、合成 Sysmon 日志的 Sigma 命中、附加规则路径错误提示和取消扫描 | 保留本轮桌面验收记录。交付版行为变更后复测受影响的操作 |
| 良性样本与准确率、误报率、漏报率 | 宿主独立良性评测完成 121/121。来宾联合评测两轮各完成 209/209，逐文件结果和两种口径的指标已复算 | 36 条候选的 131/131 联合复测已独立复算并归档。资源更新后的评测使用新批次留档 |
| 技术报告、用户手册、完整代码、自编规则 | 有源码、阶段记录、使用手册和实验性规则 | 整理提交版技术报告与手册，集中汇总自编规则及配套用例。交付版须用新来宾环境复核安装和演示 |
| 早期课件的 AI 与规模要求 | 已接入 [EMBER2024 候选模型](EMBER2024训练与独立评测计划.md)，分片训练、校准及宿主集成已验证 | 按冻结方案执行独立评测，课程若要求 20 万 PE 再另行计时 |

当前源码的宿主全量回归为 106 项通过、0 跳过，其中评测证据工具增加了 2 项。2026 年 12 月 1 日，Win10 来宾完成桌面候选版离线构建，104 项回归通过、0 跳过，`pip check` 通过，80 个源码、规则和测试文件的摘要与候选版基准一致。已看到来宾主窗口，并收到静态和 Sigma 桌面导出。上一轮无害关联自测将来宾系统 `powershell.exe` 的静态结果关联至归档 Sysmon 根事件，返回 `bound`。 [宿主回归](results/evaluation-evidence-20261201/validation/validation.json) · [本版来宾验证](results/sigma-gui-20261201/guest-acceptance/validation.json) · [无害关联验收](results/course-rules-2026-11-30/guest-benign-association-reported.json)

## 2. 里程碑 0｜在虚拟机内从源码构建

### 环境与分工

有样本的来宾使用本地工作目录存放源码、虚拟环境和结果，单独登记各样本目录。通过 VMware 的只读虚拟光盘等单向介质导入源码、依赖和公开规则。样本来宾保持断网，禁用宿主共享文件夹、剪贴板和拖放。代码开发可在该来宾或宿主进行，每一次评测都记录实际使用的源码版本、依赖版本和规则包摘要。

可联网的准备环境负责制作依赖包和签名清单，样本来宾负责构建与评测，归档只带出核对过的文本证据和截图。源文件夹、生成目录与样本目录使用不同根路径。既有 VMware 自测介质和路径见[Win10 动态自测与验收指南](Win10动态自测与验收指南.md)。

### 准备离线构建材料

已生成 Windows x64 离线构建光盘，包含项目源码、61 个锁定依赖的 wheel、构建后端和已验签的 Python 3.12 x64 安装包。宿主已用 CPython 3.12.14 新建虚拟环境，仅从本地资源完成安装，61 个版本与锁文件一致，两个本地项目均从源码导入，`pip check` 和 101 项功能回归通过。源代码和 Windows 来宾安装步骤随光盘提供。 [构建光盘](results/fresh312-20261130/PEGuard-offline-build.iso) · [光盘校验](results/fresh312-20261130/iso-verification.json) · [宿主离线安装验证](results/fresh312-20261130/validation/validation.json) · [来宾安装说明](results/fresh312-20261130/README-guest-build.md)

最新桌面候选介质沿用已核验的上述依赖，包含离线 Sigma 界面、对应无害 XML 和 483 个摘要的排除表。 [最新候选光盘](results/sigma-gui-20261201/PEGuard-offline-build-sigma.iso) · [最新来宾安装与复测说明](results/sigma-gui-20261201/media/README-guest-build.md)

如需重建光盘，在无样本的 Windows x64 准备机上使用 PowerShell 7 和 CPython 3.12。准备源码、规则、测试、第三方源码、锁文件和手册。来宾使用该机自己的 Python 创建虚拟环境。

在准备机的项目根目录执行下列命令，下载与本项目依赖锁匹配的 Windows wheel。两个 `-e` 条目指向随源码导入的本地项目，留到来宾安装。以下路径均为示例，按实际介质目录调整。

```powershell
$peguardStage = 'C:\PEGuardStage'
$peguardWheels = Join-Path $peguardStage 'wheelhouse'
$peguardIndexedDeps = Join-Path $peguardStage 'requirements-indexed.txt'
New-Item -ItemType Directory -Force -Path $peguardWheels | Out-Null
Get-Content -LiteralPath '.\requirements-windows.lock' |
    Where-Object { $_ -notmatch '^\s*-e\s+|^(py-tlsh==5\.0\.0|signify==0\.7\.1)$' } |
    Set-Content -LiteralPath $peguardIndexedDeps -Encoding utf8NoBOM
py -3.12 -m pip download --only-binary=:all: --dest $peguardWheels `
    -r $peguardIndexedDeps 'setuptools>=71' 'setuptools-scm>=8.3.1' wheel
if ($LASTEXITCODE -ne 0) { throw '离线依赖准备失败，检查报告中的包与版本。' }
Get-ChildItem -LiteralPath $peguardWheels -Filter '*.whl' -File |
    Get-FileHash -Algorithm SHA256 |
    Select-Object @{Name='File'; Expression={ Split-Path -Leaf $_.Path }}, Hash |
    Export-Csv -LiteralPath (Join-Path $peguardStage 'wheelhouse-sha256.csv') -NoTypeInformation
```

`py-tlsh==5.0.0` 和 `signify==0.7.1` 从各自发行源码构建 wheel。构建前核对 PyPI 公布的源码 SHA-256，记录产物摘要和工具链。当前光盘携带源码和已构建的 wheel。若使用自行合并的 wheelhouse，将项目依赖与构建后端放在 `--find-links` 可访问的位置。候选版已在 Win10 来宾的新虚拟环境中完成离线安装并通过回归。 [来宾验证](results/sigma-gui-20261201/guest-acceptance/validation.json) · [py-tlsh 源码发行](https://pypi.org/project/py-tlsh/5.0.0/) · [signify 源码发行](https://pypi.org/project/signify/0.7.1/) · [pip 离线安装说明](https://pip.pypa.io/en/stable/user_guide/#installing-from-local-packages)

### 来宾构建与冒烟

先确认有已安装的 Windows x64 Python 3.12。常规安装如果位于其他目录，将 `$peguardBasePython` 改为实际的 `python.exe`。挂载新版构建光盘并通过介质校验后，也可从来宾 PowerShell 7 执行下列命令，将光盘自带的 Python 安装到 `C:\PEGuardWork\Python312`。示例中的 `D:` 是已确认的来宾光驱盘符。命令执行成功后，使用同一 PowerShell 窗口继续构建。 [Python 安装器参数](https://docs.python.org/3.12/using/windows.html#installing-without-ui)

```powershell
$peguardBasePython = 'C:\PEGuardWork\Python312\python.exe'
if (-not (Test-Path -LiteralPath $peguardBasePython -PathType Leaf)) {
    $peguardInstaller = 'D:\python-3.12.10-amd64.exe'
    $peguardInstallerHash = '67b5635e80ea51072b87941312d00ec8927c4db9ba18938f7ad2d27b328b95fb'
    if ((Get-FileHash -LiteralPath $peguardInstaller -Algorithm SHA256 -ErrorAction Stop).Hash -ne $peguardInstallerHash) { throw 'Python 安装包 SHA-256 不符。' }
    New-Item -ItemType Directory -Path 'C:\PEGuardWork' -Force -ErrorAction Stop | Out-Null
    $peguardSetupLog = 'C:\PEGuardWork\python312-setup-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '.log'
    $peguardSetupArgs = @('/passive', '/log', $peguardSetupLog, 'InstallAllUsers=0', 'TargetDir=C:\PEGuardWork\Python312', 'Include_pip=1', 'PrependPath=0', 'Include_launcher=0')
    $peguardSetup = Start-Process -FilePath $peguardInstaller -ArgumentList $peguardSetupArgs -Wait -PassThru -ErrorAction Stop
    if ($peguardSetup.ExitCode -ne 0) { throw "Python 安装尚未完成，退出码 $($peguardSetup.ExitCode)。请查看 $peguardSetupLog" }
}
if (-not (Test-Path -LiteralPath $peguardBasePython -PathType Leaf)) { throw '请填写实际安装的 Windows x64 Python 3.12 路径。' }
& $peguardBasePython -X utf8 -c 'import sys; assert sys.version_info[:2] == (3, 12) and sys.maxsize > 2**32; print(sys.version)'
if ($LASTEXITCODE -ne 0) { throw '需要 Windows x64 Python 3.12。' }
```

把源码复制至来宾本地目录，以下以 `C:\PEGuardWork\PEGuard` 为例。指定光盘上实际的 `wheelhouse`，再运行回归和 GUI。关掉 GUI 后结束本步骤。

```powershell
Set-Location -LiteralPath 'C:\PEGuardWork\PEGuard'
$peguardWheels = 'E:\wheelhouse'
& $peguardBasePython -X utf8 -m venv .venv
if ($LASTEXITCODE -ne 0) { throw '虚拟环境创建失败。' }
$peguardPython = (Resolve-Path -LiteralPath '.\.venv\Scripts\python.exe').Path
& $peguardPython -X utf8 -m pip install --no-index --find-links $peguardWheels `
    -r '.\requirements-windows.lock'
if ($LASTEXITCODE -ne 0) { throw '离线安装失败，核对 wheelhouse 和依赖锁。' }
& $peguardPython -X utf8 -m pip check
if ($LASTEXITCODE -ne 0) { throw '依赖检查失败。' }
$peguardBuildRun = Join-Path (Get-Location).Path ("results\vm-build-$(Get-Date -Format 'yyyyMMdd-HHmmss-fff')")
& $peguardPython -X utf8 '.\scripts\validate_stage1.py' --output-dir $peguardBuildRun
if ($LASTEXITCODE -ne 0) { throw "回归失败，查看 $peguardBuildRun。" }
& $peguardPython -X utf8 -m peguard gui
```

**验收件**为来宾 Windows 版本、Python 与 PowerShell 版本、源码和规则摘要、依赖清单、`validation.json`、测试日志和实显 GUI 截图。以被测源码版本记录测试数量。目录联接用例若在创建测试联接时受权限限制，保留错误并在具备该权限的干净来宾重跑。实验所需环境和评测数据首次冻结后，后续版本用新运行目录留档。

### 来宾桌面候选版复测

合成 Sysmon XML 含 4 个事件。来宾桌面导出有两条命中，记录号为 `0` 和 `2`，文件与候选版 CLI 基准逐字节相同。静态桌面导出有三条，`clean.bin` 和 `public-match.bin` 均为 `no_detection`，`skip.txt` 为 `not_pe`。两份 PE 的摘要与光盘夹具一致。静态导出记录启用 YARA，未记录启用的具体规则组。宿主用同一份夹具离屏重放，默认内置 6 条规则下复现 `no_detection`，仅启用公开 23 条规则时得到 `suspicious` 和 `rule_group=public`。 [复核记录](results/sigma-gui-20261201/guest-acceptance/verification.json) · [来宾静态导出](results/sigma-gui-20261201/guest-acceptance/scan-results.jsonl) · [来宾 Sigma 导出](results/sigma-gui-20261201/guest-acceptance/sigma-results.jsonl)

重启 PEGuard 后从「历史记录」导出的 `scan-history.jsonl` 与首次静态导出 `scan-results.jsonl` 逐字节一致，三条记录均保留。一次复扫的 `scan-public.jsonl` 三条记录只启用了 SHA-256。随后在「查杀中心」启用 YARA 并选择公开规则组，`public-match.bin` 返回 `suspicious`，`rule_group=public`，规则为 `MAL_APT_Operation_ShadowHammer_MalSetup`。规则文件 SHA-256 与候选版一致。`clean.bin` 仍为 `no_detection`，`skip.txt` 为 `not_pe`。 [历史导出](results/sigma-gui-20261201/guest-acceptance/scan-history.jsonl) · [仅 SHA-256 的复扫](results/sigma-gui-20261201/guest-acceptance/scan-public.jsonl) · [公开规则命中导出](results/sigma-gui-20261201/guest-acceptance/scan-results3.jsonl)

复现 2026 年 12 月 1 日候选版的公开规则用例时，在来宾「查杀中心」勾选「启用 YARA 静态规则库」，保持自动隔离关闭。在「引擎资源」的 YARA 规则组中仅勾选「公开规则 (Signature-Base)」，确认显示「编译通过：23 条规则 / 2 个文件」，再扫描 `project\fixtures`。

保留 YARA 启用，填入不存在的附加规则 `C:\PEGuardWork\__missing__.yar` 后点击开始扫描，来宾实显「引擎配置错误」，消息列出缺失的已启用资源及其路径。 [缺失规则路径提示截图](results/sigma-gui-20261201/guest-acceptance/missing-yara-path.png)

清空附加规则路径后，扫描由无害 `clean.bin` 组成的 3,000 个文件。点击「停止扫描」后，来宾显示「扫描已取消」，已处理 530 个、未检出 530 个、异常或跳过 0 个，耗时 4.676 秒。历史会话记录 `cancelled`、已处理 530/3,000、未检出 530 个，耗时显示为 4.68 秒，与扫描界面一致。两张截图覆盖取消提示与会话摘要。 [取消提示](results/sigma-gui-20261201/guest-acceptance/cancelled-scan.png) · [取消会话](results/sigma-gui-20261201/guest-acceptance/cancelled-scan-history.png)

## 3. 里程碑 1｜课程样本固定回归

教材库存已冻结为 18 章、72 个目录条目、68 个不同 SHA-256。来宾全量复测了 68 条精确身份规则，72 个条目和 68 个不同摘要均匹配，无额外条目，来宾报告中的冻结清单和规则摘要与宿主文件一致。身份结果用于核对教材文件版本。

本轮总复测中，特征 YARA 命中 **64/64 个 PEGuard 格式门槛接受的 PE 条目**，按内容去重为 **60/60 个 PE 摘要**。首章 5/5、其余教材 PE 59/59、实验五真实样本 5/5。教材身份规则在同一轮复测中匹配 72/72 个条目、68/68 个不同摘要，含 7 个非 PE 资产和 1 个头部重叠、扫描门槛拒绝的 PE 文件。Sigma 行为覆盖以事件证据另行验收。 [来宾总复测](results/course-rules-2026-11-30/guest-textbook-final-rule-retest-reported.json) · [逐文件覆盖表](results/course-rules-2026-11-30/textbook-coverage-plan.jsonl)

第 5 章的 `Lab05-01.dll` 和第 6 章的 `Lab06-01.exe` 至 `Lab06-04.exe` 均按冻结清单核对摘要。来宾复测中五个原件各命中对应规则，五条新规则在本次 21 个教材复测条目中无交叉命中，既有 16 个教材条目和 5 个真实样本的结果与上轮一致。宿主 54 个微软签名对照文件均未命中新规则，其中 20 个为 x86 EXE、20 个为 x86 DLL。历史对照中有 27 个文件因摘要变化未计入。`Lab05-01.py` 继续登记为非 PE 资产。 [来宾规则复测](results/course-rules-2026-11-30/guest-chapter5-6-rule-retest-reported.json) · [宿主对照结果](results/course-rules-2026-11-30/chapter5-6-benign-validation/validation.json)

`Lab18_05.exe` 的 SHA-256 与冻结清单一致。文件具备 `MZ` 与 `PE\0\0` 签名，`e_lfanew=0x10` 使 PE 头与 DOS 头重叠。`pefile` 将其解析为 x86 PE32，PEGuard 的格式门槛要求偏移至少为 `0x40`，因此扫描入口拒绝。继续保留身份命中与格式拒绝证据，Windows 加载行为尚未测试。 [格式取证](results/course-rules-2026-11-30/guest-chapter5-6-feature-evidence-reported.json)

第 9、10 章各 5 个原件在来宾均命中对应规则，10 条新规则在本轮 31 个教材条目中无交叉命中。`Lab10-03.exe` 同时含有第 7 章浏览器页面规则使用的训练页字符串和 COM 导入，因此另有一条既有规则命中。此前 21 个教材条目及 5 个真实样本的结果与上轮一致。宿主通过 10 个合成正例和 10 个相近负例，54 个微软签名对照文件均未命中新规则，另有 27 个历史文件因摘要变化未计入。 [来宾规则复测](results/course-rules-2026-11-30/guest-chapter9-10-rule-retest-reported.json) · [宿主校验](results/course-rules-2026-11-30/chapter9-10-rule-checks/validation.json)

第 11 至 21 章的 33 个原件均命中对应的新规则。总复测有 10 个教材条目同时命中其他教材规则，按内容去重为 9 个摘要。逐文件记录包括预期规则与额外命中，可用于复核共享特征。宿主的合成正例和相近负例各 33 个全部符合预期。54 个微软签名对照文件均未命中这 33 条新规则，另有 27 个历史对照因摘要变化未计入。依赖通用导入、节布局或课程工具标识的规则采用低置信度。 [来宾总复测](results/course-rules-2026-11-30/guest-textbook-final-rule-retest-reported.json) · [宿主校验](results/course-rules-2026-11-30/remaining-textbook-rule-checks/validation.json)

1. 在来宾按课程发放说明、教材 Lab 编号及实验五清单登记样本。按 SHA-256 记录唯一内容，同内容的多个文件名保留别名。实验五的 5 个样本先用 `01_static/sample_manifest.csv` 的摘要对照来宾库存；教材 Lab 按课程要求列出总分母。样本找不到、标签不明、版本不同或格式超出 PE 入口时单列原因，保留其课程编号。
2. 复用实验二 `chapter1_baseline.yar` 或 `chapter1_fast.yar` 作为第 1 章规则起点。两份是同一章的基线和优化版本，最终选择一份作为提交规则并说明版本。用来宾样本验证命中，对剩余教材样本和真实样本，有静态证据的逐项补写 YARA，关联近邻良性或同家族不同版本校验规则边界。
3. 导入实验五的 5 条进程哈希 Sigma 规则及历史 Sysmon XML，保留每条命中的规则 ID 和事件记录号。将精确样本识别和行为告警分别登记。其余教材样本逐项核对既有课程日志，有证据可归因的才记行为检出，缺行为记录的登记为待补证据。
4. 在 `rules/` 中为自编课程规则设独立目录，按 Lab 编号或样本组组织。检查 `src/peguard/signatures.py` 能加载后，从清单取待测路径交给 `scan --yara-rule`，批量时可用接受清单的 `benchmark --yara-rule`。YARA 覆盖验收只启用本次待验收的规则。现有扫描器在精确 SHA-256 库命中后提前返回，混用哈希库时可能缺少应验证的 YARA 证据。规则或证据更新后重跑受影响样本和良性对照，并更新矩阵对应行。

样本母表和覆盖矩阵在来宾保存，建议字段如下。`label` 和评测清单一致，使用 `malicious` 或 `benign`。标签依据不足的样本先进入待核验表。

| 表 | 最少字段 |
|---|---|
| 样本母表 | `sample_id`, `course_lab`, `path`, `sha256`, `size_bytes`, `format`, `label`, `label_basis`, `dataset`, `split`, `availability` |
| 覆盖矩阵 | `sample_id`, `sha256`, `yara_rule_ids`, `static_status`, `static_verdict`, `sigma_identity_rule_ids`, `sigma_behavior_rule_ids`, `event_record_ids`, `association_status`, `run_id`, `gap_reason` |

**完成条件**为课程样本范围与摘要已核对，每个条目有可复核的扫描状态和适用规则证据。静态特征、精确身份和 Sigma 事件证据分别计数。缺日志时在矩阵登记对应证据状态。有规则或扫描器变更时重跑受影响的课程用例。

以下命令可在来宾项目根目录复跑实验五的现有哈希规则。仅需归档中 `02_sigma/sample_hash/` 的规则文件和 `03_sysmon/lab5_capture.xml`，路径请替换为实际位置。根据本轮复核，预期输出 5 条告警，每条规则各命中一个记录。

```powershell
$peguardPython = (Resolve-Path -LiteralPath '.\.venv\Scripts\python.exe').Path
$peguardLab5 = 'C:\PEGuardWork\course-evidence\lab5_results'
$peguardHashRules = @(Get-ChildItem -LiteralPath (Join-Path $peguardLab5 '02_sigma\sample_hash') -File -Filter '*.yml')
if ($peguardHashRules.Count -ne 5) { throw '检查实验五的 5 个哈希规则文件。' }
$peguardSigmaArgs = foreach ($peguardHashRule in $peguardHashRules) {
    '--rule'
    $peguardHashRule.FullName
}
$peguardReplay = Join-Path (Get-Location).Path ("results\lab5-replay-$(Get-Date -Format 'yyyyMMdd-HHmmss-fff').jsonl")
& $peguardPython -X utf8 -m peguard sigma-scan `
    --events (Join-Path $peguardLab5 '03_sysmon\lab5_capture.xml') `
    @peguardSigmaArgs --output $peguardReplay
if ($LASTEXITCODE -ne 0) { throw 'Sigma 归档日志复跑失败。' }
```

## 4. 里程碑 2｜扩展 Sigma 事件和真实样本关联

`src/peguard/sigma_events.py` 的 `CompiledRule`、`load_sigma_rules()` 和 `scan_events()` 已按规则类别保存允许匹配的 Sysmon Event ID。加载和扫描复用该映射。

| Sigma 类别 | Sysmon ID | 核心证据 |
|---|---:|---|
| `process_creation` | 1 | `Image`、`CommandLine`、`Hashes`、`ProcessGuid`、`ParentProcessGuid` |
| `file_event` | 11 | `TargetFilename`、`Image`、`ProcessGuid` |
| `registry_set` | 13 | `TargetObject`、已采集的值字段、`ProcessGuid` |

事件输出使用实际 `event_id`，保留记录号和进程 GUID。保留当前对未知类别、未支持字段语法和条件的显式错误。Event ID 12 是注册表对象创建或删除，值写入规则按 ID 13 匹配。 [Microsoft Sysmon 事件定义](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#events)

`src/peguard/correlation.py` 继续由 Event ID 1 建树并校验唯一静态摘要和根进程。仅对归属根或子孙进程、符合主机与时间窗且关联字段完整的 ID 11/13 正式归因。可先交付独立的 `sigma-scan` 文件与注册表匹配，再完成 `correlate` 的进程树归属。缺少唯一同摘要静态结果时保留 `unbound`，正式关联告警列表为空。

在 `tests/test_dynamic.py` 和 `tests/test_correlation.py` 补上 ID 11、13 正例，ID 12、错主机、错窗口、同名但不同 GUID 等反例。完成后用实验五归档日志复算，保留规则级命中和事件记录号。历史报告中只有 WannaCrypt0r 的文件创建规则有实际行为命中，其余规则若归档日志缺相应事件，就以合成正反例验证规则语义并登记实测缺项。另用一个普通无害 PE 验证真实静态摘要与真实日志可以绑定。行为验证优先复用已有课程采集和无害测试。

已检查第四次实验的 `lab4_dynamic_results` 和第六次实验的 `lab6_results`。这些归档的抓包与实验日志可用于行为取证，本轮未在其中找到 Sysmon XML 或可转换为 XML 的 EVTX，第 3、7 章已通过专门适配器复核，保留原始日志类型。

用当前 10 条课程 Sigma 规则重新回放实验五的两份 Sysmon 归档。`lab5_capture.xml` 的 4,328 个事件复现 5 条进程身份命中和 2 条文件创建命中，记录号与前次相同。`appcontainer_attempts.xml` 的 13,017 个事件中 0 条命中。两份归档的进程创建事件均未发现教材样本摘要。另核对同目录的 `legacy_capture.xml`，摘要与 `lab5_capture.xml` 一致。`sysmon_lab5.xml` 仅含采集配置，解析出 0 个事件。教材的事件级验收仍缺对应的 Sysmon 记录。 [归档回放记录](results/course-rules-2026-11-30/sigma-archive-replay/validation.json)

无害 PE 关联验收已通过。来宾使用 Python 入口扫描自带的 `powershell.exe`，静态判定为 `no_detection`，映像路径和 SHA-256 与旧归档一致。`correlate` 返回 `bound`，关联到根进程的 Sysmon Event ID 1（记录号 1397）及一条预期 Sigma 命中。宿主核对了采集脚本与归档 XML 的摘要，并独立复放了该根事件。静态 JSONL 由来宾验证并保留在来宾。脚本的重新采集分支已通过宿主模拟验证，本次来宾使用归档分支。 [来宾验收报告](results/course-rules-2026-11-30/guest-benign-association-reported.json) · [采集与关联脚本](scripts/guest-benign-association.py)

逐文件覆盖表已补充教材进程摘要与行为归因状态。两份已查的实验五归档中无教材摘要对应的进程创建事件，教材 Sysmon 归属仍待补证，按已查归档的范围解读。 [教材覆盖表](results/course-rules-2026-11-30/textbook-coverage-plan.jsonl)

“Sysmon 日志”页已接入相同的离线匹配器，支持选择内置、课程或额外附加的 YAML，查看命中及导出 JSONL。用实验五的两份既有归档在宿主离屏界面复放，结果分别为 7 条和 0 条，与命令行逐条一致。 [GUI 归档复放](results/sigma-gui-20261201/archive-parity.json)

**完成条件**为日志可导入并按事件类型匹配，命中可追溯到规则和事件记录，进程关联在证据充分时返回 `bound`，证据不足时报告原因。实验五归档与无害 PE 是这条产品链路的实测用例。教材的行为证据随已有可归因日志补入覆盖矩阵。

## 5. 里程碑 3｜引入公开规则并完成评测

### 公开规则接入

扩充 `Neo23x0/signature-base` 规则包时，固定 commit，记录各文件的相对路径、SHA-256、许可、依赖和取用日期，核对规则内的独立许可说明并逐份编译。当前 `load_yara_rules()` 使用源字符串按文件建 namespace，涉及 `include`、外部变量或缺失依赖的文件先标为不兼容。需要接入时为其提供可复测的依赖配置。 [上游规则库及兼容说明](https://github.com/Neo23x0/signature-base#external-variables-in-yara-rules)

公开 YARA 首批从 `a09dc48ba4078e10d725169e860ef6a7fa598d79` 原样纳入两个文件，共 23 条。文件已按上游 Git blob 校验、在本机逐份编译，运行时按清单校验 SHA-256。DRL 1.1 的署名要求体现在命中结果中，规则包随附来源、许可和外部变量依赖清单。驱动版本信息规则作为启发式证据处理。 [本地规则清单](rules/public/signature-base/manifest.json) · [固定提交](https://github.com/Neo23x0/signature-base/commit/a09dc48ba4078e10d725169e860ef6a7fa598d79) · [固定版本许可](https://github.com/Neo23x0/signature-base/blob/a09dc48ba4078e10d725169e860ef6a7fa598d79/LICENSE)

2026 年 12 月 3 日从同一提交原样加入 8 个 Windows PE 规则文件、13 条规则，覆盖 Andromeda、Fareit、AveMaria、CoralWave/Remcos、INC/Lynx、Ryuk、TrickBot 和 Nitol。现有公开组为 10 个文件、36 条规则，新增依赖限于 YARA 内置的 `pe` 模块。13 条新增规则逐条通过无害正例、近似负例和 PE 签名门槛验证。宿主的 54 个已登记签名良性开发对照全数扫描，公开组零告警。 [来源清单](rules/public/signature-base/manifest.json) · [规则回归](results/public-yara-expansion-20261203/public-rule-validation.json) · [良性开发对照](results/public-yara-expansion-20261203/benign-control/summary.json)

自编规则、公开规则与内置实验规则可通过重复传入 `--yara-group course`、`--yara-group public`、`--yara-group builtin` 独立启用及合用，GUI 的「引擎资源」页使用同一规则组。每条 YARA 命中记录名称、规则组、namespace、路径、文件摘要、证据类型及可用的上游链接和作者。批测保留逐文件结果和各组命中的文件数。课程回归组包含特征规则与真实样本规则，教材精确身份规则通过专用核对入口运行。

首批公开规则在宿主的 54 个开发对照文件中无告警。随后冻结了与已知开发数据不重叠的 121 个本机良性 PE，公开组为 0/121 告警，启用公开、内置、哈希和模糊匹配的组合配置为 5/121 告警。两轮都完整扫描，五个告警均来自内置规则组，判定均为 `suspicious`。 [开发对照](results/course-rules-2026-11-30/public-yara-smoke/benchmark/summary.json) · [独立良性评测复算](results/benign-heldout-20261201/verified-summary.json)

### 冻结数据和运行方式

- 课程样本用于规则回归。VirusShare 使用来宾中来源和摘要可核对的样本。正式评测前按 SHA-256 与课程样本、规则开发及调参数据交叉去重，登记标签依据，冻结规则配置和实际样本规模。作业中的数量口径为“一定数量”。试跑与正式评测独立记录。
- 良性集按来源核验和 SHA-256 去重，覆盖系统程序、常用桌面软件和开源工具。既有 41 个开发参考文件纳入排除表。扩展量由可核实素材和课程口径决定，报告注明实际分母。
- 冻结清单至少含 `path,label,sha256`。`path` 使用来宾绝对路径，`label` 只填 `benign` 或 `malicious`。同一评测批次固定样本、程序版本、引擎参数、规则摘要、线程数与告警口径。计时注明缓存状态和整批墙钟时间。

如收到的是 ZIP，先将只读盘点命令粘贴到断网来宾的 PowerShell 7，输入 ZIP 所在目录。工具读取 ZIP 目录并对同大小的压缩包比对外层 SHA-256，输出重复包、读取错误和成员数。本轮成员数用于确认库存。正式库存以实际 Windows PE 文件、可核对的标签来源和文件本身的 SHA-256 为准。 [ZIP 只读盘点命令](results/virusshare-intake-20261201/archive-inventory-powershell.txt)

2026 年 12 月 2 日的来宾回报显示 150 个 ZIP 均可读取目录，每包一个非目录成员，外层重复和读取错误均为 0。样本级盘点用无规则组的 `peguard scan` 筛查 PE 格式、计算文件 SHA-256、去重并排除开发样本。候选清单中的 `label` 和 `source` 由样本来源证据补齐，证据不足的条目留在备查表。 [来宾 ZIP 盘点回报](results/virusshare-intake-20261201/guest-archive-inventory-reported-20261202.json) · [样本盘点命令](results/virusshare-intake-20261201/prepare-pe-inventory-powershell.txt)

来宾样本级盘点共记录 301 个输入。151 个 `.zip` 以缺少 MZ 签名记为 `not_pe`。150 个以 SHA-256 命名的文件中，25 个完成 PE32 盘点，125 个均记录 `OSError: [Errno 22] Invalid argument`，且未完成 PE 格式识别和文件摘要计算。样本盘点完成比例为 25/150（16.67%）。25 个候选摘要唯一、与文件名一致，并与开发及良性对照摘要无交集。当前 25 条均待核对标签和来源。 [盘点错误核对](results/virusshare-intake-20261201/pe-inventory-error-review-20261202.json) · [候选清单核对](results/virusshare-intake-20261201/candidate-review-20261202.json) · [标签核对表](results/virusshare-intake-20261201/virusshare-25-label-review.csv)

`Errno 22` 的底层原因待确认。来宾可按该次盘点日志的摘要定位原文件，用只读命令将 125 个失败路径与同期 Microsoft Defender 事件 1116 和 1117 对照，回传匹配数量及动作汇总。 [来宾事件核对命令](results/virusshare-intake-20261201/check-defender-event-correlation-powershell.txt)

同一目录重扫得到 149 个唯一 PE32 候选和 151 个 ZIP。上轮 25 个可读文件摘要一致，124 个原读取失败路径恢复可读，另 1 个旧失败路径未出现在重扫日志中。按最初 150 个解压文件路径计的盘点完成比例为 149/150（99.33%）。新候选均与开发及良性对照摘要无交集。 [重扫核对](results/virusshare-intake-20261201/rescan-candidate-review-20261202.json)

用户提供的 150 条 VirusShare 压缩包来源清单覆盖重扫后的 149 个候选，样本 SHA-256 和大小逐条一致。缺失的 1 条对应上轮读取失败且本轮未出现的文件。来宾的 151 个 ZIP 路径对应 150 个不同包名，其中 1 个包名出现在两个路径，包名和大小均可与来源表对应。 [原来源清单](results/virusshare-intake-20261201/virusshare-source-manifest-20261202.csv) · [来源复核](results/virusshare-intake-20261201/provenance-review-20261202.json) · [已填来源的 149 项审核表](results/virusshare-intake-20261201/virusshare-149-provenance-review.csv)

用户提供的原查询为 `filetype:"PE32 executable" size:102400 limit:150`。来源清单 150 条的样本大小均为 102,400 字节，149 个可读候选均通过 PE32 格式核对。 [查询与样本核对](results/virusshare-intake-20261201/query-review-20261202.json)

2026 年 12 月 3 日收到来宾导出的 Microsoft Defender 1116 证据。121 个事件记录关联到 89 个候选，共 353 条样本与事件对应关系。采集工具将事件中的文件路径与候选清单精确匹配，再从清单取得 SHA-256。保留 89 个 Defender 参考阳性，其中 9 个属于 VirTool。另 60 个候选缺少关联事件，留待审核标签。评测结论限定于按 PE32、102,400 字节筛选且有 Defender 记录的阳性子集。 [标签复核](results/joint-evaluation-20261203/defender-label-review.json) · [标签清单](results/joint-evaluation-20261203/media/defender-reference-labels.csv) · [微软 1116 事件说明](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus#event-id-1116) · [微软恶意软件命名规则](https://learn.microsoft.com/en-us/defender-xdr/malware-naming#malware)

良性对照介质沿用宿主已验签清单，保留摘要一致的 120 个 PE。源清单中的 `B116` 对应 `pwsh.exe`，因已更新且摘要不符而排除。2026 年 12 月 2 日已在 Win10 来宾的 `D:\` 确认可见良性 ISO，来宾终端导入摘要显示 120 个文件逐一校验通过，并生成 `C:\PEGuardWork\benign-evaluation-*` 目录中的 `benign-inventory.csv`。联合评测用这份含本地绝对路径的清单。按相同 120 个摘要从宿主归档复算，公开组告警口径为 0/120，组合组为 5/120。 [良性对照 ISO](results/benign-heldout-20261201/PEGuard-eval-benign.iso) · [介质及来宾导入验证](results/benign-heldout-20261201/benign-media-verification.json) · [120 个文件的宿主归档复算](results/benign-heldout-20261201/benign-120-host-recalculation-20261202.json)

本批次联合评测使用 89 个参考阳性和 120 个良性 PE。来宾挂载联合评测 ISO 到 `D:\` 后，在 PowerShell 7 执行下列命令。工具核对介质与候选版摘要，关联来宾本地库存，按 483 个开发摘要排除重叠，核验并冻结 209 个文件。两个静态配置各用 4 个工作线程跑 1 次，使用同一清单。完成后返回 `evidence_zip` 路径，回传这个文本证据包即可。宿主已用两个无害 PE 验证整条流程，正式指标以实际来宾证据为准。 [联合评测 ISO](results/joint-evaluation-20261203/PEGuard-joint-evaluation.iso) · [介质验证](results/joint-evaluation-20261203/media-verification.json)

```powershell
& 'C:\PEGuardWork\fresh-20261201-210657-414\.venv\Scripts\python.exe' -B -X utf8 'D:\run-joint-evaluation.py'
```

为其他批次手工准备清单时，先在 `C:\PEGuardWork\manifests` 中用经人工核对的 `inventory.csv` 登记 `sample_id,path,label,source,sha256`。`source` 写明来源或批次以及标签依据。已有来源摘要时填写 `sha256`，工具会与文件重新计算的摘要比较。未知来源或标签待定的条目留在备查表。将桌面候选光盘根目录的 `development-sha256-expanded.txt` 复制到 `C:\PEGuardWork\manifests`。这份表含 483 个已知课程和开发摘要，评测补充光盘也提供同一份表。如有其他规则开发或调参批次，用额外的 `--exclude-sha256` 加入其摘要。使用来宾保留路径的清单评测，回传时采用编号、来源、摘要和结果。 [最新排除清单](results/benign-heldout-20261201/development-sha256-expanded.txt) · [排除清单来源](results/benign-heldout-20261201/exclusion-provenance.json) · [评测补充光盘](results/benign-heldout-20261201/PEGuard-eval-exclusions.iso)

以下示例使用独立的公开规则组，另一轮可在同样的冻结清单上增加 `--yara-group builtin`，核对交付组合。按实际来宾路径设置解释器与库存目录。冻结记录会保留去重及重叠排除原因，对于同标签同摘要的文件保留库存中第一次出现的条目。同摘要标签冲突会中止冻结。

```powershell
$peguardPython = @('..\.venv\Scripts\python.exe', '.\.venv\Scripts\python.exe') |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $peguardPython) { throw '未找到离线构建用的 Python 虚拟环境。' }
$peguardInputs = 'C:\PEGuardWork\manifests'
$peguardFrozen = Join-Path $peguardInputs ('frozen-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
& $peguardPython -X utf8 '.\scripts\freeze-evaluation-corpus.py' `
    --inventory (Join-Path $peguardInputs 'inventory.csv') `
    --exclude-sha256 (Join-Path $peguardInputs 'development-sha256-expanded.txt') `
    --output-dir $peguardFrozen
if ($LASTEXITCODE -ne 0) { throw '清单冻结失败，检查来源、摘要和标签。' }
$peguardCorpus = Join-Path $peguardFrozen 'manifest.csv'
$peguardFreeze = Get-Content -Raw -LiteralPath (Join-Path $peguardFrozen 'freeze.json') | ConvertFrom-Json
if ((Get-FileHash -LiteralPath $peguardCorpus -Algorithm SHA256).Hash -ne $peguardFreeze.manifest_sha256) {
    throw '清单内容与冻结记录不一致。'
}
$peguardRun = Join-Path (Get-Location).Path ("results\public-eval-$(Get-Date -Format 'yyyyMMdd-HHmmss-fff')")
& $peguardPython -X utf8 -m peguard benchmark --manifest $peguardCorpus `
    --output-dir $peguardRun --workers 4 --repeats 1 --yara-group public
$peguardBenchExit = $LASTEXITCODE
$peguardSummary = Get-Content -Raw -LiteralPath (Join-Path $peguardRun 'summary.json') | ConvertFrom-Json
if ($peguardBenchExit -gt 1 -or $peguardSummary.status -ne 'completed') {
    throw "查看本批次运行错误和日志 $peguardRun。"
}
if ($peguardSummary.manifest_sha256 -ne $peguardFreeze.manifest_sha256) {
    throw '批测使用的清单与冻结记录不一致。'
}
$peguardScan = Join-Path $peguardRun 'workers-4-repeat-1.jsonl'
& $peguardPython -X utf8 -m peguard evaluate --manifest $peguardCorpus `
    --results $peguardScan | Set-Content -LiteralPath (Join-Path $peguardRun 'metrics-strict.json') -Encoding utf8NoBOM
if ($LASTEXITCODE -ne 0) { throw '严格判定口径计算失败。' }
& $peguardPython -X utf8 -m peguard evaluate --manifest $peguardCorpus `
    --results $peguardScan --count-suspicious |
    Set-Content -LiteralPath (Join-Path $peguardRun 'metrics-alert.json') -Encoding utf8NoBOM
if ($LASTEXITCODE -ne 0) { throw '告警判定口径计算失败。' }
```

### 报告口径

`src/peguard/benchmark.py` 以 `status=scanned` 的结果计算混淆矩阵和下列指标，有冻结摘要时必须与扫描结果一致。另报告各标签的覆盖率、状态分布及全部恶意输入的有效检出率。分母为零返回空值，未处理、超限、引擎错误和路径缺失单独计数。批测退出码 1 且报告状态为 `completed` 时保留该轮及未完整扫描记录，报告实际覆盖率。

| 指标 | 计算公式 |
|---|---|
| 准确率 | `(TP + TN) / (TP + TN + FP + FN)` |
| 误报率 | `FP / (FP + TN)` |
| 漏报率 | `FN / (FN + TP)` |
| 扫描覆盖率 | `已完成扫描数 / 清单输入数` |
| 全部恶意输入的有效检出率 | `TP / 清单中恶意样本数` |

**公开规则命中率**按真实标签分别统计命中文件数和扫描分母，同一文件在同一规则组中只计一次。报告以**告警判定**为主，将 `malicious` 和 `suspicious` 算作阳性，另附仅将 `malicious` 算作阳性的**严格判定**。这样可以同时读到规则告警覆盖和高置信度判定的结果。评测配置可覆盖公开规则及其与交付规则组的组合，在同一批样本上对照。课程样本覆盖矩阵继续单列，样本身份识别和行为证据各自统计。

**完成条件**为公开规则版本、冻结样本清单、逐文件扫描、规则命中和汇总指标能相互复核。未完成、未检出、误报最多的规则和耗时异常可定位到样本编号和日志。评测批次保持自动隔离关闭。

来宾回传时使用 `scripts/export-evaluation-evidence.py`。输入冻结清单、对应 `freeze.json` 和一个或多个已完成批测目录，输出只含文本的证据 ZIP。工具在导出前校验原结果指纹和两种口径的复算指标，并按公开规则文件摘要核对并保留作者。接收方可用 `peguard evaluate` 从压缩包中的编号化清单及 JSONL 独立复算。 [来宾证据导出说明](results/evaluation-evidence-20261201/media/README-evidence.md) · [宿主良性实测的可复算证据](results/benign-heldout-20261201/portable-evaluation-evidence.zip)

### 来宾实测与规则覆盖

2026 年 12 月 3 日完成来宾联合评测。两种配置均完整扫描 209 个文件，宿主复算与来宾收据一致。告警口径下，公开组检出 0/89、误报 0/120，组合配置检出 3/89、误报 5/120。组合配置的 8 个告警均来自内置 YARA，判定为 `suspicious`。严格口径下两组检出均为 0/89，误报均为 0/120。扫描及 JSONL 写出分别用时 4.793 秒、14.134 秒。 [技术报告](PEGuard技术报告.md) · [来宾文本证据包](results/joint-evaluation-20261203/peguard-joint-evaluation-evidence.zip) · [复算汇总](results/joint-evaluation-20261203/verified-summary.json)

本批次作为 23 条公开规则的基线留档。36 条规则的扩充版已完成宿主验证并制作来宾候选光盘。候选光盘可复用已安装的锁定 Python 环境，在新目录展开源码与无害夹具。来宾检测证据使用新的独立样本取得。 [来宾候选光盘](results/public-yara-expansion-20261203/PEGuard-public-yara-candidate.iso) · [介质校验与宿主记录](results/public-yara-expansion-20261203/candidate-verification.json)

扩充版候选光盘已在 Win10 来宾挂载，介质摘要与 VMware 连接记录一致。来宾完成候选版展开和 4 个无害输入的冒烟验证。公开规则清单摘要、夹具状态、两条命中规则及其归因均与宿主验证一致。 [挂载记录](results/public-yara-expansion-20261203/guest-mount-20261203.json) · [来宾冒烟复核](results/public-yara-expansion-20261203/guest-staging/verification.json)

累计排除清单包含 483 个开发摘要、上轮 209 个来宾评测摘要和 1 个额外的历史宿主对照摘要。扩充版在宿主完整扫描了与这 693 个摘要无交集的 110 个签名良性 PE，两个口径均为 0/110 误报，公开组零规则命中。相同良性对照已制作来宾介质。 [宿主复算](results/public-yara-expansion-20261203/independent-retest/host-benign-verified-summary.json) · [来宾良性介质核对](results/public-yara-expansion-20261203/independent-retest/benign-media-verification.json)

候选版展开后，来宾直接从只读光盘复测同一批 110 个良性 PE。宿主对回传的清单、逐文件结果和规则摘要独立复核，覆盖率为 110/110（100%），公开规则零命中，两种口径均为 0/110 误报。 [来宾挂载记录](results/public-yara-expansion-20261203/independent-retest/guest-retest-mount-20261203.json) · [来宾证据包](results/public-yara-expansion-20261203/independent-retest/public-yara-benign-retest-evidence.zip) · [来宾结果复算](results/public-yara-expansion-20261203/independent-retest/guest-benign-verified-summary.json)

来宾回报显示，北京时间 2026 年 12 月 2 日 16:40 至 12 月 3 日 21:22 的补查窗口内有 0 条 Defender 1116 事件。把同一批 60 个候选的摘要与 CIRCL MISP 公开索引及 BODMAS 官方元数据离线比对，两处均无匹配。60 个摘要与累计排除表无交集，待通过既有检测报告补齐参考标签。报告应保留完整 SHA-256、日期、具体引擎判定或威胁名称和来源。 [补查回报](results/public-yara-expansion-20261203/independent-retest/guest-defender-followup-reported-20261203.json) · [待审核清单](results/public-yara-expansion-20261203/independent-retest/pending-60-reference-label-review.csv) · [CIRCL 索引核对](results/public-yara-expansion-20261203/independent-retest/circl-lookup-20261203.json) · [BODMAS 摘要核对](results/public-yara-expansion-20261203/independent-retest/bodmas-lookup-20261203.json)

按完整 SHA-256 核对 VirusTotal 既有公开报告，60 个候选中已读到 28 份完整报告。以至少 10 个引擎报恶意、恶意判定占严格多数、记录至少两项厂商判定且主标签未标为广告软件或 PUA/PUP 为纳入条件，得到 21 个参考阳性。其余完整报告含 4 个低共识、2 个广告软件及 1 个零告警。另有 32 个候选的报告信息尚未核实。全部 21 个阳性摘要均与 693 条排除清单和 110 个良性对照无交集。 [逐项复核](results/public-yara-expansion-20261203/independent-retest/online-report-review-20261203.csv) · [阳性参考标签](results/public-yara-expansion-20261203/independent-retest/virustotal-reference-labels-20261203.csv)

本轮联合复测介质已经逐项校验。VMware 日志确认 Win10 来宾的 SATA 光驱已连接该介质。在来宾 PowerShell 7 使用以下命令，对 21 个参考阳性和 110 个良性对照运行同一轮、四线程、仅公开 YARA 的静态扫描。命令中的 `D:\` 对应光驱。完成后由终端返回 `evidence_zip` 路径。 [联合复测 ISO](results/public-yara-expansion-20261203/independent-retest/PEGuard-public-yara-joint-retest.iso) · [介质复核](results/public-yara-expansion-20261203/independent-retest/joint-retest-media-verification.json) · [挂载记录](results/public-yara-expansion-20261203/independent-retest/guest-joint-retest-mount-20261203.json)

```powershell
& 'C:\PEGuardWork\fresh-20261201-210657-414\.venv\Scripts\python.exe' -B -X utf8 'D:\run-guest-joint-retest.py' --project 'C:\PEGuardWork\public-yara-candidate-20261203-200006-999524\project' --labels-sha256 '9a2f54e7cdd605d1d2a6bf551f7e87e9d0603b2808341a3c25c89b2f11992d64'
```

来宾已回传本轮文本证据。宿主核对了 21 个参考阳性、110 个签名良性文件、693 条排除摘要及 10 个公开规则文件。131 个文件全部完成扫描，公开 YARA 零命中。告警与严格口径均为 TP 0、FN 21、FP 0、TN 110，检出率 0/21、漏报率 21/21、误报率 0/110、准确率 110/131（83.97%）。扫描及 JSONL 写出用时 1.163 秒，子进程用时 7.258 秒。实测链路和指标复核已完成，公开规则对 VirusShare 的阳性命中证据仍待补。 [来宾文本证据](results/public-yara-expansion-20261203/independent-retest/public-yara-joint-retest-evidence.zip) · [宿主独立复算](results/public-yara-expansion-20261203/independent-retest/guest-joint-retest-verified-summary.json)

## 6. 里程碑 4｜GUI 与交付验收

1. 完成并复核三条静态操作流程。选文件或目录、切换规则组和启动扫描。查看进度、实际启用的引擎和命中详情。导出结果并从历史找回同一批次。取消时显示完成量与未完成量，显式显示无规则、编译失败、路径失效和部分扫描。离线 Sysmon XML 匹配和导出已通过来宾桌面复核。
2. 在来宾桌面，用无害测试文件实走任务并保留截图。用 `tests/test_ui.py` 扩充规则组切换、规则加载错误、取消后结果一致性与导出。隔离和恢复演示使用测试文件，评测对象保持原样。
3. 技术报告写明小组分工、架构与引擎实现、自编规则来源、公开规则版本、覆盖矩阵汇总、准确率/误报率/漏报率/覆盖率、总耗时和局限。关键数字给出分子、分母和实验配置。更新现有[PEGuard 使用手册](PEGuard使用手册.md)的安装、扫描、规则配置、查看/导出结果和常见错误。
4. 提交包含完整源文件、运行资源说明、技术报告、用户手册及全部自编 YARA/Sigma 规则。公开规则按其许可处理。课程样本、隔离区内容和本地虚拟环境留在来宾。归档前检查输出类型、路径与截图内容，对外报告使用样本编号和摘要。

**完成条件**为从清洁 Windows 来宾新建环境，按用户手册完成安装、GUI 扫描与导出。提交版规则能独立编译并通过对应验收，报告中的数字能从冻结结果重算。

## 7. 当前开发顺序与交付条件

| 顺序 | 开发工作 | 验收证据 |
|---|---|---|
| 1 | 完成可配置的公开规则组、编译校验和规则来源记录，沿用通用扫描入口 | 来源及许可清单，公开和课程规则组可独立启用、支持合用，结果可追查到规则 |
| 2 | 完成 GUI 选文件或目录、选规则组、查看和导出结果，处理取消和错误 | 清洁来宾桌面一次完整操作的结果、截图与失败路径记录 |
| 3 | 两轮公开规则联合评测已完成，待补实际阳性命中 | 23 条基线 209/209、36 条候选 131/131 的逐文件结果、混淆矩阵和墙钟时间已归档。补充规则后的实测需给出命中文件与规则来源 |
| 4 | 用交付配置重跑课程回归并完成提交材料 | 课程检测覆盖与缺证据清单、技术报告、用户手册、完整代码与自编规则 |

公开规则接入与 GUI 可以并行。课程用例贯穿相关版本回归，已有日志也可并行补证。正式评测依赖可核验样本、冻结规则和明确的阳性口径。若课程确认 AI 和 20 万规模计入验收，再加入独立训练及规模评测的实际交付条件。

## 评分证据 v2 与独立集准备

[新版导出器](scripts/export-evaluation-evidence.py)保留每项的 ai_score 与 ai_status，只有 scored 允许有限的 0 至 1 数值。disabled、skipped_oversize、hash_short_circuit 和 not_scored 均保留空分数，分别表示未开启、超限、精确摘要提前返回及其他未评分。按标签汇总状态，记录阈值与元数据摘要，并复核原始结果指纹。已用三个历史开发文件做评分回读检查。历史 ZIP 不含评分，需在来宾用原始 JSONL、summary.json、冻结材料及原模型元数据重新导出。[来宾任务说明](results/ember-20261217/holdout-prep/guest/任务说明.md)

模型及元数据 SHA-256 已和历史基线核对，阈值仍为 0.9843295140312757。宿主只读清点获得 650 个候选，含 132 个系统目录文件及 518 个已安装软件文件。重新计算文件摘要后，与 41596 个排除摘要无交集。签名有效仅用于初筛，发布来源、近重复及最终标签仍需复核。候选未运行检测，未复制程序。路径清单仅留在宿主，不随来宾工具分发。新参考阳性尚未入库，正式评测未冻结。详见[脱敏库存统计](results/ember-20261217/holdout-prep/inventory-summary.json)。
