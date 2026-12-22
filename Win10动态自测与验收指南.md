# Win10 动态自测与验收指南

更新日期：2026-10-13。本次 ZIP 已回传并通过宿主真实日志验收，运行编号为 `c24b4df7bbc44f9e9de4cdf20b3732a6`，22 条事件中的 3 个用例均符合预期。临时共享已关闭、残留字段已清理，HGFS、剪贴板和拖放禁用，网卡未启用，隔离副本已关机。无需重跑采集或回传。完整记录见 `动态自测实测验收记录.md`。

## 鼠标操作入口（本次回传已完成）

为避免在来宾手输长路径，本次制作并挂载回传专用光盘 `D:\PEGuard-Isolated\guest-return-kit.iso`，采用如下鼠标操作入口。共享现已关闭；以下保留本次操作步骤，不要求再次执行。

1. 在 VMware 选择 **PEGuard-Isolated** 并登录 Windows。
2. 用鼠标打开任务栏的文件资源管理器，进入“此电脑”。
3. 打开 **PEGUARD_TOOLS** 光驱，双击 **return.cmd**。隐藏扩展名时显示为 **return**，类型是“Windows 命令脚本”。
4. 等待黑色窗口显示 **RETURN_OK**。窗口会停留，便于保留结果或完整错误；RETURN_OK 只表示复制成功，宿主需另行验收。本次宿主验收已通过。

该入口不要求管理员权限，仅复制下方指定的已生成 ZIP。它检查断网和 VMware 来宾环境、ZIP 条目、运行编号、v3 版本及复制前后的摘要；不同的已有目标文件不会被覆盖。复制与拒绝条件在 PowerShell 5.1 和 7 中分别通过 6 类合成文件检查，记录在 `results/guest-selftest/transfer-c24b4df7/return-checks-*.json`，这些检查不计作真实来宾验收。

更换光盘前隔离副本正常关机。VMware 窗口在关机后仍持有 VMX 配置锁，用户关闭隔离副本标签页后才进行修改；配置备份、两处变更和未变的快照清单记录在 `return-media-attachment.json`。启动后 VMware 将磁盘上的 HGFS 标志自动恢复为 TRUE；宿主通过 `writeVariable runtimeConfig isolation.tools.hgfs.disable FALSE` 开放本次运行时 HGFS，读取确认 FALSE。磁盘标志保留 TRUE，网卡、剪贴板和拖放继续关闭。宿主随后收到与本次编号一致的 ZIP。

### 已有管理员 PowerShell 窗口时的备用方式

在 VMware 的 **PEGuard-Isolated** 标签页进入来宾 PowerShell，执行：

```powershell
Copy-Item -LiteralPath 'C:\PEGuardSelfTest\RUN_c24b4df7bbc44f9e9de4cdf20b3732a6\peguard-selftest.zip' -Destination '\\vmware-host\Shared Folders\PEGuardReturn\peguard-selftest.zip' -ErrorAction Stop
```

复制成功通常没有输出；出现红色错误时保留错误信息。不要改动网络设置。本次共享只映射 `D:\PEGuard-Isolated\SelfTestReturn-c24b4df7` 这一新建目录，初始为空；目前回传已完成，共享已关闭。

宿主执行了 `enableSharedFolders runtime`，随后添加唯一 `PEGuardReturn` 映射并设为可写，三项 VMware API 调用返回成功；本次重启后再次启用并修正运行时 HGFS。未直接编辑运行中的 VMX。本次映射已在回传后主动移除。共享路径格式见 [VMware Workstation 官方手册](https://techdocs2-prod.adobecqms.net/content/dam/broadcom/techdocs/us/en/pdf/vmware/desktop-hypervisors/workstation/vmware-workstation-pro-17-0.pdf)。

回传后在宿主项目目录执行关闭脚本；它仅关闭本次共享，保留文件：

```powershell
pwsh -NoProfile -File .\scripts\close-selftest-share.ps1
```

关闭脚本核对隔离副本别名和唯一共享路径，通过 VMware API 禁用运行时共享、将运行时 HGFS 设回 TRUE 并移除映射，再检查共享数为 0、网卡未启用以及原虚拟机在操作前后的摘要一致。若磁盘 HGFS 为 FALSE 或接口留下旧索引字段，则正常关机后备份，恢复 HGFS 并只清理已移除的专用映射字段；配置锁仍由窗口持有时拒绝写入，需关闭已关机的隔离副本标签页后重试。本次清理已完成，证据在 `results/guest-selftest/transfer-c24b4df7/closure.json`，副本保持关机。光驱仍保留无害回传工具配置，未知样本分析前需断开。

## 采集入口（本次已执行）

1. 在 VMware 选择 **PEGuard-Isolated** 标签页。它对应 D:\PEGuard-Isolated\Win10-Malware-Lab.vmx。原始 **Win10-Malware-Lab** 是另一台虚拟机，需区分它和隔离副本。
2. 自测采集使用 **D:\PEGuard-Isolated\guest-kit-v3.iso**，当时网络、共享目录、剪贴板和拖放均禁用。目前已换成回传光盘，以下入口仅供保留采集过程，不是当前执行步骤。
3. 在来宾打开管理员 PowerShell，输入下列命令。如果“此电脑”中的 PEGUARD_TOOLS 光驱不是 D:，改为实际盘符。启动输出应包含 **COLLECTOR_VERSION=peguard-smoke-v3**；若缺失，检查是否仍使用旧光盘。

```powershell
D:\run.cmd
```

宿主操作默认使用 PowerShell 7。光盘入口兼容 Win10 内置的 64 位 Windows PowerShell 5.1；它要求管理员权限。脚本只允许在断网的 VMware 来宾内运行。它核对本地 Sysmon 的微软签名，缺失时安装 Sysmon；已有服务只会启动，不覆盖已有筛选配置。随后启动两个只输出标记的 PowerShell 子进程和一个打开标记文件的记事本进程。记事本会自动关闭；不会删除影子副本、下载文件或执行恶意样本。

执行成功会输出三行：

```text
RUN_ID=<本次编号>
RESULT_DIRECTORY=C:\PEGuardSelfTest\RUN_<本次编号>
EXPORT_ZIP=C:\PEGuardSelfTest\RUN_<本次编号>\peguard-selftest.zip
```

请记录 RESULT_DIRECTORY 和执行末尾的信息。出现异常时保留完整错误；不要将“Guest capture ready”当作宿主验收通过。

## 文件与验收预期

| 文件/用例 | 内容或预期 |
|---|---|
| events.xml | 本次最多五分钟窗口内的 Sysmon 原始事件 |
| run-manifest.json | 运行编号、电脑名称、UTC 时间窗、3 个进程 PID、工具/脚本和日志 SHA-256 |
| peguard-selftest.zip | 只包含 events.xml 和 run-manifest.json，没有可执行文件 |
| capture-status.json | v3 本次时间窗、查询方式、PID 和采集状态；错误时保留诊断记录，不在回传 ZIP 内 |
| plain_powershell | 普通 PowerShell 打印本次标记；Sigma 预期不命中 |
| encoded_powershell | 编码 PowerShell 打印本次标记；预期命中编码 PowerShell 规则 |
| notepad | 记事本打开本次标记文本；Sigma 预期不命中 |

Sysmon Event ID 1 包含完整命令行和 ProcessGuid，可用来关联进程，降低 PID 复用造成的混淆。[微软 Sysmon 文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

编码用例将固定的 Write-Output 字符串编码为 UTF-16LE Base64，再传给 -EncodedCommand；它只用于产生真实、无害的规则正例。[微软 PowerShell 参数文档](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1)

影子副本删除规则继续以合成日志测试，不在来宾实际删除影子副本。编码 PowerShell 告警本身也不意味着恶意，此处是明确标记的无害验证行为。

## 回传后的宿主验收

本轮已收到 **这一份 ZIP** 并关闭共享。验收检查 ZIP 恰好包含根目录 `events.xml` 和 `run-manifest.json` 两个文件，拒绝额外文件、重复条目和越界路径，并读取文件以验证 CRC；XML 上限 100 MiB，清单上限 64 KiB。运行编号、v3 工具和脚本摘要、XML 摘要及真实日志正反例均通过。

实际文件保存在项目 `results/guest-selftest/RUN_c24b4df7bbc44f9e9de4cdf20b3732a6/`，宿主从项目目录执行以下正式验收，返回码为 0：

```powershell
.\.venv\Scripts\python.exe -m peguard verify-sysmon --events results\guest-selftest\RUN_c24b4df7bbc44f9e9de4cdf20b3732a6\events.xml --run-manifest results\guest-selftest\RUN_c24b4df7bbc44f9e9de4cdf20b3732a6\run-manifest.json --rule rules\sigma\proc_creation_ransomware_shadowcopy_delete.yml --rule rules\sigma\proc_creation_suspicious_powershell.yml --output results\guest-selftest\RUN_c24b4df7bbc44f9e9de4cdf20b3732a6\verification.json
```

返回码 0 表示验收条件通过；1 表示摘要、事件关联或正反例不符合预期；2 表示输入/规则加载错误。

验收要求：XML 摘要吻合，每个 PID 对应且仅对应一个 Event ID 1，Image、电脑名称、时间窗、本次标记和 ProcessGuid 符合预期；编码命令解码后必须是本次固定的无害文本；正例命中、两个负例不命中。窗口中其他进程的 Sigma 命中单独列出，不计为本次用例成功。

运行清单由来宾脚本自行记录，SHA-256 和匹配结果能验证文件一致性与本次进程关联，不能单凭清单证明来源身份。真实采集验收与合成测试区分；合成输入需要显式 --allow-synthetic，正式来宾验收不使用该选项。

v3 工具包版本为 3；运行清单继续使用 schema_version=2，与现有宿主验收器兼容。

如果某个 PID 事件缺失，先查看 Sysmon 服务和既有筛选配置，不将空日志或 0 命中自动当作成功。脚本保留现有配置，可能被原来的 ProcessCreate 过滤规则排除。

## v3 时间筛选修复

在宿主 China Standard Time 时区对同一条已有系统事件进行只读对比：Windows PowerShell 5.1.26100.9444 和 PowerShell 7.6.6 中，UTC DateTime 直接传入 FilterHashtable 均没有找到目标事件；本地时间和 v3 转换后的本地时间查询都找到目标。这里是宿主查询行为的实测，不是来宾日志验收结果。

v3 的轮询和导出共用 sysmon-query-v3.ps1：查询前将时间转换为本地 DateTime，清单保留 UTC；只将 NoMatchingEventsFound 处理为零事件，权限等其他错误会立即报出。空导出继续失败，已有文件拒绝覆盖，查询超过 100000 条事件时拒绝部分导出。[Get-WinEvent 参数文档](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)

真实事件对比、两个 PowerShell 版本的模拟查询/导出和完整模拟采集到验收器的记录在 results/dynamic-v3。模拟过程与日志明确标记为 synthetic_fixture，不计作真实来宾执行。

## 准备证据

- 原有 Clean install 快照保留；v2 准备时新增 **PEGuard before Sysmon v2 2026-10-12**。v3 打包本身未修改 VMX；10 月 13 日挂载操作在隔离副本正常关机后仅修改其光盘文件名，并保留备份。两个快照保持不变，原始 VMX 在挂载操作前后摘要一致。
- 网络设备未启用，剪贴板/拖放保持禁用；专用回传共享已移除，旧索引字段已清理。副本当前关机，光盘仍配置连接，因此不满足“未知样本分析前光盘已断开”的条件；今后运行未知样本前先断开该光盘并重新检查隔离配置。
- Sysmon64.exe 版本 15.22，微软签名有效。v3 复用已验证的相同工具字节；文件和 ISO 摘要在 guest-kit-v3/kit-manifest.json 和 results/dynamic-v3/deployment.json。v2 历史准备证据保留在 results/dynamic-v2/preparation.json。
- 原虚拟机配置 SHA-256 前后相同；更改限于隔离副本的光盘和新快照，VMware 自动管理新快照磁盘引用。
- v3 脚本通过 Windows PowerShell 5.1 语法检查，查询、导出和模拟采集在 5.1 与 7 中通过验证；真实来宾 v3 ZIP 已回传，宿主 3 个用例验收通过。
- 最新完整回归 **68 项通过，0 跳过**；9 项动态验收器测试使用明确标记的合成日志。测试日志在 results/dynamic-v3，v2 历史记录仍保留。
- 光盘挂载证据在 results/dynamic-v3/media-attachment.json。启动后通过独立 vmware-vmx 进程路径和 VMware Tools running 验证隔离副本在线；VIX 的 vmrun list 在本次环境未列出这个别名启动的副本，不能单凭该清单判断副本已关机。挂载脚本同时拒绝 VMware 锁文件存在的情况。

这已完成无害功能实测，不是实际恶意代码检出效果、性能评测或虚拟机自动分析闭环的完成证明。
