# 课程自编检测规则

本目录服务于大作业要求的自编规则与固定回归。课程样本用来检查支持格式的解析、预期规则命中与证据输出。产品检测效果用独立的 VirusShare 与良性评测集测量，按实际规则配置报告结果。 [产品验收范围](../../PEGuard后续开发手册.md)

| 路径 | 来源 | 覆盖范围 |
|---|---|---|
| `yara/chapter1_fast.yar` | 实验二 `lab2_yara/chapter1_fast.yar`，原样收入 | 教材 Lab01-01 EXE 和 DLL、Lab01-02、Lab01-03、Lab01-04，含一个私有 PE32 格式辅助规则 |
| `yara/chapter3.yar` | 实验四原样本静态字符串和样本清单 | 教材 Lab03-01 至 Lab03-04 的 4 条 x86 PE 静态规则 |
| `yara/chapter5.yar` | 来宾原件静态取证 | Lab05-01 DLL 的节名、导出函数和文本标记 |
| `yara/chapter6.yar` | 来宾原件静态取证 | Lab06-01 至 Lab06-04 的 4 条 x86 PE 特征规则 |
| `yara/chapter7.yar` | 实验六原样本静态字符串和样本清单 | 教材 Lab07-01 至 Lab07-03 EXE 的 3 条 x86 PE 静态规则 |
| `yara/chapter9.yar` | 来宾原件静态取证 | 3 个配套 DLL 及 Lab09-02、Lab09-03 EXE 的 5 条特征规则 |
| `yara/chapter10.yar` | 来宾原件静态取证 | Lab10-01 至 Lab10-03 的 3 个 EXE 与两份驱动的 5 条特征规则 |
| `yara/chapter11.yar` 至 `yara/chapter21.yar` | 来宾原件静态取证 | 33 条规则，对应剩余 32 个 x86 PE 和 1 个 x64 PE |
| `yara/textbook_identity.yar` | 来宾回传的 `textbook-inventory.jsonl`，由 `scripts/build-textbook-identity-rules.py` 生成 | 教材清单的 68 个不同 SHA-256、72 个文件标识，含未通过 PE 校验的 8 个条目。用于教材身份核对 |
| `yara/real_lab5.yar` | 实验五 `01_static/rule_evidence.json` 与 `interesting_strings.json` | hrtg、BUG32、yhzll、BossDaMajor 的实验性 x86 PE 静态特征组合，需显式加载 |
| `sigma/textbook/` | 教材实验一、四、八及静态证据 | 23 条行为规则，含待验证假设 |
| `sigma/textbook_identity/` | textbook-inventory.jsonl | 61 条摘要规则，按 EXE、DLL、SYS 分配到事件 1、7、6 |
| `native_sigma/` | 实验六原生调试器 | 5 条独立 API 规则，仅由专用脚本读取 |
| [evidence/](evidence/) | [回放说明](../../教材Sigma规则与行为验证.md) | 逐样本状态、事件摘要与原始档案定位 |
| `sigma/identity/` | 实验五 `02_sigma/sample_hash/`，五个文件原样收入 | Sysmon ID 1 中的五个精确样本 SHA-256 识别规则 |
| `sigma/behavior/` | 实验五 `02_sigma/behavior/`，五个文件原样收入 | 三条 Sysmon ID 11 文件创建规则，两条 ID 13 注册表值写入规则 |

使用 `scan --yara-rule rules/course/yara/chapter1_fast.yar` 加载教材规则。使用 `sigma-scan` 时逐个传入 `--rule`，可从两个子目录同时选规则。课程规则位于独立目录，默认规则的装载路径仍可直接用于日常扫描和无害自测。

实验二历史记录中，优化版命中 5 个原教学文件，200 个 Windows 参考文件没有告警。PEGuard 来宾复测中，首章 5 个教学样本和实验五的 5 个真实样本均按归档 SHA-256 核对，全部命中预期 YARA 并判为 `suspicious`。试跑时默认规则命中 1/5 个真实样本，加上 4 条自编规则后为 5/5。 [来宾复测记录](../../results/course-rules-2026-11-30/guest-real-rules-retest-reported.json)

来宾总复测中，64/64 个可扫描教材 PE 均命中预期特征规则，按 SHA-256 去重为 60/60，实验五的 5 个真实样本均命中。10 个教材条目同时命中其他教材规则，复测记录保留每项额外命中。 [教材总复测记录](../../results/course-rules-2026-11-30/guest-textbook-final-rule-retest-reported.json)

教材身份规则要求文件长度与完整 SHA-256 一致，并通过 `audit-course-corpus.py` 的两个 `--textbook-identity-*` 参数显式启用。来宾报告中 72/72 个目录条目、68/68 个不同 SHA-256 均匹配，包含现有解析器归为 `non_pe` 的 8 个条目，额外条目为 0。结果用于核对课程清单和文件版本。变种覆盖、恶意性判定和行为检测仍由各自的实验记录支持。

第 5、6 章的五个原件各命中对应规则，本次 21 个教材复测条目中无新规则交叉命中。Lab06-01 的结构与导入组合标为低置信度。Lab06-03 和 Lab06-04 共享字符串与导入特征，实测的 PE 头偏移区分了两个教材构建。`Lab18_05.exe` 具有 x86 PE32 头，`e_lfanew=0x10`，PE 头与 DOS 头重叠。`pefile` 接受该头部，原版 PEGuard 的格式门槛拒绝该文件，修订后已通过重叠头夹具测试，Windows 加载行为尚未测试。 [来宾静态取证](../../results/course-rules-2026-11-30/guest-chapter5-6-feature-evidence-reported.json)

第 9、10 章的 10 个原件均命中预期规则。第 9 章配套 DLL 的命中用于识别课程组件。第 10 章的 EXE 与驱动分别按各自的导入和字符串特征识别。`Lab10-03.exe` 也命中既有的第 7 章浏览器页面规则，与来宾静态取证中的共享特征相符。 [来宾规则复测](../../results/course-rules-2026-11-30/guest-chapter9-10-rule-retest-reported.json)

第 11 至 21 章的 33 个原件均命中对应规则。部分规则按导入与节布局识别具体教材构建，置信度标为低。`Lab17-02.dll` 在来宾也命中第 5 章的 Xdoors 规则，与两者的共享特征相符。 [宿主校验](../../results/course-rules-2026-11-30/remaining-textbook-rule-checks/validation.json)

实验五现有 Sysmon 导出由 PEGuard 重新评估，五条身份规则各命中一次，WannaCry 文件创建规则命中两次。实验五的 40 个合成用例全部符合预期。其他行为规则暂无归档命中。现有两份实验五归档均无教材样本 SHA-256 的进程创建记录。 [Sigma 回放记录](../../results/course-rules-2026-11-30/sigma-archive-replay/validation.json)
