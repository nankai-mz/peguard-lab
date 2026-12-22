# EMBER2024 PE 模型与独立评测计划

## 训练数据与适用范围

本版用于 PEGuard 静态扫描辅助告警。输入为 [EMBER2024 训练特征](https://huggingface.co/datasets/joyce8/EMBER2024) 中 Win32、Win64 两个 ZIP 的部分记录。每种架构按第 0、13、26、39 周各取一个 ZIP 成员的前 24 MiB 压缩数据，共 192 MiB。逐行解压，舍弃末尾不完整行。未读取官方测试集、挑战集或原始恶意程序。分片是文件前缀，可能受排序和时间选择影响，不能视为全年随机抽样。核验了分片长度、ZIP 成员名、记录周次和架构，保存分段 SHA-256。未下载完整 ZIP，不能声称已核对整包 LFS 摘要或各完整成员 CRC。

用项目内 thrember 的 PEFeatureExtractor.process_raw_features 产生 2568 维 float32 向量。摘要、文件来源、家族标签、厂商判定和日期不作为额外模型输入。依次排除历史摘要，按 SHA-256 和向量摘要去重，再按时间切分。本批完整记录均保留。没有使用测试集确定训练轮数或阈值。

| 用途 | 周起始日 | 良性 | 阳性 | 合计 |
|---|---|---:|---:|---:|
| 拟合 | 2023-09-24、2023-12-24 | 11414 | 8857 | 20271 |
| 早停验证 | 2024-03-24 | 5609 | 4242 | 9851 |
| 阈值校准 | 2024-06-23 | 5642 | 4969 | 10611 |

LightGBM 4.7.0，二分类，种子 2026，学习率 0.05，31 个叶节点，最多 300 轮，早停耐心值 25。最佳轮次为上限 300，验证 AUC 为 0.982027。阈值按校准良性分数降序，在允许误报的 5 个文件之后取第 6 个分数的下一个可表示浮点值。扫描器以未舍入分数执行大于等于比较。该策略控制校准样本上的经验误报率，不保证未来误报率。分数未经概率校准。

| 校准组 | TP | FN | FP | TN | 召回率 | 误报率 |
|---|---:|---:|---:|---:|---:|---:|
| Win32 | 1600 | 1274 | 4 | 2915 | 55.67% | 0.1370% |
| Win64 | 1489 | 606 | 1 | 2722 | 71.07% | 0.0367% |
| 合计 | 3089 | 1880 | 5 | 5637 | 62.17% | 0.0886% |

统一阈值为 0.9843295140312757。Win32 子组误报率超过总体 0.1% 目标，后续应分架构报告。只启用 AI 时，达阈值判为 suspicious。表中 TP 采用告警口径。独立样本的混淆矩阵仍待实测。

## 如何复现

在项目根目录使用 PowerShell 7。保留现有证据，在新项目副本中复现。已有分片时可跳过联网步骤。先核对训练分片与 sources.json 中的 range_sha256；远端若变更，另建批次。

```powershell
$py = '.\.venv\Scripts\python.exe'
$d = 'results/ember-20261217'
$env:PYTHONPATH = "$PWD\src"
New-Item -ItemType Directory -Force $d | Out-Null
Invoke-WebRequest 'https://huggingface.co/api/datasets/joyce8/EMBER2024/tree/main' -OutFile "$d/tree.json"
.\scripts\fetch-ember-train.ps1 -Tail
& $py scripts/index-ember-train.py
.\scripts\fetch-ember-train.ps1
& $py scripts/prepare-ember-train.py
& $py -m peguard train-ember --data-dir "$d/vectors" --split-index "$d/vectors/index.csv" --model-out models/ember-pe.txt --threads 4 --target-fpr 0.001
& $py scripts/verify-ember-integration.py
```

准备脚本需要项目中已有的历史排除记录。集成验证还会核对该宿主原先采集的 54 个开发对照，仅适用于能访问这些文件的机器。模型使用只需兼容环境、当前应用源码、模型和同名 JSON。训练时不能把手工拼接的其他特征向量混入该目录。

## 下一轮独立评测协议（尚未采集）

1. 冻结模型、阈值、源码及规则摘要。模型 SHA-256 为 904ad8b607076e41eea20bb8c13fddee3f38094e76f5a1eab212597878cd0013。独立集结果不得参与本版调参。开发中需要迭代时使用新的开发集，任何根据留出结果修改的版本重新留出。
2. 计划至少 1000 个经授权、来源可核验的参考阳性和 5000 个良性 PE。阳性来自课程许可范围内的新批次，用独立的已有厂商报告及人工复核确认，标注不一致者单列待审。良性从可信发行介质、操作系统与常用软件取得，核验签名、来源和发布摘要。签名单独不能证明良性。原始文件和路径只留在隔离来宾，不运行样本。
3. 分层覆盖 Win32、Win64，两类中各架构目标均不少于 30%。优先选取 2024-09-21 之后首次观察的程序，记录时间依据。覆盖 EXE、DLL、不同软件来源及小于 128 KiB、128 KiB 至 1 MiB、1 至 8 MiB、8 至 64 MiB。额外的大文件和异常格式作为边界测试另报。避免单一固定大小批次。按家族、产品版本及近重复组分组，主评测每个近重复组取一个代表，固定种子 2026。单个家族或产品目标占同类不超过 10%。不足时记录实际数量与偏差，不复制补齐。
4. 使用 exclude-sha256.txt 排除 41596 个摘要，其中 863 个来自历史排除表与既往评测记录，40733 个来自本轮拟合、早停和校准。另查家族及同源变体；SHA-256 去重不能证明家族独立。按 inventory-template.csv 填写本地清单。相同 SHA-256 的冲突标签须先复核。清单冻结后不因未检出更换样本。
5. 每组使用同一清单、4 线程、1 轮。A 为主项目 36 条公开规则，B 为 AI 单引擎，C 为 A 与 B 融合。2777 条版历史回放单独列出，不混用版本。比较双口径 TP、FP、TN、FN、检出率、误报率、漏报率、准确率及 95% Wilson 区间。分标签、架构、大小报告扫描覆盖率和端到端检出率。未完成、超限、错误不算真阴性。报告扫描耗时与进程耗时，不从单轮推断加速。模型单独告警与融合恶意判定分开解读。

以下命令仅在新样本完成独立标注、复核和分组抽样后执行。将 inventory.csv 放在来宾项目根目录，结果目录必须是新路径。每步检查退出码和冻结记录，实际保留数与计划不符时先核对原因。

```powershell
$py = '.\.venv\Scripts\python.exe'
$env:PYTHONPATH = "$PWD\src"
& $py scripts/freeze-evaluation-corpus.py --inventory inventory.csv --exclude-sha256 results/ember-20261217/exclude-sha256.txt --output-dir frozen-v1
if ($LASTEXITCODE) { throw '冻结失败' }
$m = 'frozen-v1/manifest.csv'
& $py -m peguard benchmark --manifest $m --output-dir eval-A --workers 4 --repeats 1 --yara-group public
if ($LASTEXITCODE) { throw 'A 失败' }
& $py -m peguard benchmark --manifest $m --output-dir eval-B --workers 4 --repeats 1 --ai-model models/ember-pe.txt
if ($LASTEXITCODE) { throw 'B 失败' }
& $py -m peguard benchmark --manifest $m --output-dir eval-C --workers 4 --repeats 1 --yara-group public --ai-model models/ember-pe.txt
if ($LASTEXITCODE) { throw 'C 失败' }
& $py scripts/export-evaluation-evidence.py --manifest $m --freeze-record frozen-v1/freeze.json --benchmark eval-A --benchmark eval-B --benchmark eval-C --output comparison-v1.zip
```

分层表在来宾中根据 sample_id 汇总，确认不含文件路径后单独归档。仅回传脱敏统计和核验过的证据。
