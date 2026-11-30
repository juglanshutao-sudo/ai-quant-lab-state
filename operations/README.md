# 模拟账户 20261130-01

源程序来自 juglanshutao-sudo/ai-quant-lab 的 codex/minute-paper-watch 分支，版本为 7e11b663a51121e5bb60882d89816dd6e61ce4f9。该账户于 2026-11-30 使用初始虚拟资金 100,000 CNY 和 100,000 USD 独立开户。accounts/20261130-01/manifest.json 指向最新加密存档。恢复密钥由账户所有人另存。observations/ 下的早期行情采样发生在开户之前。

## 读取存档

使用安装了 cryptography 的 Python 3.12，先克隆本库并将恢复密钥保存到仓库外。Linux 或 macOS 上将密钥文件权限设为 0600。以下命令从仓库根目录执行，恢复输出目录须为新目录。

```sh
python3 operations/quant-checkpoint.py verify --repo . --key /path/to/recovery.key
python3 operations/quant-checkpoint.py restore --repo . --key /path/to/recovery.key --out /path/to/recovered-account
```

恢复工具校验密文、SQLite 事件链及账本引用的行情回执。在源程序环境运行下列命令可以读取恢复的模拟资金、持仓、挂单、费用和账本哈希。

```sh
python -m quant_lab.cloud_paper --db /path/to/recovered-account/paper.sqlite status
```

## 开市运行

云端工作区的源程序和本库存放于 /workspace/ai-quant-lab 和 /workspace/ai-quant-lab-state。开户后使用同一份账本。行情轮询和模拟撮合由源程序执行，定时 Codex 班次对新鲜的五分钟线给出判断。同一根已封存的 K 线在下一分钟记录继续持有或等待。班次未在时限内返回时，运行器记录判断失败和不动原因。

1. 使用系统 Python 运行 `operations/ensure_session.py --status` 查看本机状态。去掉 `--status` 后可按需恢复并启动协调器。启动和保存需要行情和 GitHub 网络权限。一个账户使用一个远程写入租约。密钥默认位于 /workspace/quant-live/20261130-01/recovery.key。
2. 班次为自己选取一个 UUID，用 `operations/session_desk.py --owner UUID next --wait 55` 领取判断请求。收到请求后结合给出的行情、账户和项目仓位限制，在截止时间前用同一个 UUID 执行 `operations/session_desk.py --owner UUID answer FILENAME`，通过标准输入提交含 action、shares、reason、risk 的 JSON。按所持股数及现有挂单核对可交易数量。
3. 用成交回执中的 filled 和入账数量核实模拟成交。待成交、过期和模型建议分别统计。协调器在运行中保存加密检查点，发现新入账成交时提前保存。需要立即保存时可创建本地账本旁的 checkpoint-now 文件。
4. 采用源程序的交易所日历，A 股午休和休市日跳过行情抓取。日历覆盖至 2026 年末。隔夜持仓的公司行动材料按源程序 CLOUD_CORPORATE_ACTIONS.md 核对并提供覆盖索引。
