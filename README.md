# 退租工控机的 SSD 清理、保全与复用交割

季节性包装线的资产交接表和拆下的 SSD 的台架记录。序列号来自合成探头，盘的检查位置和介质装卸经历由不同岗位记录。 所有数据、机构、编号和角色均为合成。

## 运行

环境为 Linux、Python 3.11，无第三方 Python 包。启动回环设备服务和检查已有设备协议可分别执行以下命令。

```sh
python3 -m support.peer --port 8765
python3 -m unittest discover -s tests -v
```

`data/peer.json` 保存初始来源事实、设备动作和既有资源。`data/changes/` 保存来源方可独立发来的替换资料。`docs/device-api.md` 说明设备接口和人工控制。测试会在本机临时端口启动独立设备服务。

## 处置台服务

`service` 包把退租请求接成本地台账，反复接入与证据更正走同一个 `import`。资产员 `claim` 认领介质并说明证据归属，当班安全人员 `approve` 核准清理方式，`execute` 与 `confirm` 把提交和确认分开，`dispatch` 做复用交割。查询有 `roster`、`status`、`pending`、`quarantine`、`handovers`、`journal`。

```sh
python3 -m service --state data/service-state.json --peer http://127.0.0.1:8765 import
python3 -m service claim --row a1 --wwn wwn-A --by 资产员甲 --reason "交接单箱号与探头 WWN 一致"
python3 -m service approve --wwn wwn-A --method sanitize-overwrite --by 安全员乙
python3 -m service execute --wwn wwn-A
python3 -m service dispatch --wwn wwn-A --to site-07
python3 -m service status --wwn wwn-A
```

台账只认 WWN 作为介质身份：序列号不可读、冲突或换线后变化的盘进隔离清点，不用主机资产号顶替。密钥销毁只有在业务数据自始受密钥保护、无未保护区且旧密钥全部失效时才作数，否则要适用于实际介质和完整范围的独立清理证明，两者都不具备就转入受控销毁；转接器反馈成功不等于介质完成清理。保全期间禁止新清理，排队动作在检查台仍可停止时拦下，已不可中止的如实保留证据和剩余处置。通知未收到的命令保持待确认，确认时按原编号原请求核对，不在另一处盲目重发。复用交割实际消费放行资格，有未解决风险就保持隔离；已发出的交割凭回执代次精确追索。

## 资料约定

`inventory` 是在 `observed_at` 分钟采样的台架和资产字段，空值表示未读到。相同序列号并不能覆盖不同 WWN。 `mounts` 是独立的介质履历和数据保护声明，`capabilities` 的 `visible` 指接口当前展示的区，`all` 指包含保留区的介质全范围。证据挂在介质和装卸区间上，`key-events` 列出已知保护槽及销毁状态。缺设备证据时处于未确认。台架用设备动作接单，`custody-<WWN>` 的正文表示实际保管地点。提交执行证明用本地设备回执的资源版本和该动作对应的全范围证据，动作可以挂起。销毁与实际交割由交接台执行，不涉及物理设备。
