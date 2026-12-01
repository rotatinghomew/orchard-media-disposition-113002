"""退租介质处置台命令行。

用法示例：

    python3 -m service --state data/service-state.json --peer http://127.0.0.1:8765 import
    python3 -m service claim --row a1 --wwn wwn-A --by 资产员甲 --reason "交接单与探头一致"
    python3 -m service approve --wwn wwn-A --method sanitize-overwrite --by 安全员乙
    python3 -m service execute --wwn wwn-A
    python3 -m service confirm
    python3 -m service dispatch --wwn wwn-A --to site-07
    python3 -m service status --wwn wwn-A
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import core, ledger as ledger_mod
from .peerclient import Offline, PeerClient


def build_parser():
    parser = argparse.ArgumentParser(prog="service", description=__doc__)
    parser.add_argument("--state", default="data/service-state.json", help="台账文件路径")
    parser.add_argument("--peer", default="http://127.0.0.1:8765", help="本地设备服务地址")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("import", help="从设备服务导入交接、装卸等来源事实")
    sub.add_parser("roster", help="查看介质总览和隔离清点")

    claim = sub.add_parser("claim", help="资产员认领设备并说明证据归属")
    claim.add_argument("--row", required=True, help="交接清点行号")
    claim.add_argument("--wwn", required=True, help="认领到的介质 WWN")
    claim.add_argument("--by", required=True, help="资产员")
    claim.add_argument("--reason", required=True, help="证据归到该介质的理由")

    approve = sub.add_parser("approve", help="当班安全人员核准清理方式")
    approve.add_argument("--wwn", required=True)
    approve.add_argument("--method", required=True,
                         choices=[core.OVERWRITE, core.CRYPTO, "destroy"])
    approve.add_argument("--by", required=True, help="当班安全人员")

    execute = sub.add_parser("execute", help="执行已核准的清理或销毁")
    execute.add_argument("--wwn", required=True)

    sub.add_parser("confirm", help="核对待确认命令的设备回执")

    dispatch = sub.add_parser("dispatch", help="复用交割，消费放行资格")
    dispatch.add_argument("--wwn", required=True)
    dispatch.add_argument("--to", required=True, help="发往站点")

    status = sub.add_parser("status", help="查询介质现状、保管地点与代次覆盖")
    status.add_argument("--wwn")

    sub.add_parser("pending", help="待确认与已完成命令")
    sub.add_parser("quarantine", help="隔离清点与风险未决介质")

    handovers = sub.add_parser("handovers", help="每次交割实际发生了什么")
    handovers.add_argument("--wwn")

    journal = sub.add_parser("journal", help="台账事件流水")
    journal.add_argument("--wwn")
    return parser


def run(args, ledger, peer):
    if args.command == "import":
        facts = {}
        for category in core.CATEGORIES:
            status, records = peer.facts(category)
            facts[category] = records if status == 200 else []
        return {"events": core.import_facts(ledger, facts, peer)}
    if args.command == "roster":
        return core.roster_view(ledger)
    if args.command == "claim":
        return {"events": core.claim(ledger, args.row, args.wwn, args.by, args.reason)}
    if args.command == "approve":
        return {"events": core.approve(ledger, args.wwn, args.method, args.by)}
    if args.command == "execute":
        return {"events": core.execute(ledger, peer, args.wwn)}
    if args.command == "confirm":
        return {"events": core.confirm(ledger, peer)}
    if args.command == "dispatch":
        return {"events": core.dispatch(ledger, peer, args.wwn, args.to)}
    if args.command == "status":
        return core.media_view(ledger, args.wwn) if args.wwn else core.roster_view(ledger)
    if args.command == "pending":
        return core.confirmation_view(ledger)
    if args.command == "quarantine":
        return core.quarantine_view(ledger)
    if args.command == "handovers":
        return {"handovers": core.handovers_view(ledger, args.wwn)}
    if args.command == "journal":
        entries = ledger["journal"]
        if args.wwn:
            entries = [e for e in entries if e.get("wwn") == args.wwn]
        return {"journal": entries}
    raise core.Rejected(f"未知命令 {args.command}")


def main(argv=None):
    args = build_parser().parse_args(argv)
    ledger = ledger_mod.load(Path(args.state))
    peer = PeerClient(args.peer)
    try:
        result = run(args, ledger, peer)
    except core.Rejected as error:
        print(json.dumps({"rejected": str(error)}, ensure_ascii=False, indent=2))
        return 2
    except Offline as error:
        print(json.dumps({"offline": f"设备服务不可达：{error}"},
                         ensure_ascii=False, indent=2))
        return 3
    ledger_mod.save(ledger, Path(args.state))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
