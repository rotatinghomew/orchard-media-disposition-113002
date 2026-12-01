"""处置台服务的端到端核查：认领、核准、清理、保全、更正与交割。"""
import json
import threading
import unittest
from pathlib import Path

from service import core, ledger as ledger_mod
from service.peerclient import Offline, PeerClient
from support.peer import serve

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "data" / "peer.json"


class ServiceCase(unittest.TestCase):
    def setUp(self):
        self.server = serve(FIXTURE, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.peer = PeerClient(self.base)
        self.ledger = ledger_mod.empty()

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server_close()

    # ---- 演练侧工具 ----

    def push_facts(self, category, records):
        status, _ = self.peer.post(f"/control/facts/{category}", records)
        self.assertEqual(status, 204)

    def hold_action(self, action):
        status, _ = self.peer.post(f"/control/hold/{action}")
        self.assertEqual(status, 204)

    def unhold_action(self, action):
        status, _ = self.peer.post(f"/control/unhold/{action}")
        self.assertEqual(status, 204)

    def complete(self, command_id):
        status, receipt = self.peer.post(f"/control/complete/{command_id}")
        self.assertEqual(status, 200)
        return receipt

    def import_now(self):
        facts = {}
        for category in core.CATEGORIES:
            status, records = self.peer.facts(category)
            self.assertEqual(status, 200)
            facts[category] = records
        return core.import_facts(self.ledger, facts, self.peer)

    def fixture_facts(self, category):
        return json.loads(FIXTURE.read_text(encoding="utf-8"))["facts"][category]

    def kinds(self, events):
        return [e["kind"] for e in events]

    def prepare_qualified(self, row, wwn, method):
        """认领、核准、执行并确认，拿到放行资格。"""
        core.claim(self.ledger, row, wwn, "资产员甲", "交接单与探头读数一致")
        core.approve(self.ledger, wwn, method, "安全员乙")
        core.execute(self.ledger, self.peer, wwn)
        media = self.ledger["media"][wwn]
        self.assertEqual(media["qualifications"][-1]["state"], "available")
        return media


class IntakeClaimTest(ServiceCase):
    def test_import_roster_and_quarantine(self):
        events = self.import_now()
        self.assertIn("quarantine", self.kinds(events))
        self.assertIn("serial-conflict", self.kinds(events))

        roster = core.roster_view(self.ledger)
        self.assertEqual([m["wwn"] for m in roster["media"]], ["wwn-A", "wwn-B", "wwn-C"])
        by_wwn = {m["wwn"]: m for m in roster["media"]}
        self.assertEqual(by_wwn["wwn-A"]["custody"], "stand-a")
        self.assertEqual(by_wwn["wwn-B"]["custody"], "depot")
        self.assertTrue(by_wwn["wwn-A"]["serial_conflict"])
        self.assertTrue(by_wwn["wwn-B"]["serial_conflict"])
        # 序列号不可读的盘进隔离清点，不拿主机资产号填缺口
        self.assertEqual(len(roster["quarantined"]), 1)
        item = roster["quarantined"][0]
        self.assertEqual(item["row"], "a3")
        self.assertIsNone(item["wwn"])
        self.assertIn("主机资产号", item["notes"][0])

    def test_claim_rules(self):
        self.import_now()
        # 正常认领，说明证据归属
        events = core.claim(self.ledger, "a1", "wwn-A", "资产员甲", "交接单箱号与探头 WWN 一致")
        self.assertIn("claim", self.kinds(events))
        self.assertIn("claim-warning", self.kinds(events))  # 序列号冲突提示
        # 不可读的盘不能认领，只能留在隔离清点
        with self.assertRaises(core.Rejected) as caught:
            core.claim(self.ledger, "a3", "pack-19", "资产员甲", "拿主机资产号顶替")
        self.assertIn("主机资产号", str(caught.exception))
        # WWN 与清点行不符不能认领
        with self.assertRaises(core.Rejected):
            core.claim(self.ledger, "a1", "wwn-B", "资产员甲", "张冠李戴")
        # 同一箱的盘各自独立认领
        core.claim(self.ledger, "a2", "wwn-B", "资产员甲", "同箱另一块，按 WWN 区分")
        self.assertEqual(len(self.ledger["media"]["wwn-A"]["claims"]), 1)
        self.assertEqual(len(self.ledger["media"]["wwn-B"]["claims"]), 1)

    def test_serial_change_after_line_swap(self):
        self.import_now()
        inventory = self.fixture_facts("inventory")
        changed = [dict(row, serial="S-341R") if row["row"] == "a1" else row
                   for row in inventory]
        self.push_facts("inventory", changed)
        events = self.import_now()
        self.assertIn("serial-changed", self.kinds(events))
        media = self.ledger["media"]["wwn-A"]
        self.assertEqual(sorted(media["serials"]), ["S-341", "S-341R"])
        self.assertEqual(len(self.ledger["media"]), 3)  # 没有按序列号另立介质


class ApprovalTest(ServiceCase):
    def test_method_rules(self):
        self.import_now()
        core.claim(self.ledger, "a1", "wwn-A", "资产员甲", "箱号与探头一致")
        # wwn-A 的 ka-2 仍在用，密钥销毁不能作为清理证据
        with self.assertRaises(core.Rejected) as caught:
            core.approve(self.ledger, "wwn-A", core.CRYPTO, "安全员乙")
        self.assertIn("尚未失效", str(caught.exception))
        # 原生接口覆盖全范围，覆写可以核准，且不会选到 usb 转接
        core.approve(self.ledger, "wwn-A", core.OVERWRITE, "安全员乙")
        approval = self.ledger["media"]["wwn-A"]["approvals"][-1]
        self.assertEqual(approval["connector"], "native")
        self.assertEqual(approval["coverage"], "all")

        # wwn-B 在 depot，台架只有 visible 覆写，不能安全复用，转受控销毁
        core.claim(self.ledger, "a2", "wwn-B", "资产员甲", "同序列号另一块，按 WWN 认领")
        with self.assertRaises(core.Rejected) as caught:
            core.approve(self.ledger, "wwn-B", core.OVERWRITE, "安全员乙")
        self.assertIn("受控销毁", str(caught.exception))
        core.approve(self.ledger, "wwn-B", "destroy", "安全员乙")
        self.assertEqual(self.ledger["media"]["wwn-B"]["approvals"][-1]["method"],
                         core.DESTROY)

        # wwn-C 全程加密且旧密钥已失效，密钥销毁成立
        core.claim(self.ledger, "a4", "wwn-C", "资产员甲", "箱号与探头一致")
        core.approve(self.ledger, "wwn-C", core.CRYPTO, "安全员乙")

    def test_claim_required_before_approve(self):
        self.import_now()
        with self.assertRaises(core.Rejected) as caught:
            core.approve(self.ledger, "wwn-A", core.OVERWRITE, "安全员乙")
        self.assertIn("认领", str(caught.exception))


class ExecuteAndHoldTest(ServiceCase):
    def test_execute_and_qualification(self):
        self.import_now()
        self.prepare_qualified("a1", "wwn-A", core.OVERWRITE)
        media = self.ledger["media"]["wwn-A"]
        sanitization = media["sanitizations"][-1]
        self.assertEqual(sanitization["covers"], ["mount-a"])
        self.assertEqual(sanitization["connector"], "native")
        # 执行证明落在设备资源上
        status, resource = self.peer.resource("sanitize-wwn-A")
        self.assertEqual(status, 200)
        self.assertEqual(resource["revision"], sanitization["revision"])
        # 共同退回的介质各自独立办理：wwn-B 走销毁
        core.claim(self.ledger, "a2", "wwn-B", "资产员甲", "按 WWN 认领")
        core.approve(self.ledger, "wwn-B", "destroy", "安全员乙")
        core.execute(self.ledger, self.peer, "wwn-B")
        self.assertEqual(core.phase(self.ledger, "wwn-B"), "已销毁")
        self.assertEqual(core.phase(self.ledger, "wwn-A"), "可交割")

    def test_hold_cancels_queued_and_blocks_new(self):
        self.import_now()
        core.claim(self.ledger, "a4", "wwn-C", "资产员甲", "箱号与探头一致")
        core.approve(self.ledger, "wwn-C", core.CRYPTO, "安全员乙")
        # 检查台挂起动作，命令排队未执行
        self.hold_action(core.CRYPTO)
        core.execute(self.ledger, self.peer, "wwn-C")
        command = self.ledger["commands"]["cmd-0001"]
        self.assertEqual(command["state"], "waiting")
        # 资产员可以继续其他介质，这条留在待确认
        pending = core.confirmation_view(self.ledger)
        self.assertEqual([c["command"] for c in pending["待确认"]], ["cmd-0001"])
        # 同一介质不盲目重发
        with self.assertRaises(core.Rejected) as caught:
            core.execute(self.ledger, self.peer, "wwn-C")
        self.assertIn("待确认", str(caught.exception))
        # 保全到达：排队动作在检查台仍可停止时被拦下
        self.push_facts("investigation",
                        json.loads((ROOT / "data/changes/new-hold.json").read_text()))
        events = self.import_now()
        self.assertIn("hold", self.kinds(events))
        self.assertIn("stopped", self.kinds(events))
        self.assertEqual(command["state"], "canceled")
        # 保全期间禁止新清理
        with self.assertRaises(core.Rejected) as caught:
            core.execute(self.ledger, self.peer, "wwn-C")
        self.assertIn("保全", str(caught.exception))
        with self.assertRaises(core.Rejected):
            core.approve(self.ledger, "wwn-C", core.CRYPTO, "安全员乙")

    def test_non_abortable_keeps_evidence(self):
        self.import_now()
        core.claim(self.ledger, "a4", "wwn-C", "资产员甲", "箱号与探头一致")
        core.approve(self.ledger, "wwn-C", core.CRYPTO, "安全员乙")
        self.hold_action(core.CRYPTO)
        core.execute(self.ledger, self.peer, "wwn-C")
        self.complete("cmd-0001")  # 检查台已执行，通知尚未取回
        self.push_facts("investigation",
                        json.loads((ROOT / "data/changes/new-hold.json").read_text()))
        events = self.import_now()
        # 已不可中止：如实呈现证据，保全不能让已发生的清理消失
        self.assertIn("non-abortable", self.kinds(events))
        media = self.ledger["media"]["wwn-C"]
        self.assertEqual(len(media["sanitizations"]), 1)
        self.assertEqual(media["qualifications"][-1]["state"], "available")
        self.assertEqual(core.phase(self.ledger, "wwn-C"), "保全中")
        # 保全负责人看到待确认与已完成的区分
        view = core.confirmation_view(self.ledger)
        self.assertEqual(view["待确认"], [])
        self.assertEqual(view["已完成"][0]["state"], "applied")
        # 保全中禁止交割
        with self.assertRaises(core.Rejected):
            core.dispatch(self.ledger, self.peer, "wwn-C", "site-07")


class CorrectionTest(ServiceCase):
    def test_promised_dispatch_stopped(self):
        self.import_now()
        self.prepare_qualified("a4", "wwn-C", core.CRYPTO)
        # 承诺交割但检查台挂起，尚未交付
        self.hold_action(core.DISPATCH)
        core.dispatch(self.ledger, self.peer, "wwn-C", "site-07")
        handover = self.ledger["media"]["wwn-C"]["handovers"][-1]
        self.assertEqual(handover["state"], "promised")
        # 装卸记录更正：清理后又接触过生产数据
        self.push_facts("mounts",
                        json.loads((ROOT / "data/changes/late-mount.json").read_text()))
        events = self.import_now()
        self.assertIn("risk", self.kinds(events))
        self.assertIn("handover-stopped", self.kinds(events))
        media = self.ledger["media"]["wwn-C"]
        self.assertEqual(media["handovers"][-1]["state"], "stopped")
        self.assertEqual(media["qualifications"][-1]["state"], "invalidated")
        self.assertEqual(core.phase(self.ledger, "wwn-C"), "隔离（风险未决）")
        # 有未解决风险不能交割
        with self.assertRaises(core.Rejected) as caught:
            core.dispatch(self.ledger, self.peer, "wwn-C", "site-07")
        self.assertIn("隔离", str(caught.exception))
        # 更正后 wwn-C 出现未知加密的代次：密钥销毁不再成立，台架又无覆写能力
        with self.assertRaises(core.Rejected):
            core.approve(self.ledger, "wwn-C", core.CRYPTO, "安全员乙")
        with self.assertRaises(core.Rejected):
            core.approve(self.ledger, "wwn-C", core.OVERWRITE, "安全员乙")
        # 只能转入受控销毁
        core.approve(self.ledger, "wwn-C", "destroy", "安全员乙")
        core.execute(self.ledger, self.peer, "wwn-C")
        self.assertEqual(core.phase(self.ledger, "wwn-C"), "已销毁")

    def test_delivered_dispatch_traceable(self):
        self.import_now()
        self.prepare_qualified("a1", "wwn-A", core.OVERWRITE)
        core.dispatch(self.ledger, self.peer, "wwn-A", "site-07")
        media = self.ledger["media"]["wwn-A"]
        self.assertEqual(media["handovers"][-1]["state"], "delivered")
        self.assertEqual(media["qualifications"][-1]["state"], "consumed")
        self.assertEqual(self.ledger["custody"]["wwn-A"]["place"], "site-07")
        # 已发出的设备被更正确的装卸记录波及：精确追索
        mounts = self.fixture_facts("mounts")
        mounts.append({"observation": "late-a", "wwn": "wwn-A", "machine": "pack-39",
                       "mounted_at": 90, "removed_at": 95,
                       "encryption": "unknown", "unprotected_regions": []})
        self.push_facts("mounts", mounts)
        events = self.import_now()
        self.assertIn("trace", self.kinds(events))
        trace = [e for e in events if e["kind"] == "trace"]
        self.assertTrue(any("site-07" in e["detail"] for e in trace))
        handovers = core.handovers_view(self.ledger, "wwn-A")
        delivered = [h for h in handovers if h["kind"] == "reuse"][0]
        self.assertEqual(delivered["state"], "delivered")
        self.assertEqual(delivered["to"], "site-07")
        self.assertEqual(delivered["covers"], ["mount-a"])
        self.assertIsNotNone(delivered["receipt_revision"])

    def test_resanitize_resolves_risk(self):
        self.import_now()
        self.prepare_qualified("a1", "wwn-A", core.OVERWRITE)
        mounts = self.fixture_facts("mounts")
        mounts.append({"observation": "late-a", "wwn": "wwn-A", "machine": "pack-39",
                       "mounted_at": 90, "removed_at": 95,
                       "encryption": "unknown", "unprotected_regions": []})
        self.push_facts("mounts", mounts)
        self.import_now()
        media = self.ledger["media"]["wwn-A"]
        self.assertEqual(media["qualifications"][-1]["state"], "invalidated")
        # 重新清理覆盖更晚代次后风险解除，可再次交割
        core.approve(self.ledger, "wwn-A", core.OVERWRITE, "安全员乙")
        core.execute(self.ledger, self.peer, "wwn-A")
        self.assertEqual(media["risks"][-1]["state"], "resolved")
        self.assertEqual(media["qualifications"][-1]["state"], "available")
        self.assertEqual(media["sanitizations"][-1]["covers"], ["mount-a", "late-a"])
        core.dispatch(self.ledger, self.peer, "wwn-A", "site-08")
        self.assertEqual(media["handovers"][-1]["state"], "delivered")


class OfflineTest(ServiceCase):
    def test_notification_loss_is_not_failure(self):
        self.import_now()
        core.claim(self.ledger, "a1", "wwn-A", "资产员甲", "箱号与探头一致")
        core.approve(self.ledger, "wwn-A", core.OVERWRITE, "安全员乙")
        self.hold_action(core.OVERWRITE)
        core.execute(self.ledger, self.peer, "wwn-A")
        command = self.ledger["commands"]["cmd-0001"]
        self.assertEqual(command["state"], "waiting")
        # 设备服务掉线：保持待确认，不视为失败也不重发
        dead = PeerClient("http://127.0.0.1:9", timeout=1)
        events = core.confirm(self.ledger, dead)
        self.assertIn("peer-offline", self.kinds(events))
        self.assertEqual(command["state"], "waiting")
        self.assertEqual(len(self.ledger["commands"]), 1)
        # 设备服务恢复但演练资料重置：设备无记录，按原编号原请求重发
        self.tearDown()
        self.server = serve(FIXTURE, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        peer = PeerClient(f"http://127.0.0.1:{self.server.server_port}")
        events = core.confirm(self.ledger, peer)
        self.assertIn("resend", self.kinds(events))
        self.assertEqual(command["state"], "applied")
        self.assertEqual(len(self.ledger["commands"]), 1)
        self.assertEqual(self.ledger["media"]["wwn-A"]["qualifications"][-1]["state"],
                         "available")

    def test_submit_while_offline_then_confirm(self):
        self.import_now()
        core.claim(self.ledger, "a1", "wwn-A", "资产员甲", "箱号与探头一致")
        core.approve(self.ledger, "wwn-A", core.OVERWRITE, "安全员乙")

        class FlakySubmit(PeerClient):
            def submit(self, command_id, request):
                raise Offline("模拟提交时掉线")

        flaky = FlakySubmit(self.base)
        events = core.execute(self.ledger, flaky, "wwn-A")
        self.assertIn("command-unknown", self.kinds(events))
        command = self.ledger["commands"]["cmd-0001"]
        self.assertEqual(command["state"], "unknown")
        # 确认时设备无此命令，按原请求重发后成立
        core.confirm(self.ledger, self.peer)
        self.assertEqual(command["state"], "applied")
        self.assertEqual(len(self.ledger["commands"]), 1)


class EvidenceUnitTest(unittest.TestCase):
    def setUp(self):
        self.facts = json.loads(FIXTURE.read_text(encoding="utf-8"))["facts"]

    def test_adapter_success_is_not_media_sanitized(self):
        body = {"wwn": "wwn-A", "method": core.OVERWRITE, "stand": "stand-b",
                "connector": "usb", "coverage": "all"}
        ok, why = core.evidence_valid(self.facts, body)
        self.assertFalse(ok)
        self.assertIn("转接器", why)
        body["stand"], body["connector"] = "stand-a", "native"
        self.assertEqual(core.evidence_valid(self.facts, body), (True, ""))

    def test_protection_report(self):
        ok, why = core.protection_report(self.facts, "wwn-A")
        self.assertFalse(ok)
        self.assertIn("尚未失效", why)
        self.assertEqual(core.protection_report(self.facts, "wwn-C")[0], True)
        # 更正后出现未知加密代次，密钥销毁不再成立
        late = json.loads((ROOT / "data/changes/late-mount.json").read_text())
        facts = dict(self.facts, mounts=late)
        ok, why = core.protection_report(facts, "wwn-C")
        self.assertFalse(ok)
        self.assertIn("未全程加密", why)


class CliTest(ServiceCase):
    def test_cli_flow(self):
        from service.__main__ import main
        import io
        from contextlib import redirect_stdout

        state = str(Path(self.server.server_address[0] if False else "/tmp") / "cli-state.json")
        Path(state).unlink(missing_ok=True)

        def call(*argv):
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--state", state, "--peer", self.base, *argv])
            return code, json.loads(out.getvalue())

        code, result = call("import")
        self.assertEqual(code, 0)
        code, roster = call("roster")
        self.assertEqual(code, 0)
        self.assertEqual(len(roster["media"]), 3)
        code, _ = call("claim", "--row", "a1", "--wwn", "wwn-A",
                       "--by", "资产员甲", "--reason", "交接单与探头一致")
        self.assertEqual(code, 0)
        code, rejected = call("claim", "--row", "a3", "--wwn", "pack-19",
                              "--by", "资产员甲", "--reason", "拿主机顶替")
        self.assertEqual(code, 2)
        self.assertIn("主机资产号", rejected["rejected"])
        code, _ = call("approve", "--wwn", "wwn-A",
                       "--method", "sanitize-overwrite", "--by", "安全员乙")
        self.assertEqual(code, 0)
        code, _ = call("execute", "--wwn", "wwn-A")
        self.assertEqual(code, 0)
        code, _ = call("dispatch", "--wwn", "wwn-A", "--to", "site-07")
        self.assertEqual(code, 0)
        code, status = call("status", "--wwn", "wwn-A")
        self.assertEqual(code, 0)
        self.assertEqual(status["phase"], "已交割")
        self.assertEqual(status["custody"]["place"], "site-07")
        self.assertEqual(status["generations"][0]["covered_by"], ["cmd-0001"])
        code, handovers = call("handovers", "--wwn", "wwn-A")
        self.assertEqual(handovers["handovers"][0]["state"], "delivered")


if __name__ == "__main__":
    unittest.main()
