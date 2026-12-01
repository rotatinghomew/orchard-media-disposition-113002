"""退租介质处置的台账逻辑。

只依据已导入的来源事实和本地设备回执做判断。设备执行与业务许可分属
不同方：本模块不替设备侧决定，也不把通知未收到当成失败而在另一处
盲目重发。介质身份只认 WWN，序列号不可读、冲突或换线变化时收入隔离
清点，不用主机资产号顶替。
"""
from __future__ import annotations

import base64
import binascii
import json

from .peerclient import Offline

CATEGORIES = ["inventory", "mounts", "capabilities", "key-events", "security-rules", "investigation"]
ASSET_CLASS = "shipping"
FULL = "all"
CRYPTO = "sanitize-crypto"
OVERWRITE = "sanitize-overwrite"
DESTROY = "depot-destroy"
DISPATCH = "depot-dispatch"
SANITIZE_METHODS = (CRYPTO, OVERWRITE)
PENDING_STATES = ("waiting", "unknown")
FAILED_STATES = ("conflict", "canceled")


class Rejected(Exception):
    """业务规则拒绝本次操作。"""


# ---------- 台账工具 ----------

def log_event(ledger, kind, detail, wwn=None):
    entry = {"at": ledger["clock"], "kind": kind, "detail": detail}
    if wwn is not None:
        entry["wwn"] = wwn
    ledger["journal"].append(entry)
    return entry


def new_media(wwn):
    return {
        "wwn": wwn, "rows": [], "serials": {}, "machines": [], "crates": [],
        "serial_conflict": False, "serial_changed": False,
        "claims": [], "approvals": [], "commands": [], "sanitizations": [],
        "qualifications": [], "handovers": [], "holds": [], "risks": [],
    }


def media_of(ledger, wwn):
    media = ledger["media"].get(wwn)
    if media is None:
        raise Rejected(f"台账中没有介质 {wwn}，先导入交接记录")
    return media


def generations(facts, wwn):
    """介质代次：该介质已知的装卸区间，按装入先后排列。"""
    mounts = [m for m in facts.get("mounts", []) if m.get("wwn") == wwn]
    return sorted(mounts, key=lambda m: (m.get("mounted_at") or 0, m.get("observation") or ""))


def active_hold(facts, wwn):
    records = [r for r in facts.get("investigation", []) if r.get("wwn") == wwn]
    if not records:
        return None
    latest = max(records, key=lambda r: r.get("at") or 0)
    return latest if latest.get("state") == "hold" else None


def pending_commands(ledger, wwn):
    return [c for c in ledger["commands"].values()
            if c["wwn"] == wwn and c["state"] in PENDING_STATES]


def decode_body(body):
    try:
        return base64.b64decode(body or "", validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def encode_body(payload):
    if isinstance(payload, (dict, list)):
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    else:
        raw = str(payload).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


# ---------- 导入 ----------

def import_facts(ledger, facts, peer=None):
    """导入一批来源事实。退租接入和证据更正走同一套入口。"""
    events = []
    ledger["facts"] = facts
    times = [
        value
        for records in facts.values() if isinstance(records, list)
        for record in records if isinstance(record, dict)
        for key in ("observed_at", "mounted_at", "removed_at", "at")
        if isinstance((value := record.get(key)), int)
    ]
    if times:
        ledger["clock"] = max(ledger["clock"], max(times))

    serial_owners = {}
    for row in facts.get("inventory", []):
        wwn = row.get("wwn")
        serial = row.get("serial")
        if wwn:
            media = ledger["media"].setdefault(wwn, new_media(wwn))
            _merge_row(media, row, serial)
            if serial:
                serial_owners.setdefault(serial, set()).add(wwn)
            if len(media["serials"]) > 1 and not media["serial_changed"]:
                media["serial_changed"] = True
                events.append(log_event(
                    ledger, "serial-changed",
                    f"换线后读到的序列号变为 {sorted(media['serials'])}，介质身份仍按 WWN", wwn))
        else:
            item = ledger["items"].setdefault(row["row"], {
                "row": row["row"], "state": "quarantined", "notes": []})
            item.update({"crate": row.get("crate"), "machine": row.get("machine"),
                         "serial": serial, "wwn": None})
            note = "盘序列号与 WWN 不可读，收入隔离清点；不以主机资产号顶替介质身份"
            if note not in item["notes"]:
                item["notes"].append(note)
                events.append(log_event(
                    ledger, "quarantine", f"清点行 {row['row']}（{row.get('crate')}）：{note}"))

    for serial, owners in sorted(serial_owners.items()):
        if len(owners) > 1:
            for wwn in sorted(owners):
                media = ledger["media"][wwn]
                if not media["serial_conflict"]:
                    media["serial_conflict"] = True
                    events.append(log_event(
                        ledger, "serial-conflict",
                        f"序列号 {serial} 同时出现在 {sorted(owners)}，证据只按 WWN 归集", wwn))

    for row in facts.get("inventory", []):
        # 更正后补上了 WWN 的隔离件解除隔离
        item = ledger["items"].get(row["row"])
        if item and row.get("wwn") and item["state"] == "quarantined":
            item["state"] = "resolved"
            item["wwn"] = row["wwn"]
            events.append(log_event(
                ledger, "quarantine-resolved",
                f"清点行 {row['row']} 更正后确认身份 {row['wwn']}，解除隔离", row["wwn"]))

    if peer is not None:
        events += sync_custody(ledger, peer)
    events += enforce_holds(ledger, peer)
    events += check_corrections(ledger, peer)
    return events


def _merge_row(media, row, serial):
    if row["row"] not in media["rows"]:
        media["rows"].append(row["row"])
    for key, field in (("machine", "machines"), ("crate", "crates")):
        value = row.get(key)
        if value and value not in media[field]:
            media[field].append(value)
    if serial:
        rows = media["serials"].setdefault(serial, [])
        if row["row"] not in rows:
            rows.append(row["row"])


def sync_custody(ledger, peer):
    """从设备侧刷新 custody-<WWN> 资源，得到当前保管地点。"""
    events = []
    for wwn in sorted(ledger["media"]):
        try:
            status, resource = peer.resource(f"custody-{wwn}")
        except Offline:
            events.append(log_event(
                ledger, "peer-offline", "设备服务不可达，保管地点沿用台账缓存", wwn))
            continue
        if status == 200:
            ledger["custody"][wwn] = {
                "place": decode_body(resource.get("body")), "revision": resource["revision"]}
        elif status == 410:
            ledger["custody"][wwn] = {
                "place": None, "revision": resource["revision"], "deleted": True}
        elif status == 404:
            ledger["custody"].setdefault(wwn, {"place": None, "revision": 0})
    return events


# ---------- 保全 ----------

def enforce_holds(ledger, peer):
    """保全生效：禁止新清理，拦下仍可停止的排队动作，已执行的如实保留。"""
    events = []
    for wwn, media in sorted(ledger["media"].items()):
        hold = active_hold(ledger["facts"], wwn)
        if hold:
            if not any(h.get("id") == hold.get("id") and h.get("state") == "hold"
                       for h in media["holds"]):
                media["holds"].append(
                    {"id": hold.get("id"), "state": "hold", "at": hold.get("at")})
                events.append(log_event(
                    ledger, "hold", f"介质进入调查保全（{hold.get('id')}），禁止新清理与交割", wwn))
            for command in pending_commands(ledger, wwn):
                events += stop_command(ledger, peer, command, f"保全 {hold.get('id')}")
        elif media["holds"] and media["holds"][-1]["state"] == "hold":
            records = [r for r in ledger["facts"].get("investigation", [])
                       if r.get("wwn") == wwn]
            latest = max(records, key=lambda r: r.get("at") or 0)
            media["holds"].append(
                {"id": latest.get("id"), "state": "released", "at": latest.get("at")})
            events.append(log_event(
                ledger, "hold-released", f"保全解除（{latest.get('id')}），已发生的清理不受影响", wwn))
    return events


def stop_command(ledger, peer, command, reason):
    """拦下一条排队命令；拦不下就如实记录证据和剩余处置。"""
    wwn = command["wwn"]
    if peer is None:
        command["stop"] = "pending"
        return [log_event(ledger, "stop-pending",
                          f"{command['id']} 需与维修台确认后才能拦下（{reason}）", wwn)]
    try:
        status, receipt = peer.receipt(command["id"])
    except Offline:
        command["stop"] = "pending"
        return [log_event(ledger, "stop-pending",
                          f"{command['id']} 设备服务不可达，拦下待确认（{reason}）", wwn)]
    if status == 404:
        command["state"] = "canceled"
        _command_failed(ledger, command)
        return [log_event(ledger, "stopped",
                          f"{command['id']} 未送达设备，已作废（{reason}）", wwn)]
    events = adopt_receipt(ledger, command, status, receipt)
    if command["state"] == "waiting":
        try:
            status, receipt = peer.cancel(command["id"])
        except Offline:
            command["stop"] = "pending"
            return events + [log_event(ledger, "stop-pending",
                                       f"{command['id']} 设备服务不可达，拦下待确认（{reason}）", wwn)]
        if status == 200:
            events += adopt_receipt(ledger, command, status, receipt)
        if command["state"] == "canceled":
            events.append(log_event(
                ledger, "stopped", f"{command['id']} 在检查台仍可停止时已拦下（{reason}）", wwn))
    if command["state"] == "applied":
        events.append(log_event(
            ledger, "non-abortable",
            f"{command['id']} 已执行不可中止：证据与回执如实保留，剩余处置按保全要求继续", wwn))
    return events


# ---------- 更正 ----------

def check_corrections(ledger, peer):
    """装卸记录更正：发现清理后又接触生产数据的介质，停复用、保隔离、留追索。"""
    events = []
    for wwn, media in sorted(ledger["media"].items()):
        mounts = generations(ledger["facts"], wwn)
        for sanitization in media["sanitizations"]:
            late = [m for m in mounts
                    if m.get("removed_at") is None or m["removed_at"] > sanitization["at"]]
            if not late:
                continue
            risk_id = f"post-sanitize-{sanitization['command']}"
            if any(r.get("id") == risk_id for r in media["risks"]):
                continue
            names = [m["observation"] for m in late]
            media["risks"].append({
                "id": risk_id, "kind": "post-sanitize-contact", "state": "open",
                "at": ledger["clock"],
                "detail": f"清理（{sanitization['command']}）后又接触生产数据：{names}"})
            events.append(log_event(
                ledger, "risk",
                f"装卸记录更正：{names} 晚于清理 {sanitization['command']}，介质保持隔离", wwn))
            events += stop_promised_handovers(ledger, peer, media, risk_id)
            events += invalidate_qualifications(ledger, media, risk_id)
    return events


def stop_promised_handovers(ledger, peer, media, risk_id):
    """已经承诺但未交付的复用必须停住；已发出的留下精确追索。"""
    events = []
    for handover in media["handovers"]:
        if handover["kind"] != "reuse":
            continue
        if handover["state"] == "promised":
            command = ledger["commands"][handover["command"]]
            events += stop_command(ledger, peer, command, f"风险 {risk_id}")
            if command["state"] in FAILED_STATES:
                events.append(log_event(
                    ledger, "handover-stopped",
                    f"承诺未交付的交割 {handover['command']} 已停住", media["wwn"]))
        elif handover["state"] == "delivered":
            events.append(log_event(
                ledger, "trace",
                f"交割 {handover['command']} 已交付 {handover.get('to')}，"
                f"回执代次 {handover.get('revision')}，凭此精确追索", media["wwn"]))
    return events


def invalidate_qualifications(ledger, media, risk_id):
    events = []
    for qual in media["qualifications"]:
        if qual["state"] in ("available", "committed"):
            qual["state"] = "invalidated"
            qual["invalidated_by"] = risk_id
            events.append(log_event(
                ledger, "qualification-invalidated",
                f"放行资格 {qual['id']} 失效（{risk_id}）", media["wwn"]))
        elif qual["state"] == "consumed":
            events.append(log_event(
                ledger, "trace",
                f"放行资格 {qual['id']} 已消费，按交割记录追索", media["wwn"]))
    return events


# ---------- 认领 ----------

def claim(ledger, row_id, wwn, by, reason):
    """资产员认领设备，说明证据为什么归到这块介质。身份只认 WWN。"""
    row = next((r for r in ledger["facts"].get("inventory", []) if r.get("row") == row_id), None)
    if row is None:
        raise Rejected(f"交接记录中没有清点行 {row_id}")
    if not row.get("wwn"):
        raise Rejected(f"清点行 {row_id} 的盘序列号与 WWN 不可读，介质身份未确认，"
                       "已收入隔离清点；不能用主机资产号顶替")
    if row["wwn"] != wwn:
        raise Rejected(f"清点行 {row_id} 读到的 WWN 是 {row['wwn']}，与认领的 {wwn} 不符")
    media = media_of(ledger, wwn)
    entry = {"row": row_id, "by": by, "reason": reason, "at": ledger["clock"]}
    if entry not in media["claims"]:
        media["claims"].append(entry)
    events = [log_event(ledger, "claim", f"{by} 凭 {row_id} 认领，理由：{reason}", wwn)]
    if media["serial_conflict"]:
        events.append(log_event(
            ledger, "claim-warning", "序列号冲突未决，证据只按 WWN 归集", wwn))
    return events


# ---------- 核准 ----------

def protection_report(facts, wwn):
    """密钥销毁能否作为清理证据：自始受密钥保护、无未保护区、旧密钥全部失效。"""
    mounts = [m for m in facts.get("mounts", []) if m.get("wwn") == wwn]
    if not mounts:
        return False, "没有装卸记录，无法证明业务数据全程受密钥保护"
    for mount in mounts:
        if mount.get("encryption") != "all-from-first-use":
            return False, f"{mount['observation']} 未全程加密（{mount.get('encryption')}）"
        if mount.get("unprotected_regions"):
            return False, f"{mount['observation']} 存在未保护区 {mount['unprotected_regions']}"
    keys = [k for k in facts.get("key-events", []) if k.get("wwn") == wwn]
    if not keys:
        return False, "没有密钥记录，无法证明旧密钥已全部失效"
    live = [k["key"] for k in keys if k.get("state") != "invalidated"]
    if live:
        return False, f"密钥 {live} 尚未失效"
    return True, "业务数据自始受密钥保护、无未保护区、旧密钥已全部失效"


def capability_rows(facts, stand, wwn, action):
    return [c for c in facts.get("capabilities", [])
            if c.get("stand") == stand and c.get("wwn") == wwn and action in c.get("actions", [])]


def full_capability(facts, stand, wwn, action, required=FULL):
    """实际介质与连接方式下覆盖完整范围的能力，优先原生接口。"""
    rows = capability_rows(facts, stand, wwn, action)
    full = [c for c in rows if required in c.get("coverage", [])]
    full.sort(key=lambda c: 0 if c.get("connector") == "native" else 1)
    return full, rows


def _used_approvals(ledger, wwn):
    used = set()
    for command in ledger["commands"].values():
        if (command["wwn"] == wwn and command.get("approval")
                and command["state"] not in FAILED_STATES):
            used.add(command["approval"])
    return used


def approve(ledger, wwn, method, officer):
    """当班安全人员按资产方保护等级和设备现有能力核准清理方式。"""
    facts = ledger["facts"]
    media = media_of(ledger, wwn)
    if not media["claims"]:
        raise Rejected("介质尚未认领，先由资产员认领并说明证据归属")
    hold = active_hold(facts, wwn)
    if hold:
        raise Rejected(f"介质处于调查保全（{hold.get('id')}），禁止新清理")
    used = _used_approvals(ledger, wwn)
    if any(f"approval-{i}" not in used for i in range(len(media["approvals"]))):
        raise Rejected("已有待执行的核准，先执行或确认")
    rules = [r for r in facts.get("security-rules", []) if r.get("asset_class") == ASSET_CLASS]
    required = rules[0]["evidence_coverage"] if rules else FULL
    allowed = rules[0]["disposition"] if rules else ["destroy"]
    custody = ledger.get("custody", {}).get(wwn) or {}
    place = custody.get("place")

    if method in SANITIZE_METHODS:
        if "reuse" not in allowed:
            raise Rejected("资产方保护等级不允许复用")
        if any(q["state"] in ("available", "committed") for q in media["qualifications"]):
            raise Rejected("已有覆盖当前代次的放行资格，无需重复清理")
        if not place:
            raise Rejected("保管地点未知，无法核对台架能力")
        full, rows = full_capability(facts, place, wwn, method, required)
        if not full:
            detail = f"台架 {place} 没有覆盖 {required} 范围的 {method} 能力"
            if rows:
                detail += f"（现有连接只覆盖 {rows[0].get('coverage')}）"
            raise Rejected(detail + "；转接器反馈成功不等于介质完成清理，应转入受控销毁")
        if method == CRYPTO:
            ok, why = protection_report(facts, wwn)
            if not ok:
                raise Rejected(f"密钥销毁不能作为清理证据：{why}")
        approval = {"method": method, "stand": place, "connector": full[0]["connector"],
                    "coverage": required, "disposition": "reuse",
                    "by": officer, "at": ledger["clock"]}
    elif method == "destroy":
        if "destroy" not in allowed:
            raise Rejected("资产方保护等级不允许销毁处置")
        approval = {"method": DESTROY, "stand": place, "connector": None,
                    "coverage": None, "disposition": "destroy",
                    "by": officer, "at": ledger["clock"]}
    else:
        raise Rejected(f"未知清理方式 {method}")
    media["approvals"].append(approval)
    return [log_event(ledger, "approve",
                      f"{officer} 核准 {approval['method']}（{place}，{approval['disposition']}）", wwn)]


# ---------- 执行与确认 ----------

def prepare_command(ledger, wwn, purpose, action, resource, revision, body,
                    approval=None, extra=None):
    ledger["seq"] += 1
    command = {
        "id": f"cmd-{ledger['seq']:04d}", "wwn": wwn, "purpose": purpose,
        "request": {"action": action, "resource": resource,
                    "expected_revision": revision, "body": encode_body(body)},
        "state": "unknown", "submitted_at": ledger["clock"],
    }
    if approval:
        command["approval"] = approval
    if extra:
        command.update(extra)
    ledger["commands"][command["id"]] = command
    media_of(ledger, wwn)["commands"].append(command["id"])
    return command


def send_command(ledger, peer, command):
    """提交命令。通知未收到时保持待确认，不另发新命令。"""
    try:
        status, receipt = peer.submit(command["id"], command["request"])
    except Offline:
        command["state"] = "unknown"
        return [log_event(ledger, "command-unknown",
                          f"{command['id']} 通知未收到，按待确认处理，不另发新命令", command["wwn"])]
    return adopt_receipt(ledger, command, status, receipt)


def adopt_receipt(ledger, command, status, receipt):
    events = []
    if status == 409:
        events.append(log_event(
            ledger, "command-clash",
            f"{command['id']} 编号被另一请求占用，取设备回执核对，不擅自改动", command["wwn"]))
        return events
    if not isinstance(receipt, dict) or "state" not in receipt:
        return events
    command["receipt"] = receipt
    command["state"] = receipt["state"]
    if receipt["state"] == "applied":
        events += finalize(ledger, command, receipt)
    elif receipt["state"] in FAILED_STATES:
        _command_failed(ledger, command)
        if receipt["state"] == "conflict":
            events.append(log_event(
                ledger, "command-conflict",
                f"{command['id']} 代次冲突，核对设备记录后重新执行", command["wwn"]))
    return events


def _command_failed(ledger, command):
    """命令未生效：交割承诺撤回，放行资格退回可用。"""
    if command["purpose"] != "dispatch":
        return
    media = media_of(ledger, command["wwn"])
    handover = next((h for h in media["handovers"] if h["command"] == command["id"]), None)
    if handover and handover["state"] == "promised":
        handover["state"] = "stopped"
        qual = next((q for q in media["qualifications"]
                     if q["id"] == handover.get("qualification")), None)
        if qual and qual["state"] == "committed":
            qual["state"] = "available"


def execute(ledger, peer, wwn):
    """执行最近一条核准。同一介质有待确认命令时不重复提交。"""
    facts = ledger["facts"]
    media = media_of(ledger, wwn)
    hold = active_hold(facts, wwn)
    if hold:
        raise Rejected(f"介质处于调查保全（{hold.get('id')}），禁止新清理")
    pending = pending_commands(ledger, wwn)
    if pending:
        ids = [c["id"] for c in pending]
        raise Rejected(f"介质有待确认命令 {ids}，先与维修台确认，不在另一处盲目重发")
    used = _used_approvals(ledger, wwn)
    marker = approval = None
    for index, candidate in enumerate(media["approvals"]):
        if f"approval-{index}" not in used:
            marker, approval = f"approval-{index}", candidate
            break
    if approval is None:
        raise Rejected("没有待执行的核准，先由当班安全人员核准")

    mounts = generations(facts, wwn)
    if approval["disposition"] == "reuse" and any(m.get("removed_at") is None for m in mounts):
        raise Rejected("介质仍在装用，不能清理")

    try:
        cstatus, cresource = peer.resource(f"custody-{wwn}")
    except Offline:
        raise Rejected("设备服务不可达，本次执行未提交，稍后再确认") from None
    if cstatus == 200:
        place = decode_body(cresource.get("body"))
        ledger["custody"][wwn] = {"place": place, "revision": cresource["revision"]}
    else:
        place = None

    if approval["disposition"] == "reuse":
        if place != approval["stand"]:
            raise Rejected(f"保管地点已变为 {place}，与核准的 {approval['stand']} 不符，需重新核准")
        try:
            rstatus, resource = peer.resource(f"sanitize-{wwn}")
        except Offline:
            raise Rejected("设备服务不可达，本次执行未提交，稍后再确认") from None
        revision = resource["revision"] if rstatus in (200, 410) else 0
        covers = [m["observation"] for m in mounts
                  if m.get("removed_at") is not None and m["removed_at"] <= ledger["clock"]]
        evidence = {"kind": "sanitize-evidence", "wwn": wwn, "method": approval["method"],
                    "stand": approval["stand"], "connector": approval["connector"],
                    "coverage": approval["coverage"], "approved_by": approval["by"],
                    "at": ledger["clock"], "covers": covers}
        command = prepare_command(ledger, wwn, "sanitize", approval["method"],
                                  f"sanitize-{wwn}", revision, evidence, approval=marker)
    else:
        revision = cresource["revision"] if cstatus in (200, 410) else 0
        command = prepare_command(ledger, wwn, "destroy", DESTROY,
                                  f"custody-{wwn}", revision, "destroyed", approval=marker)
        media["handovers"].append({"kind": "destroy", "command": command["id"],
                                   "state": "promised", "at": ledger["clock"]})
    events = [log_event(ledger, "submit",
                        f"{command['id']} 提交 {command['request']['action']}"
                        f"（{command['request']['resource']}，期望代次 "
                        f"{command['request']['expected_revision']}）", wwn)]
    return events + send_command(ledger, peer, command)


def confirm(ledger, peer):
    """核对所有待确认命令。设备无记录时按原编号原请求重发，其余只核对。"""
    events = []
    for command in list(ledger["commands"].values()):
        if command["state"] not in PENDING_STATES:
            continue
        try:
            status, receipt = peer.receipt(command["id"])
        except Offline:
            events.append(log_event(
                ledger, "peer-offline",
                f"{command['id']} 仍待确认：设备服务不可达，不视为失败也不重发", command["wwn"]))
            continue
        if status == 404:
            events.append(log_event(
                ledger, "resend",
                f"{command['id']} 设备无记录，按原编号原请求重发", command["wwn"]))
            events += send_command(ledger, peer, command)
        else:
            events += adopt_receipt(ledger, command, status, receipt)
    events += enforce_holds(ledger, peer)
    return events


def evidence_valid(facts, body):
    """执行证据核对：方式、介质、连接方式与完整范围都要对得上。"""
    rows = [c for c in facts.get("capabilities", [])
            if c.get("stand") == body.get("stand") and c.get("wwn") == body.get("wwn")
            and c.get("connector") == body.get("connector")
            and body.get("method") in c.get("actions", [])]
    if not any(FULL in c.get("coverage", []) for c in rows):
        return False, ("执行证据与台架能力不符：该介质在此连接方式下不覆盖完整范围，"
                       "转接器反馈成功不等于介质完成清理")
    if body.get("method") == CRYPTO:
        ok, why = protection_report(facts, body.get("wwn"))
        if not ok:
            return False, f"密钥销毁证据不成立：{why}"
    return True, ""


def finalize(ledger, command, receipt):
    """命令已执行：按用途落证据、放行资格或交割。"""
    if command.get("finalized"):
        return []
    command["finalized"] = True
    command["revision"] = receipt.get("revision")
    wwn = command["wwn"]
    media = media_of(ledger, wwn)
    purpose = command["purpose"]

    if purpose == "sanitize":
        body = json.loads(base64.b64decode(command["request"]["body"]).decode("utf-8"))
        sanitization = {"command": command["id"], "method": body["method"],
                        "stand": body["stand"], "connector": body["connector"],
                        "coverage": body["coverage"], "at": body["at"],
                        "revision": receipt.get("revision"), "covers": body["covers"]}
        media["sanitizations"].append(sanitization)
        ok, why = evidence_valid(ledger["facts"], body)
        if not ok:
            media["risks"].append({"id": f"evidence-{command['id']}",
                                   "kind": "evidence-mismatch", "state": "open",
                                   "at": ledger["clock"], "detail": why})
            return [log_event(ledger, "risk", why, wwn)]
        qual = {"id": f"qual-{len(media['qualifications']) + 1}", "state": "available",
                "command": command["id"], "covers": body["covers"], "at": body["at"],
                "revision": receipt.get("revision"), "method": body["method"]}
        media["qualifications"].append(qual)
        events = [log_event(
            ledger, "sanitized",
            f"清理证据成立（{body['method']}，{body['connector']}，覆盖 {body['coverage']}，"
            f"代次 {body['covers']}），放行资格 {qual['id']}", wwn)]
        # 重新清理覆盖更晚代次后，旧的清理后接触风险解除
        for risk in media["risks"]:
            if risk["kind"] == "post-sanitize-contact" and risk["state"] == "open":
                late = [m for m in generations(ledger["facts"], wwn)
                        if m.get("removed_at") is None or m["removed_at"] > body["at"]]
                if not late:
                    risk["state"] = "resolved"
                    risk["resolved_by"] = command["id"]
                    events.append(log_event(
                        ledger, "risk-resolved",
                        f"新清理 {command['id']} 覆盖全部代次，{risk['id']} 解除", wwn))
        return events

    if purpose == "destroy":
        handover = next((h for h in media["handovers"] if h["command"] == command["id"]), None)
        if handover:
            handover["state"] = "delivered"
            handover["revision"] = receipt.get("revision")
        for qual in media["qualifications"]:
            if qual["state"] in ("available", "committed"):
                qual["state"] = "void"
        ledger["custody"][wwn] = {"place": "destroyed", "revision": receipt.get("revision")}
        return [log_event(ledger, "destroyed",
                          f"受控销毁已执行（回执代次 {receipt.get('revision')}）", wwn)]

    if purpose == "dispatch":
        handover = next((h for h in media["handovers"] if h["command"] == command["id"]), None)
        if handover:
            handover["state"] = "delivered"
            handover["revision"] = receipt.get("revision")
            qual = next((q for q in media["qualifications"]
                         if q["id"] == handover.get("qualification")), None)
            if qual:
                qual["state"] = "consumed"
            ledger["custody"][wwn] = {"place": handover["to"],
                                      "revision": receipt.get("revision")}
            return [log_event(
                ledger, "delivered",
                f"复用交割完成，放行资格 {handover.get('qualification')} 已消费，"
                f"介质发往 {handover['to']}（回执代次 {receipt.get('revision')}）", wwn)]
    return []


# ---------- 复用交割 ----------

def dispatch(ledger, peer, wwn, destination):
    """复用交割：实际消费对应介质的放行资格，有未解决风险就保持隔离。"""
    facts = ledger["facts"]
    media = media_of(ledger, wwn)
    if active_hold(facts, wwn):
        raise Rejected("介质处于调查保全，禁止交割")
    open_risks = [r for r in media["risks"] if r["state"] == "open"]
    if open_risks:
        raise Rejected(f"存在未解决风险（{[r['id'] for r in open_risks]}），介质保持隔离")
    if pending_commands(ledger, wwn):
        raise Rejected("介质有待确认命令，先与维修台确认")
    qual = next((q for q in media["qualifications"] if q["state"] == "available"), None)
    if qual is None:
        raise Rejected("没有可用的放行资格")
    late = [m for m in generations(facts, wwn) if (m.get("removed_at") or 0) > qual["at"]]
    if late:
        raise Rejected("清理证据未覆盖当前介质代次，不能交割")
    try:
        cstatus, cresource = peer.resource(f"custody-{wwn}")
    except Offline:
        raise Rejected("设备服务不可达，本次交割未提交，稍后再确认") from None
    revision = cresource["revision"] if cstatus in (200, 410) else 0
    command = prepare_command(ledger, wwn, "dispatch", DISPATCH,
                              f"custody-{wwn}", revision, destination,
                              extra={"to": destination})
    media["handovers"].append({"kind": "reuse", "command": command["id"], "to": destination,
                               "state": "promised", "qualification": qual["id"],
                               "at": ledger["clock"]})
    qual["state"] = "committed"
    events = [log_event(ledger, "dispatch-submit",
                        f"{command['id']} 承诺交割到 {destination}，放行资格 {qual['id']} 已锁定", wwn)]
    return events + send_command(ledger, peer, command)


# ---------- 查询 ----------

def phase(ledger, wwn):
    media = ledger["media"].get(wwn)
    if media is None:
        return "未知"
    if active_hold(ledger["facts"], wwn):
        return "保全中"
    handovers = media["handovers"]
    if any(h["kind"] == "destroy" and h["state"] == "delivered" for h in handovers):
        return "已销毁"
    if any(r["state"] == "open" for r in media["risks"]):
        return "隔离（风险未决）"
    if any(h["kind"] == "reuse" and h["state"] == "delivered" for h in handovers):
        return "已交割"
    if any(q["state"] == "committed" for q in media["qualifications"]):
        return "交割待确认"
    if any(q["state"] == "available" for q in media["qualifications"]):
        return "可交割"
    if pending_commands(ledger, wwn):
        return "处理中（待确认）"
    if media["sanitizations"]:
        return "已清理待核准"
    if media["claims"]:
        return "已认领待清理"
    return "未认领"


def roster_view(ledger):
    return {
        "clock": ledger["clock"],
        "media": [{
            "wwn": wwn, "phase": phase(ledger, wwn),
            "custody": (ledger.get("custody", {}).get(wwn) or {}).get("place"),
            "serials": sorted(media["serials"]),
            "serial_conflict": media["serial_conflict"],
            "rows": media["rows"], "crates": media["crates"],
        } for wwn, media in sorted(ledger["media"].items())],
        "quarantined": [item for item in
                        sorted(ledger["items"].values(), key=lambda i: i["row"])
                        if item["state"] == "quarantined"],
    }


def media_view(ledger, wwn):
    media = media_of(ledger, wwn)
    facts = ledger["facts"]
    sanitizations = media["sanitizations"]
    gens = []
    for mount in generations(facts, wwn):
        covered_by = [s["command"] for s in sanitizations
                      if mount.get("removed_at") is not None
                      and mount["removed_at"] <= s["at"]]
        gens.append({"observation": mount["observation"], "machine": mount.get("machine"),
                     "mounted_at": mount.get("mounted_at"), "removed_at": mount.get("removed_at"),
                     "encryption": mount.get("encryption"), "covered_by": covered_by})
    hold = active_hold(facts, wwn)
    return {
        "wwn": wwn, "phase": phase(ledger, wwn),
        "custody": ledger.get("custody", {}).get(wwn),
        "serials": media["serials"],
        "serial_conflict": media["serial_conflict"],
        "serial_changed": media["serial_changed"],
        "rows": media["rows"], "crates": media["crates"], "machines": media["machines"],
        "claims": media["claims"], "approvals": media["approvals"],
        "generations": gens, "sanitizations": sanitizations,
        "qualifications": media["qualifications"], "handovers": media["handovers"],
        "hold": hold, "holds": media["holds"], "risks": media["risks"],
        "commands": [{"id": c["id"], "purpose": c["purpose"], "state": c["state"],
                      "revision": c.get("revision")}
                     for c in ledger["commands"].values() if c["wwn"] == wwn],
    }


def confirmation_view(ledger):
    """保全负责人视角：待确认与已经完成分开。"""
    pending, done = [], []
    for command in sorted(ledger["commands"].values(), key=lambda c: c["id"]):
        row = {"command": command["id"], "wwn": command["wwn"],
               "purpose": command["purpose"], "state": command["state"],
               "submitted_at": command["submitted_at"]}
        if command.get("stop"):
            row["stop"] = command["stop"]
        if command["state"] in PENDING_STATES:
            pending.append(row)
        else:
            row["revision"] = command.get("revision")
            done.append(row)
    return {"待确认": pending, "已完成": done}


def quarantine_view(ledger):
    return {
        "unconfirmed": [item for item in
                        sorted(ledger["items"].values(), key=lambda i: i["row"])
                        if item["state"] == "quarantined"],
        "risk_held": [{"wwn": media["wwn"],
                       "risks": [r for r in media["risks"] if r["state"] == "open"]}
                      for media in sorted(ledger["media"].values(), key=lambda m: m["wwn"])
                      if any(r["state"] == "open" for r in media["risks"])],
    }


def handovers_view(ledger, wwn=None):
    """每次交割真正发生了什么：承诺、交付、被停住，连同回执与覆盖代次。"""
    rows = []
    for media in sorted(ledger["media"].values(), key=lambda m: m["wwn"]):
        if wwn and media["wwn"] != wwn:
            continue
        quals = {q["id"]: q for q in media["qualifications"]}
        for handover in media["handovers"]:
            command = ledger["commands"].get(handover["command"], {})
            qual = quals.get(handover.get("qualification"))
            rows.append({"wwn": media["wwn"], **handover,
                         "command_state": command.get("state"),
                         "receipt_revision": command.get("revision"),
                         "covers": qual["covers"] if qual else None})
    return rows
