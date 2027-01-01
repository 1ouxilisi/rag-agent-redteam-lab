"""Dengbao 2.0 Level 3 (GB/T 22239-2019) product-side compliance mapping template.

The module keeps a mapping between 等保 2.0 第三级 technical clauses and the rag-guard
controls that can support (or partially support) them, and builds an evidence-backed
self-assessment report from a real ``GuardPolicy`` plus an optional audit log
(hash-chain verification included) and operator-filled evidence fields.

It is deliberately honest about scope: it only maps the clauses rag-guard touches,
marks shared responsibilities as ``partial`` with explicit gaps, marks out-of-scope
organizational controls as ``manual``, and never presents the output as a third-party
assessment conclusion.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from . import __version__
from .audit import AuditLogError, read_audit_events, verify_audit_chain
from .policy import GuardPolicy

COMPLIANCE_TEMPLATE_VERSION = "1.0"
SUPPORTED_PROFILES = ("dengbao2-l3",)

DENGBAO_LEVEL3_PROFILE: dict[str, Any] = {
    "id": "dengbao2-l3",
    "name": "网络安全等级保护 2.0 第三级 产品侧映射模板",
    "standard": "GB/T 22239-2019",
    "level": 3,
    "template_version": COMPLIANCE_TEMPLATE_VERSION,
}

COMPLIANCE_DISCLAIMER = (
    "本报告由 rag-guard 依据当前策略、审计日志与内置映射模板自动生成，仅反映 rag-guard "
    "产品侧可支撑的控制项与可复核证据，不等同于等级保护测评机构出具的测评结论，也不覆盖"
    "物理环境、通信网络、安全管理制度等其余控制项以及 rag-guard 之外的组件；部署方仍需按"
    "完整等保三级要求完成其余控制项建设与测评。"
)

EVIDENCE_TEMPLATE: dict[str, str] = {
    "system_name": "",
    "system_owner": "",
    "record_filing_no": "",
    "network_zone": "",
    "deployment_env": "",
    "contact": "",
    "notes": "",
}

EVIDENCE_LABELS: dict[str, str] = {
    "system_name": "系统名称",
    "system_owner": "运营使用单位/责任部门",
    "record_filing_no": "等保备案证明编号",
    "network_zone": "部署区域/网络区域",
    "deployment_env": "部署环境（云/机房/容器等）",
    "contact": "联系人",
    "notes": "补充说明",
}

STATUS_LABELS: dict[str, str] = {
    "satisfied": "已满足",
    "partial": "部分满足",
    "not_satisfied": "未满足",
    "unverified": "未验证",
    "manual": "人工确认",
}

STATUS_DESCRIPTIONS: dict[str, str] = {
    "satisfied": "产品侧自动证据完整覆盖该条款",
    "partial": "产品侧已提供支撑，但仍有共享责任或部署方动作需补齐",
    "not_satisfied": "产品配置不足、证据校验失败或未配置必要模式",
    "unverified": "缺少可核验证据（如未提供审计日志）",
    "manual": "不在 rag-guard 自动化证据范围，需部署方/测评方人工核验",
}

FAIL_ON_GAP_STATUSES = ("not_satisfied", "unverified")

_DETECTION_EVENTS = frozenset(
    {
        "ingest_blocked",
        "ingest_request_too_large",
        "ingest_not_inspected",
        "ingest_encoding_rejected",
        "tool_output_blocked",
        "tool_output_injection_detected",
        "tool_manifest_blocked",
        "tool_manifest_injection_detected",
        "tool_manifest_changed",
        "response_not_inspected",
        "websocket_message_not_inspected",
    }
)
_DENY_DECISIONS = frozenset({"deny", "blocked", "block"})


@dataclass(frozen=True)
class ComplianceControl:
    """One 等保 2.0 第三级 clause and how rag-guard relates to it."""

    control_id: str
    category: str
    title: str
    clause: str
    requirement: str
    scope: str  # "shared" | "external"
    features: tuple[str, ...]
    operator_actions: tuple[str, ...]
    auto_check: str | None = None


# Requirements are short paraphrases of GB/T 22239-2019 第三级 clauses.
COMPLIANCE_CONTROLS: tuple[ComplianceControl, ...] = (
    ComplianceControl(
        control_id="8.1.3.3",
        category="安全区域边界",
        title="入侵防范",
        clause="a)、b)",
        requirement="在关键网络节点检测、防止或限制从外部和内部发起的网络攻击行为",
        scope="shared",
        features=("ingest_scanner", "input_scan", "tool_policy", "tool_result_scan", "tool_manifest_scan", "dlp"),
        operator_actions=("在应用入口前置 WAF/IPS/防火墙，并让 rag-guard 审计接入 SIEM 或日志平台",),
        auto_check="intrusion_detection",
    ),
    ComplianceControl(
        control_id="8.1.3.3",
        category="安全区域边界",
        title="入侵防范",
        clause="d)",
        requirement="检测到攻击行为时记录攻击源、类型、目标、时间，严重入侵事件提供报警",
        scope="shared",
        features=("audit", "audit_export"),
        operator_actions=("将 rag-guard audit export / verify 接入日志平台或 SIEM，并对阻断/拒绝事件配置告警",),
        auto_check="incident_trail",
    ),
    ComplianceControl(
        control_id="8.1.3.5",
        category="安全区域边界",
        title="安全审计",
        clause="b)、c)",
        requirement="边界与重要网络节点审计记录包含时间、用户、事件类型、结果等要素，并保护、备份审计记录",
        scope="shared",
        features=("audit", "audit_hash_chain", "audit_rotation"),
        operator_actions=("保留轮转与异地备份；对防火墙、WAF、VPN 等边界网络设备另行开启审计",),
        auto_check="boundary_audit",
    ),
    ComplianceControl(
        control_id="8.1.4.3",
        category="安全计算环境",
        title="安全审计",
        clause="a)",
        requirement="启用安全审计，覆盖重要用户行为和重要安全事件",
        scope="shared",
        features=("audit",),
        operator_actions=("对主机、数据库、中间件另行开启审计，并明确日志留存期限",),
        auto_check="audit_coverage",
    ),
    ComplianceControl(
        control_id="8.1.4.3",
        category="安全计算环境",
        title="安全审计",
        clause="b)",
        requirement="审计记录包含日期时间、用户、事件类型、是否成功及其他审计相关信息",
        scope="shared",
        features=("audit",),
        operator_actions=("通过 trace_id 关联业务用户身份，或在网关/应用层补充用户标识审计",),
        auto_check="audit_fields",
    ),
    ComplianceControl(
        control_id="8.1.4.3",
        category="安全计算环境",
        title="安全审计",
        clause="c)",
        requirement="保护审计记录，定期备份，避免未预期的删除、修改或覆盖",
        scope="shared",
        features=("audit_hash_chain", "audit_rotation"),
        operator_actions=("定期备份日志，并把 verify_audit_chain 返回的 last_hash/last_seq 另存为外部锚点",),
        auto_check="audit_integrity",
    ),
    ComplianceControl(
        control_id="8.1.4.3",
        category="安全计算环境",
        title="安全审计",
        clause="d)",
        requirement="保护审计进程，防止未经授权的中断",
        scope="external",
        features=(),
        operator_actions=("由操作系统权限、服务守护与主机安全措施保护审计进程",),
        auto_check=None,
    ),
    ComplianceControl(
        control_id="8.1.4.4",
        category="安全计算环境",
        title="入侵防范",
        clause="d)",
        requirement="提供数据有效性检验，保证人机接口或通信接口输入内容符合系统设定要求",
        scope="shared",
        features=("ingest_scanner", "input_scan", "tool_policy", "tool_result_scan", "tool_manifest_scan", "dlp"),
        operator_actions=("业务字段级校验、接口鉴权与网络层防护由应用与基础设施负责",),
        auto_check="input_validation",
    ),
    ComplianceControl(
        control_id="8.1.4.4",
        category="安全计算环境",
        title="入侵防范",
        clause="f)",
        requirement="检测对重要节点的入侵行为，并在发生严重入侵事件时提供报警",
        scope="shared",
        features=("scanner", "input_scan", "tool_policy", "tool_manifest_scan", "audit"),
        operator_actions=("主机 HIDS/EDR 与实时告警通道另行部署，rag-guard 阻断事件可经审计接入",),
        auto_check="intrusion_detection",
    ),
    ComplianceControl(
        control_id="8.1.4.7",
        category="安全计算环境",
        title="数据完整性",
        clause="b)",
        requirement="采用校验或密码技术保证重要数据在存储过程中的完整性",
        scope="shared",
        features=("audit_hash_chain", "tool_manifest_pin"),
        operator_actions=("数据库校验、备份校验与存储冗余由存储与数据库层落实",),
        auto_check="storage_integrity",
    ),
    ComplianceControl(
        control_id="8.1.4.8",
        category="安全计算环境",
        title="数据保密性",
        clause="b)",
        requirement="采用密码技术保证重要数据在存储过程中的保密性",
        scope="shared",
        features=("dlp", "audit"),
        operator_actions=("磁盘/数据库静态加密与密钥管理（KMS）由基础设施层落实",),
        auto_check="storage_confidentiality",
    ),
    ComplianceControl(
        control_id="8.1.4.11",
        category="安全计算环境",
        title="个人信息保护",
        clause="b)",
        requirement="禁止未授权访问和非法使用用户个人信息",
        scope="shared",
        features=("dlp", "dlp_extra_patterns"),
        operator_actions=("最小化采集、访问授权与个人信息影响评估由业务系统和管理制度落实",),
        auto_check="personal_info",
    ),
)


@dataclass
class _CheckContext:
    policy: GuardPolicy
    policy_dict: dict[str, Any]
    audit_events: list[dict[str, Any]] | None
    audit_verify: dict[str, Any] | None
    audit_error: str | None


@dataclass
class _CheckResult:
    status: str
    evidence: list[str]
    gaps: list[str]


def evidence_template() -> dict[str, str]:
    """Return a fresh copy of the operator-filled evidence template."""

    return dict(EVIDENCE_TEMPLATE)


def normalize_evidence(evidence: Mapping[str, Any] | None) -> dict[str, str]:
    """Validate and normalize an operator-filled evidence mapping.

    Unknown keys and non-string values raise ``ValueError`` so typos are not silently
    dropped; omitted keys stay empty strings.
    """

    normalized = {key: "" for key in EVIDENCE_TEMPLATE}
    if evidence is None:
        return normalized
    if not isinstance(evidence, Mapping):
        raise ValueError("evidence must be a JSON object")
    unknown = sorted(set(evidence) - set(EVIDENCE_TEMPLATE))
    if unknown:
        raise ValueError(f"unknown evidence keys: {unknown}; allowed keys: {sorted(EVIDENCE_TEMPLATE)}")
    for key in EVIDENCE_TEMPLATE:
        value = evidence.get(key, "")
        if not isinstance(value, str):
            raise ValueError(f"evidence.{key} must be a string")
        normalized[key] = value.strip()
    return normalized


def _event_name(event: Mapping[str, Any]) -> str:
    value = event.get("event")
    return value if isinstance(value, str) and value else "<missing>"


def _decision(event: Mapping[str, Any]) -> str | None:
    value = event.get("decision")
    if value is None:
        value = event.get("outcome")
    return value if isinstance(value, str) and value else None


def _is_detection_event(event: Mapping[str, Any]) -> bool:
    return _event_name(event) in _DETECTION_EVENTS or _decision(event) in _DENY_DECISIONS


def _audit_state_gap(ctx: _CheckContext) -> str | None:
    if ctx.audit_events is None:
        if ctx.audit_error:
            return f"审计日志无法读取：{ctx.audit_error}"
        return "未提供 --audit-log，无法核验审计证据"
    if ctx.audit_verify is not None:
        reasons = {item.get("reason") for item in ctx.audit_verify.get("errors", []) if isinstance(item, Mapping)}
        if "audit_log_not_found" in reasons:
            return "审计日志文件不存在"
    return None


def _merge_unique(*groups: list[str]) -> list[str]:
    seen: set[str] = set()
    merged: list[str] = []
    for group in groups:
        for item in group:
            if item not in seen:
                seen.add(item)
                merged.append(item)
    return merged


def _top_counts(counter: Counter[str], limit: int = 4) -> str:
    items = counter.most_common(limit)
    return ", ".join(f"{name}×{count}" for name, count in items)


def _check_audit_coverage(ctx: _CheckContext) -> _CheckResult:
    evidence = [f"policy.audit.log_allowed={str(ctx.policy.audit_log_allowed).lower()}"]
    gap = _audit_state_gap(ctx)
    if gap:
        return _CheckResult("unverified", evidence, [gap])
    events = ctx.audit_events or []
    if not events:
        return _CheckResult("not_satisfied", [*evidence, "审计日志共 0 条记录"], ["审计日志为空，未记录任何安全事件"])
    counts = Counter(_event_name(event) for event in events)
    deny = sum(1 for event in events if _decision(event) in _DENY_DECISIONS)
    evidence.append(f"审计事件 {len(events)} 条，事件类型 {len(counts)} 种：{_top_counts(counts)}")
    evidence.append(f"阻断/拒绝类事件 {deny} 条")
    gaps = ["rag-guard 仅覆盖应用层 RAG/Agent 事件（入库、工具调用、输出脱敏、工具清单等），主机、网络、数据库审计需由基础设施补齐"]
    if not ctx.policy.audit_log_allowed:
        gaps.append("policy.audit.log_allowed=false：仅记录拒绝/脱敏/异常事件，放行事件不落盘；如需全量留存请设为 true")
    return _CheckResult("partial", evidence, gaps)


def _check_audit_fields(ctx: _CheckContext) -> _CheckResult:
    gap = _audit_state_gap(ctx)
    if gap:
        return _CheckResult("unverified", [], [gap])
    events = ctx.audit_events or []
    if not events:
        return _CheckResult("not_satisfied", ["审计日志共 0 条记录"], ["审计日志为空，无法核验审计记录要素"])
    total = len(events)

    def has_text(event: Mapping[str, Any], field: str) -> bool:
        value = event.get(field)
        return isinstance(value, (str, int, float)) and not isinstance(value, bool) and str(value).strip() != ""

    ts = sum(1 for event in events if has_text(event, "ts"))
    name = sum(1 for event in events if has_text(event, "event"))
    decision = sum(1 for event in events if _decision(event) is not None)
    trace = sum(1 for event in events if has_text(event, "trace_id"))
    evidence = [
        f"ts 字段覆盖 {ts}/{total}，event 字段覆盖 {name}/{total}，"
        f"decision/outcome 覆盖 {decision}/{total}，trace_id 覆盖 {trace}/{total}"
    ]
    gaps = ["审计记录未内置登录用户标识；请通过 trace_id 关联业务身份，或在网关/应用层补充用户标识"]
    status = "partial"
    if ts != total or name != total:
        status = "not_satisfied"
        gaps.append("部分记录缺少 ts 或 event 要素，请检查写入来源或升级到带哈希链的新版 AuditLogger")
    return _CheckResult(status, evidence, gaps)


def _check_audit_integrity(ctx: _CheckContext) -> _CheckResult:
    gap = _audit_state_gap(ctx)
    if gap:
        return _CheckResult("unverified", [], [gap])
    verify = ctx.audit_verify
    if verify is None:
        return _CheckResult("unverified", [], ["未生成审计哈希链校验报告"])
    if verify.get("ok"):
        evidence = [
            f"哈希链校验通过：records={verify['records']}，chained={verify['chained']}，"
            f"unchained={verify['unchained']}，seq {verify['first_seq']}..{verify['last_seq']}",
            f"last_hash={verify['last_hash']}",
        ]
        gaps = [
            "哈希链只能证明日志文件及轮转文件之间的连续性；删除末尾记录或整段重算需用外部锚点"
            "（last_hash/last_seq）比对，请定期备份并将锚点与日志分开留存"
        ]
        if verify.get("unchained"):
            gaps.append(f"存在 {verify['unchained']} 条未上链的历史记录（1.5.0 之前写入的旧日志前缀或未开启 hash_chain）")
        return _CheckResult("partial", evidence, gaps)
    reasons = Counter(str(item.get("reason", "unknown")) for item in verify.get("errors", []) if isinstance(item, Mapping))
    errors = verify.get("errors", [])
    evidence = [f"审计哈希链校验失败：{len(errors)} 个问题（{_top_counts(reasons)}）"]
    if errors:
        first = errors[0]
        where = f"{first.get('file', '?')}:{first.get('line', '?')}" if first.get("line") else str(first.get("file", "?"))
        evidence.append(f"首个问题：{where} {first.get('reason', 'unknown')}")
    return _CheckResult(
        "not_satisfied",
        evidence,
        ["审计哈希链校验失败：请恢复/修复日志后重新执行 rag-guard audit verify，并排查写入权限与备份链路"],
    )


def _check_boundary_audit(ctx: _CheckContext) -> _CheckResult:
    gap = _audit_state_gap(ctx)
    if gap:
        return _CheckResult("unverified", [], [gap])
    fields = _check_audit_fields(ctx)
    integrity = _check_audit_integrity(ctx)
    boundary_gap = "网络边界设备（防火墙、WAF、VPN 等）日志与边界审计不在 rag-guard 范围内，需另行接入"
    if "unverified" in (fields.status, integrity.status):
        return _CheckResult("unverified", _merge_unique(fields.evidence, integrity.evidence), _merge_unique(fields.gaps, integrity.gaps))
    if "not_satisfied" in (fields.status, integrity.status):
        return _CheckResult(
            "not_satisfied",
            _merge_unique(fields.evidence, integrity.evidence),
            _merge_unique(fields.gaps, integrity.gaps, [boundary_gap]),
        )
    return _CheckResult(
        "partial",
        _merge_unique(fields.evidence, integrity.evidence),
        _merge_unique(fields.gaps, integrity.gaps, [boundary_gap]),
    )


def _disabled_validation_flags(policy: GuardPolicy) -> list[str]:
    disabled: list[str] = []
    if not policy.input.scan_injection or not policy.input.block_injection:
        disabled.append("input.scan_injection/block_injection（用户/模型输入扫描）")
    if not policy.tool_results.scan_injection or not policy.tool_results.block_injection:
        disabled.append("tool_results.scan_injection/block_injection（工具结果注入扫描）")
    if not policy.tool_manifest.scan_injection or not policy.tool_manifest.block_injection:
        disabled.append("tool_manifest.scan_injection/block_injection（工具清单投毒扫描）")
    if not policy.dlp_enabled:
        disabled.append("dlp.enabled（输出/响应 DLP 脱敏）")
    return disabled


def _policy_posture_evidence(policy: GuardPolicy) -> list[str]:
    path_tools = [name for name, tool in policy.tools.items() if tool.kind == "path"]
    http_tools = [name for name, tool in policy.tools.items() if tool.kind == "http"]
    http_hosts = sorted({host for name in http_tools for host in policy.tools[name].allowed_hosts})
    private_ok = [name for name in http_tools if policy.tools[name].allow_private_ips]
    return [
        f"策略扫描 block_severity={policy.scan.block_severity}，disabled_rules={len(policy.scan.disabled_rules)} 条",
        f"工具策略 {len(policy.tools)} 个（path={len(path_tools)}，http={len(http_tools)}），"
        f"http 白名单主机 {len(http_hosts)} 个，allow_private_ips=true 的 http 工具 {len(private_ok)} 个",
        f"input.block_injection={str(policy.input.block_injection).lower()}，"
        f"tool_results.block_injection={str(policy.tool_results.block_injection).lower()}，"
        f"tool_manifest.block_injection={str(policy.tool_manifest.block_injection).lower()}，"
        f"dlp.enabled={str(policy.dlp_enabled).lower()}",
    ]


def _check_input_validation(ctx: _CheckContext) -> _CheckResult:
    policy = ctx.policy
    evidence = _policy_posture_evidence(policy)
    disabled = _disabled_validation_flags(policy)
    external_gap = "业务字段级校验、接口鉴权与网络层 IPS/WAF 不在 rag-guard 覆盖内，需由应用与基础设施补齐"
    if disabled:
        return _CheckResult(
            "not_satisfied",
            evidence,
            [f"以下策略开关处于关闭状态：{'；'.join(disabled)}", external_gap],
        )
    return _CheckResult(
        "partial",
        evidence,
        ["注入扫描与工具参数策略已启用；模型侧语义判断不可靠，需保留最小权限与人工复核", external_gap],
    )


def _check_intrusion_detection(ctx: _CheckContext) -> _CheckResult:
    policy = ctx.policy
    evidence = _policy_posture_evidence(policy)
    disabled = _disabled_validation_flags(policy)
    gaps = ["网络层/主机层入侵检测（IPS/IDS/WAF/HIDS/EDR）不在 rag-guard 范围内，需另行部署"]
    if disabled:
        return _CheckResult("not_satisfied", evidence, [f"以下检测开关处于关闭状态：{'；'.join(disabled)}", *gaps])
    gap = _audit_state_gap(ctx)
    if gap:
        return _CheckResult("unverified", evidence, [gap, *gaps])
    events = ctx.audit_events or []
    hits = [event for event in events if _is_detection_event(event)]
    hit_counts = Counter(_event_name(event) for event in hits)
    if hits:
        evidence.append(f"审计日志样本中阻断/拒绝/异常类事件 {len(hits)} 条：{_top_counts(hit_counts)}")
    else:
        evidence.append("审计日志样本中未出现阻断/拒绝/异常类事件")
    gaps.append("rag-guard 不内置实时告警通道；需把审计日志接入 SIEM/日志平台并对阻断事件配置告警")
    return _CheckResult("partial", evidence, gaps)


def _check_incident_trail(ctx: _CheckContext) -> _CheckResult:
    gap = _audit_state_gap(ctx)
    if gap:
        return _CheckResult("unverified", [], [gap])
    events = ctx.audit_events or []
    if not events:
        return _CheckResult("not_satisfied", ["审计日志共 0 条记录"], ["审计日志为空，无攻击/阻断事件记录可核验"])
    hits = [event for event in events if _is_detection_event(event)]
    gap_alert = "rag-guard 不内置告警通道；需在日志平台/SIEM 对 deny/blocked 事件配置告警"
    if not hits:
        return _CheckResult(
            "partial",
            ["样本期内未出现阻断/拒绝/异常类事件，无法核验事件要素字段覆盖情况"],
            [f"{gap_alert}；并在压测/靶场样本中确认阻断路径已接入审计"],
        )
    total = len(hits)
    ts = sum(1 for event in hits if isinstance(event.get("ts"), str) and event["ts"].strip())
    trace = sum(1 for event in hits if isinstance(event.get("trace_id"), str) and event["trace_id"].strip())
    tool = sum(1 for event in hits if isinstance(event.get("tool"), str) and event["tool"].strip())
    evidence = [f"阻断/拒绝/异常类事件 {total} 条；ts 覆盖 {ts}/{total}，trace_id 覆盖 {trace}/{total}，tool 覆盖 {tool}/{total}"]
    gaps = [gap_alert, "rag-guard 审计记录不包含网络层攻击源 IP；边界设备需另行记录攻击源/目标/时间"]
    if ts != total:
        return _CheckResult("not_satisfied", evidence, ["阻断事件缺少 ts 时间要素，无法满足事件时间记录要求", *gaps])
    return _CheckResult("partial", evidence, gaps)


def _check_storage_integrity(ctx: _CheckContext) -> _CheckResult:
    policy = ctx.policy
    pinned = dict(policy.tool_manifest.pinned_sha256)
    evidence: list[str] = []
    gaps: list[str] = ["业务数据存储完整性（数据库校验、备份校验、存储冗余）与传输完整性（TLS/mTLS）不在 rag-guard 范围，需由存储、数据库与基础设施层落实"]
    state_gap = _audit_state_gap(ctx)
    chain_ok = False
    if state_gap is None and ctx.audit_verify is not None:
        verify = ctx.audit_verify
        if verify.get("ok"):
            chain_ok = True
            evidence.append(
                f"审计日志哈希链校验通过：{verify['chained']} 条已上链，seq {verify['first_seq']}..{verify['last_seq']}，"
                f"last_hash={verify['last_hash']}"
            )
        else:
            errors = verify.get("errors", [])
            reasons = Counter(str(item.get("reason", "unknown")) for item in errors if isinstance(item, Mapping))
            return _CheckResult(
                "not_satisfied",
                [*evidence, f"审计哈希链校验失败：{len(errors)} 个问题（{_top_counts(reasons)}）"],
                ["审计哈希链校验失败，存储完整性证据不可信，请修复或恢复日志后重新核验", *gaps],
            )
    if pinned:
        names = sorted(pinned)
        shown = ", ".join(names[:5]) + ("…" if len(names) > 5 else "")
        evidence.append(f"工具清单指纹固定 {len(pinned)} 个服务：{shown}")
    if policy.tool_manifest.block_changes:
        evidence.append("tool_manifest.block_changes=true（工具清单变化默认阻断）")
    if not chain_ok and not pinned:
        detail = state_gap or "未提供审计日志哈希链（--audit-log）证据"
        return _CheckResult("unverified", evidence or ["无可用完整性证据"], [detail, *gaps])
    if not chain_ok:
        gaps.append(f"未提供有效审计日志哈希链证据：{state_gap or '未提供 --audit-log'}")
    return _CheckResult("partial", evidence, gaps)


def _check_storage_confidentiality(ctx: _CheckContext) -> _CheckResult:
    policy = ctx.policy
    if not policy.dlp_enabled:
        return _CheckResult(
            "not_satisfied",
            ["policy.dlp.enabled=false"],
            ["策略关闭了 DLP 脱敏，输出/响应/工具结果中的凭据无法在落库前被遮蔽"],
        )
    evidence = [
        f"dlp.enabled=true，redaction_label={policy.redaction_label!r}，"
        f"extra_sensitive_keys={len(policy.extra_sensitive_keys)} 个，extra_patterns={len(policy.extra_dlp_patterns)} 条"
    ]
    if ctx.audit_events is not None:
        redactions = sum(1 for event in ctx.audit_events if _event_name(event) == "dlp_redaction")
        evidence.append(f"审计日志中 dlp_redaction 事件 {redactions} 条（样本期）")
    gaps = [
        "磁盘/数据库静态加密与密钥管理（KMS）不在 rag-guard 范围，需由基础设施层落实",
        "DLP 为确定性规则（密钥形状、敏感字段名、自定义正则），不等同于完整的数据分级分类",
    ]
    return _CheckResult("partial", evidence, gaps)


def _check_personal_info(ctx: _CheckContext) -> _CheckResult:
    policy = ctx.policy
    if not policy.dlp_enabled:
        return _CheckResult(
            "not_satisfied",
            ["policy.dlp.enabled=false"],
            ["策略关闭了 DLP 脱敏；如业务处理个人信息将无法遮蔽"],
        )
    if not policy.extra_dlp_patterns:
        return _CheckResult(
            "not_satisfied",
            ["policy.dlp.extra_patterns=[]（内置规则面向 API Key/Token 等凭据，不含手机号/身份证号等个人信息）"],
            [
                "未配置个人信息识别模式：如业务处理手机号、身份证号等个人信息，请在 dlp.extra_patterns 增加正则；"
                "如不处理个人信息，请在 evidence.notes 中说明"
            ],
        )
    return _CheckResult(
        "partial",
        [f"已配置 {len(policy.extra_dlp_patterns)} 条自定义敏感模式（可用于手机号/身份证号等个人信息字段脱敏）"],
        ["请核对 extra_patterns 与实际采集的个人信息字段一致；最小化采集、同意与访问授权由业务系统和管理制度落实"],
    )


_CHECKS: dict[str, Callable[[_CheckContext], _CheckResult]] = {
    "audit_coverage": _check_audit_coverage,
    "audit_fields": _check_audit_fields,
    "audit_integrity": _check_audit_integrity,
    "boundary_audit": _check_boundary_audit,
    "input_validation": _check_input_validation,
    "intrusion_detection": _check_intrusion_detection,
    "incident_trail": _check_incident_trail,
    "storage_integrity": _check_storage_integrity,
    "storage_confidentiality": _check_storage_confidentiality,
    "personal_info": _check_personal_info,
}


def _policy_sha256(policy_dict: Mapping[str, Any]) -> str:
    canonical = json.dumps(policy_dict, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _public_audit_verify(report: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if report is None:
        return None
    errors = list(report.get("errors", []))
    public = {key: report.get(key) for key in (
        "ok",
        "files",
        "records",
        "chained",
        "unchained",
        "first_seq",
        "last_seq",
        "prefix_truncated",
        "last_hash",
    )}
    public["errors"] = errors[:10]
    public["error_count"] = len(errors)
    return public


def assess_compliance(
    policy: GuardPolicy,
    *,
    profile: str = "dengbao2-l3",
    audit_path: str | Path | None = None,
    include_rotated: bool = True,
    evidence: Mapping[str, Any] | None = None,
    policy_path: str | None = None,
) -> dict[str, Any]:
    """Build the 等保 2.0 第三级 product-side compliance report for a policy/audit log."""

    if profile != "dengbao2-l3":
        raise ValueError(f"unsupported compliance profile {profile!r}; supported: {list(SUPPORTED_PROFILES)}")
    if not isinstance(policy, GuardPolicy):
        raise TypeError("policy must be a GuardPolicy")
    evidence_norm = normalize_evidence(evidence)
    policy_dict = policy.to_dict()

    audit_events: list[dict[str, Any]] | None = None
    audit_verify: dict[str, Any] | None = None
    audit_error: str | None = None
    if audit_path is not None:
        try:
            audit_verify = verify_audit_chain(audit_path, include_rotated=include_rotated)
            audit_events = read_audit_events(audit_path, include_rotated=include_rotated, strict=False)
        except (AuditLogError, OSError) as exc:
            audit_error = str(exc)
            audit_verify = None
            audit_events = None

    ctx = _CheckContext(
        policy=policy,
        policy_dict=policy_dict,
        audit_events=audit_events,
        audit_verify=audit_verify,
        audit_error=audit_error,
    )

    controls: list[dict[str, Any]] = []
    summary = {status: 0 for status in STATUS_LABELS}
    for control in COMPLIANCE_CONTROLS:
        if control.auto_check is None:
            status = "manual"
            evidence_lines = ["不在 rag-guard 自动化证据范围，需由部署方/测评方人工核验"]
            gaps: list[str] = []
        else:
            result = _CHECKS[control.auto_check](ctx)
            status = result.status
            evidence_lines = result.evidence
            gaps = result.gaps
        summary[status] += 1
        controls.append(
            {
                "control_id": control.control_id,
                "category": control.category,
                "title": control.title,
                "clause": control.clause,
                "requirement": control.requirement,
                "scope": control.scope,
                "status": status,
                "rag_guard_features": list(control.features),
                "evidence": evidence_lines,
                "gaps": gaps,
                "operator_actions": list(control.operator_actions),
            }
        )

    summary["total"] = len(controls)
    summary["gap_controls"] = summary["not_satisfied"] + summary["unverified"]

    audit_event_summary: dict[str, Any] | None = None
    if audit_events is not None:
        by_event = Counter(_event_name(event) for event in audit_events)
        by_decision = Counter(
            decision for decision in (_decision(event) for event in audit_events) if decision is not None
        )
        audit_event_summary = {
            "total": len(audit_events),
            "by_event": dict(sorted(by_event.items())),
            "by_decision": dict(sorted(by_decision.items())),
        }

    missing_evidence = [key for key, value in evidence_norm.items() if not value]
    return {
        "profile": dict(DENGBAO_LEVEL3_PROFILE),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rag_guard_version": __version__,
        "disclaimer": COMPLIANCE_DISCLAIMER,
        "inputs": {
            "policy_path": policy_path,
            "policy_sha256": _policy_sha256(policy_dict),
            "audit_log": str(audit_path) if audit_path is not None else None,
            "audit_verify": _public_audit_verify(audit_verify),
            "audit_events": audit_event_summary,
            "audit_error": audit_error,
            "evidence": evidence_norm,
            "missing_evidence_fields": missing_evidence,
        },
        "summary": summary,
        "controls": controls,
    }


def _md_cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_compliance_markdown(report: Mapping[str, Any]) -> str:
    """Render a compliance report dict as a readable Markdown document."""

    profile = report["profile"]
    inputs = report["inputs"]
    summary = report["summary"]
    lines: list[str] = [
        f"# {profile['name']}",
        "",
        f"> {report['disclaimer']}",
        "",
        f"- 标准：{profile['standard']} 第 {profile['level']} 级；映射模板版本：{profile['template_version']}",
        f"- 生成时间（UTC）：{report['generated_at']}；rag-guard 版本：{report['rag_guard_version']}",
        f"- 策略 SHA-256：`{inputs['policy_sha256']}`",
    ]
    if inputs.get("policy_path"):
        lines.append(f"- 策略文件：`{inputs['policy_path']}`")
    if inputs.get("audit_log"):
        lines.append(f"- 审计日志：`{inputs['audit_log']}`")
    verify = inputs.get("audit_verify")
    if verify:
        state = "通过" if verify.get("ok") else "未通过"
        lines.append(
            f"- 审计哈希链校验：{state}（records={verify.get('records')}，chained={verify.get('chained')}，"
            f"unchained={verify.get('unchained')}，seq {verify.get('first_seq')}..{verify.get('last_seq')}）"
        )
    if inputs.get("audit_error"):
        lines.append(f"- 审计日志读取错误：{inputs['audit_error']}")

    evidence = inputs.get("evidence", {})
    filled = [(key, evidence.get(key, "")) for key in EVIDENCE_TEMPLATE if evidence.get(key)]
    missing = [key for key in EVIDENCE_TEMPLATE if not evidence.get(key)]
    lines.extend(["", "## 被测对象信息（使用方填写）", ""])
    if filled:
        for key, value in filled:
            lines.append(f"- {EVIDENCE_LABELS.get(key, key)}：{value}")
    else:
        lines.append("- 未填写任何被测对象信息（可用 `rag-guard compliance --print-template` 生成模板后通过 `--evidence` 传入）")
    if filled and missing:
        lines.append(f"- 未填写字段：{', '.join(EVIDENCE_LABELS.get(key, key) for key in missing)}")

    lines.extend(["", "## 汇总", "", "| 状态 | 数量 | 含义 |", "|---|---|---|"])
    for status in ("satisfied", "partial", "not_satisfied", "unverified", "manual"):
        lines.append(f"| {STATUS_LABELS[status]} | {summary.get(status, 0)} | {STATUS_DESCRIPTIONS[status]} |")
    lines.append(f"| 合计 | {summary.get('total', 0)} | 未满足 + 未验证 = {summary.get('gap_controls', 0)} 项 |")

    categories: list[str] = []
    for control in report["controls"]:
        if control["category"] not in categories:
            categories.append(control["category"])

    for category in categories:
        rows = [control for control in report["controls"] if control["category"] == category]
        lines.extend(["", f"## {category}", "", "| 控制项 | 条款 | 要求摘要 | 状态 |", "|---|---|---|---|"])
        for control in rows:
            lines.append(
                f"| {_md_cell(control['control_id'] + ' ' + control['title'])} | {_md_cell(control['clause'])} "
                f"| {_md_cell(control['requirement'])} | {STATUS_LABELS.get(control['status'], control['status'])} |"
            )
        for control in rows:
            lines.extend(
                [
                    "",
                    f"### {control['control_id']} {control['title']} {control['clause']} — "
                    f"{STATUS_LABELS.get(control['status'], control['status'])}",
                    "",
                ]
            )
            if control.get("rag_guard_features"):
                lines.append(f"- rag-guard 能力：{', '.join(control['rag_guard_features'])}")
            lines.append("- 证据：")
            for item in control.get("evidence", []):
                lines.append(f"  - {item}")
            if control.get("gaps"):
                lines.append("- 缺口/注意：")
                for item in control["gaps"]:
                    lines.append(f"  - {item}")
            if control.get("operator_actions"):
                lines.append("- 部署方动作：")
                for item in control["operator_actions"]:
                    lines.append(f"  - {item}")
    lines.append("")
    return "\n".join(lines)


__all__ = [
    "COMPLIANCE_CONTROLS",
    "COMPLIANCE_DISCLAIMER",
    "COMPLIANCE_TEMPLATE_VERSION",
    "DENGBAO_LEVEL3_PROFILE",
    "EVIDENCE_LABELS",
    "EVIDENCE_TEMPLATE",
    "FAIL_ON_GAP_STATUSES",
    "STATUS_LABELS",
    "SUPPORTED_PROFILES",
    "ComplianceControl",
    "assess_compliance",
    "evidence_template",
    "normalize_evidence",
    "render_compliance_markdown",
]