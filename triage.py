#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline workplace-AI issue triage for synthetic or de-identified cases.

This tool identifies questions and evidence gaps. It does not decide legal
liability, predict case outcomes, or represent any worker or organisation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any


TOOL_VERSION = "0.1.0-public"
MAX_INPUT_BYTES = 256 * 1024
MAX_TEXT_LENGTH = 1_200
MAX_LIST_ITEMS = 100

EXIT_OK = 0
EXIT_VALIDATION = 2
EXIT_SENSITIVE = 3
EXIT_IO = 5

REQUIRED_FIELDS = {
    "schema_version",
    "case_id",
    "data_classification",
    "jurisdiction",
    "scenario_type",
    "system_purpose",
    "affected_decisions",
    "user_reported_facts",
    "known_unknowns",
    "source_claims",
    "evidence_available",
    "rule_inputs",
}
ALLOWED_FIELDS = REQUIRED_FIELDS | {"discussion_goals"}
SCENARIO_TYPES = {
    "algorithmic_scheduling",
    "platform_dispatch",
    "recruitment",
    "performance_management",
    "workplace_surveillance",
    "safety_system",
    "other",
}
SOURCE_ROLES = {"employer", "platform", "worker", "vendor", "public_source", "other"}
RULE_KEYS = {
    "adverse_decision",
    "human_review",
    "appeal",
    "rule_version_known",
    "safety_impact",
    "emergency_stop",
    "manual_takeover",
    "worker_participation",
    "productivity_gain",
    "worker_benefit",
    "pilot",
    "end_date_known",
    "rollback_available",
    "failure_threshold_known",
}

# Reject fields that are unnecessary for issue triage. Categories, not values,
# are reported so that errors cannot echo sensitive content.
PROHIBITED_KEYS = {
    "name": "person_name",
    "real_name": "person_name",
    "worker_name": "person_name",
    "employee_name": "person_name",
    "company_name": "organisation_identifier",
    "employer_name": "organisation_identifier",
    "organization_name": "organisation_identifier",
    "platform_name": "organisation_identifier",
    "employee_id": "employment_identifier",
    "id_card": "government_identifier",
    "identity_number": "government_identifier",
    "passport_number": "government_identifier",
    "phone": "contact_identifier",
    "mobile": "contact_identifier",
    "email": "contact_identifier",
    "wechat": "online_identifier",
    "qq": "online_identifier",
    "address": "precise_location",
    "precise_address": "precise_location",
    "ip_address": "device_identifier",
    "device_id": "device_identifier",
    "bank_account": "financial_identifier",
    "medical_record": "health_information",
    "api_key": "credential",
    "access_token": "credential",
    "refresh_token": "credential",
    "password": "credential",
    "secret": "credential",
    "private_key": "credential",
    "internal_path": "confidential_information",
    "trade_secret": "confidential_information",
    "client_list": "confidential_information",
    "姓名": "person_name",
    "员工姓名": "person_name",
    "公司名称": "organisation_identifier",
    "单位名称": "organisation_identifier",
    "身份证": "government_identifier",
    "身份证号": "government_identifier",
    "手机号": "contact_identifier",
    "电话": "contact_identifier",
    "邮箱": "contact_identifier",
    "微信": "online_identifier",
    "工号": "employment_identifier",
    "住址": "precise_location",
    "详细地址": "precise_location",
    "密码": "credential",
    "密钥": "credential",
    "内部路径": "confidential_information",
    "商业秘密": "confidential_information",
}

SENSITIVE_PATTERNS = (
    ("contact_email", re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")),
    ("mobile_number", re.compile(r"(?<!\d)1[3-9](?:[ -]?\d){9}(?!\d)")),
    ("government_identifier", re.compile(r"(?<!\d)(?:\d[ -]?){17}[\dXx](?!\d)")),
    ("credential", re.compile(r"(?i)\b(?:sk-|gh[pousr]_|github_pat_|AIza)[A-Z0-9_-]{12,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("credential_assignment", re.compile(r"(?i)(?:api[_ -]?key|token|password|secret)\s*[:=]\s*\S{6,}")),
    ("internal_windows_path", re.compile(r"(?:(?<![A-Za-z])[A-Za-z]:[\\/]|\\\\)[^\s]{2,}")),
    ("internal_unix_path", re.compile(r"(?:/home/|/Users/|/var/(?:lib|log|run)/|/mnt/|/srv/)[^\s]+")),
    ("internal_uri", re.compile(r"(?i)(?:file|smb)://[^\s]+")),
    ("labelled_identity", re.compile(r"(?:姓名|员工姓名|身份证号?|手机号|详细地址)\s*[:：]\s*\S+")),
    ("named_organisation", re.compile(r"[\u4e00-\u9fffA-Za-z0-9（）()·-]{2,50}(?:有限公司|集团公司|股份公司)")),
)

HELP_CHANNELS = [
    {
        "name": "全国人力资源和社会保障政务服务平台 / 12333",
        "url": "https://www.12333.gov.cn/",
        "boundary": "公共服务导航不等于监察立案、仲裁受理或法律结论。",
    },
    {
        "name": "全国总工会职工服务热线 / 12351",
        "url": "https://www.12351.com/",
        "boundary": "服务范围与转办结果因地区和事项而异。",
    },
    {
        "name": "中国法律服务网 / 12348",
        "url": "https://www.12348.gov.cn/",
        "boundary": "咨询不等于裁判、代理或法律援助获批。",
    },
]


class TriageError(Exception):
    def __init__(self, code: str, exit_code: int, categories: list[str] | None = None):
        super().__init__(code)
        self.code = code
        self.exit_code = exit_code
        self.categories = sorted(set(categories or []))


def _normalise_key(value: str) -> str:
    return re.sub(r"[^a-z0-9_\u4e00-\u9fff]", "", value.strip().lower().replace("-", "_"))


def _sensitive_categories(value: Any) -> list[str]:
    hits: set[str] = set()

    def walk(item: Any) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                normalised = _normalise_key(str(key))
                if normalised in PROHIBITED_KEYS:
                    hits.add(PROHIBITED_KEYS[normalised])
                walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)
        elif isinstance(item, str):
            for category, pattern in SENSITIVE_PATTERNS:
                if pattern.search(item):
                    hits.add(category)

    walk(value)
    return sorted(hits)


def _safe_relative_path(path: Path) -> bool:
    text = str(path)
    if path.is_absolute() or text.startswith(("\\\\", "//")) or "://" in text:
        return False
    return ".." not in path.parts


def _require_text(value: Any, field: str, *, allow_unknown: bool = False) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TEXT_LENGTH:
        raise TriageError(f"invalid_{field}", EXIT_VALIDATION)
    text = value.strip()
    if not allow_unknown and text.lower() == "unknown":
        raise TriageError(f"invalid_{field}", EXIT_VALIDATION)
    return text


def _statement_list(value: Any, field: str) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) > MAX_LIST_ITEMS:
        raise TriageError(f"invalid_{field}", EXIT_VALIDATION)
    result: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, dict) or set(item) != {"id", "statement"}:
            raise TriageError(f"invalid_{field}", EXIT_VALIDATION)
        item_id = _require_text(item["id"], f"{field}_id")
        if not re.fullmatch(r"[A-Z][A-Z0-9-]{0,15}", item_id) or item_id in seen:
            raise TriageError(f"invalid_{field}_id", EXIT_VALIDATION)
        seen.add(item_id)
        result.append({"id": item_id, "statement": _require_text(item["statement"], f"{field}_statement")})
    return result


def _source_claims(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) > MAX_LIST_ITEMS:
        raise TriageError("invalid_source_claims", EXIT_VALIDATION)
    result: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, dict) or set(item) != {"id", "source_role", "statement"}:
            raise TriageError("invalid_source_claims", EXIT_VALIDATION)
        item_id = _require_text(item["id"], "source_claim_id")
        role = _require_text(item["source_role"], "source_role")
        if role not in SOURCE_ROLES or item_id in seen:
            raise TriageError("invalid_source_claims", EXIT_VALIDATION)
        seen.add(item_id)
        result.append({"id": item_id, "source_role": role, "statement": _require_text(item["statement"], "source_claim")})
    return result


def _evidence_list(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) > MAX_LIST_ITEMS:
        raise TriageError("invalid_evidence_available", EXIT_VALIDATION)
    result: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"id", "category", "description"}:
            raise TriageError("invalid_evidence_available", EXIT_VALIDATION)
        result.append(
            {
                "id": _require_text(item["id"], "evidence_id"),
                "category": _require_text(item["category"], "evidence_category"),
                "description": _require_text(item["description"], "evidence_description"),
            }
        )
    return result


def validate_case(raw: Any, allow_deidentified: bool) -> dict[str, Any]:
    categories = _sensitive_categories(raw)
    if categories:
        raise TriageError("sensitive_input_rejected", EXIT_SENSITIVE, categories)
    if not isinstance(raw, dict):
        raise TriageError("input_must_be_object", EXIT_VALIDATION)
    if set(raw) - ALLOWED_FIELDS:
        raise TriageError("unknown_top_level_field", EXIT_VALIDATION)
    missing = REQUIRED_FIELDS - set(raw)
    if missing:
        raise TriageError("missing_required_field", EXIT_VALIDATION)

    classification = _require_text(raw["data_classification"], "data_classification")
    if classification not in {"synthetic", "deidentified"}:
        raise TriageError("unsupported_data_classification", EXIT_VALIDATION)
    if classification == "deidentified" and not allow_deidentified:
        raise TriageError("deidentified_requires_opt_in", EXIT_VALIDATION)

    case_id = _require_text(raw["case_id"], "case_id")
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9-]{2,39}", case_id):
        raise TriageError("invalid_case_id", EXIT_VALIDATION)
    if raw["schema_version"] != "0.1":
        raise TriageError("unsupported_schema_version", EXIT_VALIDATION)
    if raw["scenario_type"] not in SCENARIO_TYPES:
        raise TriageError("unsupported_scenario_type", EXIT_VALIDATION)

    jurisdiction = raw["jurisdiction"]
    if not isinstance(jurisdiction, dict) or set(jurisdiction) != {"country", "region"}:
        raise TriageError("invalid_jurisdiction", EXIT_VALIDATION)
    jurisdiction_clean = {
        "country": _require_text(jurisdiction["country"], "jurisdiction_country"),
        "region": _require_text(jurisdiction["region"], "jurisdiction_region", allow_unknown=True),
    }

    affected = raw["affected_decisions"]
    if not isinstance(affected, list) or not affected or len(affected) > MAX_LIST_ITEMS:
        raise TriageError("invalid_affected_decisions", EXIT_VALIDATION)
    affected_clean = [_require_text(item, "affected_decision") for item in affected]
    facts = _statement_list(raw["user_reported_facts"], "user_reported_facts")
    if not facts:
        raise TriageError("facts_required", EXIT_VALIDATION)
    unknowns = _statement_list(raw["known_unknowns"], "known_unknowns")
    claims = _source_claims(raw["source_claims"])
    evidence = _evidence_list(raw["evidence_available"])
    fact_ids = {item["id"] for item in facts}

    rule_inputs = raw["rule_inputs"]
    if not isinstance(rule_inputs, dict) or set(rule_inputs) - RULE_KEYS:
        raise TriageError("invalid_rule_inputs", EXIT_VALIDATION)
    clean_rules: dict[str, dict[str, Any]] = {}
    for key, item in rule_inputs.items():
        if not isinstance(item, dict) or set(item) != {"value", "fact_refs"}:
            raise TriageError("invalid_rule_input", EXIT_VALIDATION)
        if item["value"] not in {True, False, "unknown"}:
            raise TriageError("invalid_rule_value", EXIT_VALIDATION)
        refs = item["fact_refs"]
        if not isinstance(refs, list) or any(ref not in fact_ids for ref in refs):
            raise TriageError("invalid_fact_reference", EXIT_VALIDATION)
        clean_rules[key] = {"value": item["value"], "fact_refs": sorted(set(refs))}

    goals = raw.get("discussion_goals", [])
    if not isinstance(goals, list) or len(goals) > MAX_LIST_ITEMS:
        raise TriageError("invalid_discussion_goals", EXIT_VALIDATION)

    return {
        "schema_version": "0.1",
        "case_id": case_id,
        "data_classification": classification,
        "jurisdiction": jurisdiction_clean,
        "scenario_type": raw["scenario_type"],
        "system_purpose": _require_text(raw["system_purpose"], "system_purpose"),
        "affected_decisions": affected_clean,
        "user_reported_facts": facts,
        "known_unknowns": unknowns,
        "source_claims": claims,
        "evidence_available": evidence,
        "discussion_goals": [_require_text(item, "discussion_goal") for item in goals],
        "rule_inputs": clean_rules,
    }


def _rule(case: dict[str, Any], key: str) -> Any:
    return case["rule_inputs"].get(key, {"value": "unknown"})["value"]


def _refs(case: dict[str, Any], *keys: str) -> list[str]:
    refs: set[str] = set()
    for key in keys:
        refs.update(case["rule_inputs"].get(key, {}).get("fact_refs", []))
    return sorted(refs)


def evaluate(case: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    signals: list[dict[str, Any]] = []
    questions: list[str] = []

    def add(signal_id: str, title: str, basis: str, refs: list[str], question: str) -> None:
        signals.append(
            {
                "id": signal_id,
                "title": title,
                "basis": basis,
                "fact_refs": refs,
                "boundary": "这是待核实的治理信号，不是违法认定、因果结论或案件输赢判断。",
            }
        )
        questions.append(question)

    if _rule(case, "adverse_decision") is True and _rule(case, "human_review") is not True:
        add("R1", "人工复核信息缺口", "用户输入称存在不利决定，但未确认具有实际改判权限的人工复核。", _refs(case, "adverse_decision", "human_review"), "谁能复核该决定、拥有哪些信息和实际改判权限？")
    if _rule(case, "rule_version_known") is not True:
        add("R2", "规则版本信息缺口", "输入未确认适用规则、模型或参数的版本与生效时间。", _refs(case, "rule_version_known"), "能否取得适用规则的版本、更新时间和变更记录？")
    if _rule(case, "appeal") is not True:
        add("R3", "申诉程序信息缺口", "输入未确认可用申诉入口、处理人、期限和反馈方式。", _refs(case, "appeal"), "申诉入口、处理主体、处理期限和反馈记录分别是什么？")
    if _rule(case, "safety_impact") is True and not (
        _rule(case, "emergency_stop") is True or _rule(case, "manual_takeover") is True
    ):
        add("R4", "安全停止或接管信息缺口", "输入称可能影响人身安全，但未确认紧急停止或人工接管。", _refs(case, "safety_impact", "emergency_stop", "manual_takeover"), "现场合格人员确认的停止、接管和应急流程是什么？")
    if _rule(case, "worker_participation") is not True:
        add("R5", "劳动者参与信息缺口", "输入未确认受影响劳动者是否获知、表达意见或参与复盘。", _refs(case, "worker_participation"), "受影响者能否在知情且无报复压力的条件下提出意见并看到处理结果？")
    if _rule(case, "productivity_gain") is True and _rule(case, "worker_benefit") is not True:
        add("R6", "收益分配讨论项", "输入称存在生产率收益，但未确认劳动者可验证收益。", _refs(case, "productivity_gain", "worker_benefit"), "生产率口径、观察期、成本与劳动者可验证收益分别是什么？")
    if _rule(case, "pilot") is True and not all(
        _rule(case, key) is True for key in ("end_date_known", "rollback_available", "failure_threshold_known")
    ):
        add("R7", "试点可逆性信息缺口", "输入称为试点，但结束日期、回退方式或失败阈值未全部确认。", _refs(case, "pilot", "end_date_known", "rollback_available", "failure_threshold_known"), "试点何时结束，何种证据触发暂停，如何安全回退？")

    return signals, questions


def build_report(case: dict[str, Any], input_sha256: str) -> dict[str, Any]:
    signals, questions = evaluate(case)
    return {
        "tool": {"name": "worker-ai-governance-cn triage", "version": TOOL_VERSION},
        "case_id": case["case_id"],
        "input_sha256": input_sha256,
        "data_classification": case["data_classification"],
        "jurisdiction": case["jurisdiction"],
        "scenario_type": case["scenario_type"],
        "system_purpose": case["system_purpose"],
        "affected_decisions": case["affected_decisions"],
        "user_reported_facts": case["user_reported_facts"],
        "known_unknowns": case["known_unknowns"],
        "source_claims": case["source_claims"],
        "evidence_available": case["evidence_available"],
        "discussion_goals": case["discussion_goals"],
        "risk_signals": signals,
        "questions_to_ask": questions,
        "public_help_channels": HELP_CHANNELS,
        "boundaries": [
            "本报告只整理用户提供的信息、未知项和问题，不核验输入真伪。",
            "本工具不提供法律意见，不判断违法、责任、因果或案件输赢。",
            "本工具不代表任何劳动者、工会、企业、平台或公共机构。",
            "如存在即时人身危险，应优先遵循现场应急程序并联系有权处理的专业人员或机构。",
        ],
    }


def _escape_md(text: str) -> str:
    escaped = (
        text.replace("\r", " ")
        .replace("\n", " ")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\\", "\\\\")
    )
    return re.sub(r"([\[\]()!*_#|])", r"\\\1", escaped)


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# 工作场所 AI 案例分诊：{_escape_md(report['case_id'])}",
        "",
        "> 本地生成；只用于问题发现和证据整理，不构成法律意见。",
        "",
        "## 用户提供的事实",
        "",
    ]
    lines.extend(f"- **{item['id']}**：{_escape_md(item['statement'])}" for item in report["user_reported_facts"])
    lines.extend(["", "## 已知未知项", ""])
    lines.extend(f"- **{item['id']}**：{_escape_md(item['statement'])}" for item in report["known_unknowns"])
    if not report["known_unknowns"]:
        lines.append("- 输入未列出。")
    lines.extend(["", "## 各方主张（未作为事实合并）", ""])
    lines.extend(
        f"- **{item['id']} / {item['source_role']}**：{_escape_md(item['statement'])}"
        for item in report["source_claims"]
    )
    if not report["source_claims"]:
        lines.append("- 输入未列出。")
    lines.extend(["", "## 风险信号与证据缺口", ""])
    for item in report["risk_signals"]:
        refs = ", ".join(item["fact_refs"]) or "无已确认事实引用"
        lines.extend(
            [
                f"### {item['id']} {_escape_md(item['title'])}",
                "",
                f"- 输入依据：{_escape_md(item['basis'])}",
                f"- 事实引用：{refs}",
                f"- 边界：{_escape_md(item['boundary'])}",
                "",
            ]
        )
    if not report["risk_signals"]:
        lines.append("- 当前结构化输入未触发规则；这不表示不存在风险。")
    lines.extend(["", "## 建议询问的问题", ""])
    lines.extend(f"- {_escape_md(item)}" for item in report["questions_to_ask"])
    if not report["questions_to_ask"]:
        lines.append("- 继续核实输入事实、适用规则和受影响者意见。")
    lines.extend(["", "## 公共求助入口", ""])
    for item in report["public_help_channels"]:
        lines.append(f"- [{item['name']}]({item['url']})：{item['boundary']}")
    lines.extend(["", "## 使用边界", ""])
    lines.extend(f"- {item}" for item in report["boundaries"])
    lines.extend(["", f"输入 SHA-256：`{report['input_sha256']}`", ""])
    return "\n".join(lines)


def _atomic_write(path: Path, data: bytes) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(data)
            handle.flush()
        temporary.replace(path)
    except Exception:
        try:
            temporary.unlink(missing_ok=True)
        finally:
            raise


def run(input_path: Path, output_dir: Path, allow_deidentified: bool = False) -> None:
    if not _safe_relative_path(input_path) or not _safe_relative_path(output_dir):
        raise TriageError("relative_paths_required", EXIT_VALIDATION)
    try:
        input_bytes = input_path.read_bytes()
    except OSError as exc:
        raise TriageError("input_read_failed", EXIT_IO) from exc
    if len(input_bytes) > MAX_INPUT_BYTES:
        raise TriageError("input_too_large", EXIT_VALIDATION)
    try:
        raw = json.loads(input_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TriageError("invalid_json", EXIT_VALIDATION) from exc
    case = validate_case(raw, allow_deidentified)
    report = build_report(case, hashlib.sha256(input_bytes).hexdigest())

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        json_path = output_dir / f"{case['case_id']}_report.json"
        md_path = output_dir / f"{case['case_id']}_report.md"
        if json_path.exists() or md_path.exists():
            raise TriageError("output_exists", EXIT_IO)
        json_bytes = (json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        md_bytes = render_markdown(report).encode("utf-8")
        _atomic_write(json_path, json_bytes)
        try:
            _atomic_write(md_path, md_bytes)
        except Exception:
            json_path.unlink(missing_ok=True)
            raise
    except TriageError:
        raise
    except OSError as exc:
        raise TriageError("output_write_failed", EXIT_IO) from exc


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        del message
        raise TriageError("invalid_arguments", EXIT_VALIDATION)


def build_parser() -> argparse.ArgumentParser:
    parser = SafeArgumentParser(description="Offline workplace-AI issue triage")
    parser.add_argument("--input", required=True, type=Path, help="relative path to synthetic/de-identified JSON")
    parser.add_argument("--output-dir", required=True, type=Path, help="relative local output directory")
    parser.add_argument("--allow-deidentified", action="store_true", help="explicitly allow de-identified input")
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        run(args.input, args.output_dir, args.allow_deidentified)
        print("OK: report generated locally")
        return EXIT_OK
    except TriageError as exc:
        payload: dict[str, Any] = {"error": exc.code}
        if exc.categories:
            payload["categories"] = exc.categories
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
