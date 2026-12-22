"""Sysmon XML import and deliberately bounded Sigma rule evaluation.

Windows process, driver, image, file and registry event rules can use
boolean conditions and simple field values. Unsupported rules fail at load time.
"""

from dataclasses import dataclass
from pathlib import Path
import re
import xml.etree.ElementTree as ET


WINDOWS_EVENT_IDS = {"process_creation": 1, "driver_load": 6, "image_load": 7,
                     "file_event": 11, "registry_set": 13}


def _tag(element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def iter_sysmon_xml(path: Path, strict: bool = False, *, require_event_document=False, should_stop=None):
    context = ET.iterparse(path, events=("start", "end"))
    _, root = next(context)
    if require_event_document and _tag(root) not in {"Events", "Event"}:
        raise ValueError(f"Sysmon XML 导出文件应以 Events 或 Event 为根节点，当前为 {_tag(root)}。")
    for action, element in context:
        if should_stop is not None and should_stop():
            return
        if action != "end" or _tag(element) != "Event":
            continue
        if strict and any(sum(_tag(child) == name for child in element) > 1 for name in ("System", "EventData")):
            raise ValueError("Duplicate Sysmon System or EventData blocks")
        system = next((child for child in element if _tag(child) == "System"), None)
        event_data = next((child for child in element if _tag(child) == "EventData"), None)
        if system is not None:
            if strict and len({_tag(child).casefold() for child in system}) != len(system):
                raise ValueError("Duplicate Sysmon System fields")
            sys_fields = {_tag(child): child for child in system}
            provider = sys_fields.get("Provider")
            event_id = sys_fields.get("EventID")
            if provider is not None and provider.get("Name", "").lower() == "microsoft-windows-sysmon" and event_id is not None:
                fields = {}
                if event_data is not None:
                    seen_fields = set()
                    for child in event_data:
                        if _tag(child) == "Data" and child.get("Name"):
                            name = child.get("Name")
                            if strict and name.casefold() in seen_fields:
                                raise ValueError(f"Duplicate Sysmon EventData field: {name}")
                            seen_fields.add(name.casefold())
                            fields[child.get("Name")] = child.text or ""
                fields["EventID"] = event_id.text or ""
                record_id = sys_fields.get("EventRecordID")
                time_created = sys_fields.get("TimeCreated")
                computer = sys_fields.get("Computer")
                yield {
                    "event_id": int(event_id.text),
                    "record_id": record_id.text if record_id is not None else None,
                    "time_utc": time_created.get("SystemTime") if time_created is not None else None,
                    "computer": computer.text if computer is not None else None,
                    "fields": fields,
                }
        element.clear()
        root.clear()


@dataclass
class CompiledRule:
    title: str
    rule_id: str | None
    predicate: object
    event_id: int = 1


def _predicate(node):
    from sigma.conditions import ConditionAND, ConditionOR, ConditionNOT, ConditionFieldEqualsValueExpression
    from sigma.types import SigmaBool, SigmaCasedString, SigmaNull, SigmaNumber, SigmaString

    if isinstance(node, ConditionAND):
        terms = [_predicate(part) for part in node.args]
        return lambda fields: all(term(fields) for term in terms)
    if isinstance(node, ConditionOR):
        terms = [_predicate(part) for part in node.args]
        return lambda fields: any(term(fields) for term in terms)
    if isinstance(node, ConditionNOT):
        if len(node.args) != 1:
            raise ValueError("unsupported Sigma NOT expression")
        term = _predicate(node.args[0])
        return lambda fields: not term(fields)
    if not isinstance(node, ConditionFieldEqualsValueExpression) or not node.field:
        raise ValueError(f"unsupported Sigma condition node: {type(node).__name__}")
    field = node.field.lower()
    value = node.value
    if isinstance(value, SigmaString):
        if value.contains_placeholder():
            raise ValueError("Sigma placeholders require a configured backend")
        flags = re.DOTALL if isinstance(value, SigmaCasedString) else re.DOTALL | re.IGNORECASE
        pattern = re.compile(str(value.to_regex().regexp), flags)
        return lambda fields: field in fields and pattern.fullmatch(str(fields[field])) is not None
    if isinstance(value, SigmaNumber):
        return lambda fields: field in fields and str(fields[field]) == str(value.number)
    if isinstance(value, SigmaBool):
        return lambda fields: field in fields and str(fields[field]).lower() == str(value.boolean).lower()
    if isinstance(value, SigmaNull):
        return lambda fields: field not in fields or fields[field] is None
    raise ValueError(f"unsupported Sigma value type: {type(value).__name__}")


def load_sigma_rules(paths: list[Path]) -> list[CompiledRule]:
    return _compile_rules(paths, WINDOWS_EVENT_IDS)


def load_debugger_rules(paths: list[Path]) -> list[CompiledRule]:
    """Separate native call/return records from every Sysmon logsource."""
    return _compile_rules(paths, {"peguard_api_return": -1})


def _compile_rules(paths: list[Path], categories: dict[str, int]) -> list[CompiledRule]:
    if not paths:
        raise ValueError("at least one Sigma rule file is required")
    try:
        from sigma.collection import SigmaCollection
        from sigma.exceptions import SigmaError
    except ImportError as exc:
        raise RuntimeError("Sigma requested but pysigma is not installed") from exc
    compiled = []
    for path in paths:
        try:
            collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8-sig"))
        except SigmaError as exc:
            raise ValueError(f"Invalid Sigma rule in {path}: {exc}") from exc
        for rule in collection.rules:
            source = rule.logsource
            event_id = categories.get(source.category)
            if source.product != "windows" or event_id is None:
                raise ValueError(f"unsupported Sigma logsource in {path}: {source}")
            try:
                conditions = [_predicate(condition.parse()) for condition in rule.detection.parsed_condition]
            except SigmaError as exc:
                raise ValueError(f"Invalid Sigma condition in {path}: {exc}") from exc
            if not conditions:
                raise ValueError(f"rule has no detection condition: {path}")
            compiled.append(CompiledRule(
                title=rule.title,
                rule_id=str(rule.id) if rule.id else None,
                predicate=lambda fields, conditions=conditions: any(term(fields) for term in conditions),
                event_id=event_id,
            ))
    return compiled


def iter_event_matches(events, rules: list[CompiledRule]):
    """Yield the matches for each Sysmon event, including events with no matches."""
    by_event = {}
    for rule in rules:
        by_event.setdefault(rule.event_id, []).append(rule)
    for event in events:
        relevant_rules = by_event.get(event["event_id"])
        if not relevant_rules:
            yield []
            continue
        matches = []
        fields = {key.lower(): value for key, value in event["fields"].items()}
        for rule in relevant_rules:
            if rule.predicate(fields):
                matches.append({
                    "rule_title": rule.title,
                    "rule_id": rule.rule_id,
                    "event_record_id": event["record_id"],
                    "time_utc": event["time_utc"],
                    "process_guid": event["fields"].get("ProcessGuid"),
                    "image": event["fields"].get("Image"),
                    "event_id": event["event_id"],
                })
        yield matches


def scan_events(events_path: Path, rules: list[CompiledRule]):
    for matches in iter_event_matches(iter_sysmon_xml(events_path), rules):
        yield from matches
