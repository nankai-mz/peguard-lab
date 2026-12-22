"""Read-only adapters for the archived course observations. Never emit Sysmon XML."""

from pathlib import PureWindowsPath
import re


def procmon_fields(row):
    """Return (Sigma category, fields). Image basenames are not full image paths."""
    if row["Result"] != "SUCCESS":
        return None
    op, path, detail = row["Operation"], row["Path"], row["Detail"]
    actor = PureWindowsPath(row["Process Name"]).name
    if not actor or not path:
        return None
    # Procmon exports only a basename. Supply the separator for suffix tests.
    image = "\\" + actor
    if op == "Process Create":
        match = re.search(r"(?:^|, )Command line: (.*)", detail, re.S)
        fields = {"ParentImage": image, "Image": path}
        if match:
            fields["CommandLine"] = match[1]
        return "process_creation", fields
    if op == "CreateFile" and "Non-Directory File" in detail and re.search(
            r"(?:^|, )OpenResult: Created(?:,|$)", detail):
        return "file_event", {"Image": image, "TargetFilename": path}
    if op == "RegSetValue":
        fields = {"Image": image, "TargetObject": path}
        if ", Data: " in detail:
            fields["Details"] = detail.split(", Data: ", 1)[1]
        return "registry_set", fields
    return None


def debugger_pairs(events, pid):
    """Pair observed API calls and returns within one native run, never across runs."""
    config = events[0]
    if config["kind"] != "run_configuration" or not pid:
        raise ValueError("expected a configured native run")
    calls = {}
    module = None
    for index, event in enumerate(events, 1):
        if event["event"] != index:
            raise ValueError("non-contiguous native event sequence")
        if event["pid"] != pid:
            continue
        if event["kind"] == "sample_dll_loaded":
            module = event["path"]
        elif event["kind"] == "api_call":
            calls[index] = event
        elif event["kind"] == "api_return":
            call = calls.pop(event["call_event"], None)
            if not call or (call["api"], call["tid"]) != (event["api"], event["tid"]):
                raise ValueError("inconsistent native call/return pair")
            fields = {"Image": config["executable"], "Api": call["api"],
                      "Result": event["result_signed"]}
            if call["api"] in ("OpenMutexA", "CreateMutexA"):
                fields["HandleReturned"] = int(event["result_signed"] != 0)
                if "name" in call:
                    fields["MutexName"] = call["name"]
            if module:
                fields["LoadedModule"] = module
            for key, field in (("address", "Address"), ("port", "Port"), ("url", "Url"),
                               ("source", "Source"), ("effective_destination", "EffectiveDestination"),
                               ("service_name", "ServiceName"), ("start_type", "StartType")):
                if key in call:
                    fields[field] = call[key]
            yield call, event, fields
