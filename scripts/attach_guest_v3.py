"""Attach existing v3 media to the stopped workspace clone; never touch the original VM."""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import uuid

from prepare_guest_selftest import ALIAS, ROOT, VMROOT, VMX, check_stopped, isolation, run_vmrun


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_clone_stopped():
    running = check_stopped()
    # Workstation's VIX inventory may omit a VM started through a path alias.
    # Refuse updates when VMware holds any clone lock, even if `vmrun list` omits it.
    if list(VMROOT.glob("*.lck")):
        raise RuntimeError("VMware locks are present; completely shut down the clone before changing media")
    return running


def main():
    sys.path.insert(0, str(ROOT / "src"))
    if ALIAS.resolve() != VMX.resolve() or VMROOT.resolve().name != "PEGuard-Isolated":
        raise RuntimeError("Alias must identify the intended workspace clone")
    running_before = check_clone_stopped()
    settings = isolation(VMX)
    if settings.get("checkpoint.vmstate", "") or settings.get("sata0:1.present", "").upper() != "TRUE":
        raise RuntimeError("Clone must be shut down with its existing CD device present")
    if settings.get("sata0:1.startconnected", "").upper() != "TRUE":
        raise RuntimeError("Existing CD must be configured to connect at power-on")
    deployment = json.loads((ROOT / "results/dynamic-v3/deployment.json").read_text(encoding="utf-8-sig"))
    iso = VMROOT / "guest-kit-v3.iso"
    expected = deployment["iso_sha256"]
    if digest(iso) != expected or digest(ROOT / iso.name) != expected:
        raise RuntimeError("V3 ISO checksum mismatch")
    snapshots_before = run_vmrun("listSnapshots", str(ALIAS))
    if "PEGuard before Sysmon v2 2026-10-12" not in snapshots_before.splitlines():
        raise RuntimeError("Existing self-test snapshot is missing")
    original = ROOT.parent / "VMs/Win10-Malware-Lab/Win10-Malware-Lab.vmx"
    original_before = digest(original)
    before = VMX.read_bytes()
    updated, count = re.subn(
        rb'(?m)^(sata0:1.fileName\s*=\s*)"[^"\r\n]*"(\r?)$',
        rb'\1"guest-kit-v3.iso"\2', before,
    )
    if count != 1:
        raise RuntimeError("Expected exactly one CD filename setting")
    backup = VMROOT / "Win10-Malware-Lab.vmx.before-v3-media.bak"
    if not backup.exists():
        with backup.open("xb") as stream:
            stream.write(before)
            stream.flush()
            os.fsync(stream.fileno())
    if updated != before:
        check_clone_stopped()
        if VMX.read_bytes() != before:
            raise RuntimeError("Clone configuration changed during preflight; retry")
        temporary = VMROOT / ("vmx-v3-media-" + uuid.uuid4().hex + ".tmp")
        if temporary.parent.resolve() != VMROOT.resolve():
            raise RuntimeError("Temporary configuration escaped the workspace clone")
        try:
            with temporary.open("xb") as stream:
                stream.write(updated)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.replace(VMX)
        finally:
            if temporary.exists():
                temporary.unlink()
    verified = isolation(VMX)
    if verified["sata0:1.filename"] != iso.name or VMX.read_bytes() != updated:
        raise RuntimeError("Clone CD update verification failed")
    snapshots_after = run_vmrun("listSnapshots", str(ALIAS))
    if snapshots_after != snapshots_before:
        raise RuntimeError("Snapshot inventory changed unexpectedly")
    report = {
        "time_utc": datetime.now(timezone.utc).isoformat(),
        "vmx": str(VMX), "alias_vmx": str(ALIAS), "running_before": running_before,
        "cd_image_before": settings["sata0:1.filename"], "cd_image_after": iso.name,
        "iso_sha256": expected, "vmx_backup": str(backup),
        "vmx_sha256_before": hashlib.sha256(before).hexdigest(), "vmx_sha256_after": digest(VMX),
        "change_scope": "CD filename only in stopped isolated clone",
        "network_device_present": False, "host_sharing_clipboard_dragdrop_disabled": True,
        "snapshots_unchanged": True, "snapshot_output": snapshots_after,
        "original_vmx_unchanged_during_attachment": digest(original) == original_before,
        "original_vmx_written_by_script": False, "guest_execution": "pending user execution",
    }
    output = ROOT / "results/dynamic-v3/media-attachment.json"
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
