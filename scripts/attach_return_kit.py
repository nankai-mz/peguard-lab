"""Attach the return-only ISO and permit the single inbox in a stopped clone."""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import uuid

from attach_guest_v3 import check_clone_stopped
from prepare_guest_selftest import ALIAS, ROOT, VMROOT, VMX, run_vmrun


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    sys.path.insert(0, str(ROOT / "src"))
    from peguard.vmware import read_vmx

    if ALIAS.resolve() != VMX.resolve() or VMROOT.resolve().name != "PEGuard-Isolated":
        raise RuntimeError("Alias must resolve to the intended workspace clone")
    check_clone_stopped()
    settings = read_vmx(VMX)
    if any(re.fullmatch(r"ethernet\d+\.present", key) and value.upper() == "TRUE"
           for key, value in settings.items()):
        raise RuntimeError("Virtual NIC must remain absent")
    for key in ("isolation.tools.copy.disable", "isolation.tools.paste.disable",
                "isolation.tools.dnd.disable", "isolation.tools.hgfs.disable"):
        if settings.get(key, "").upper() != "TRUE":
            raise RuntimeError(f"Unexpected preflight isolation setting: {key}")
    if (settings.get("sharedfolder.maxnum") != "1"
            or settings.get("sharedfolder0.guestname") != "PEGuardReturn"
            or settings.get("sharedfolder0.hostpath") != r"D:\PEGuard-Isolated\SelfTestReturn-c24b4df7"
            or settings.get("sharedfolder0.enabled", "").upper() != "TRUE"):
        raise RuntimeError("Expected the unique dedicated return share")
    if any(re.fullmatch(r"sharedfolder[1-9]\d*\.(enabled|present)", key)
           and value.upper() == "TRUE" for key, value in settings.items()):
        raise RuntimeError("Unexpected additional shared-folder mapping")
    inbox = VMROOT / "SelfTestReturn-c24b4df7"
    if not inbox.is_dir() or inbox.is_symlink() or inbox.is_junction() or list(inbox.iterdir()):
        raise RuntimeError("Dedicated inbox must be an ordinary empty directory")
    if (settings.get("sata0:1.filename") != "guest-kit-v3.iso"
            or settings.get("sata0:1.devicetype") != "cdrom-image"
            or settings.get("sata0:1.startconnected", "").upper() != "TRUE"
            or settings.get("checkpoint.vmstate", "")):
        raise RuntimeError("Expected a stopped clone with its v3 CD")
    evidence = ROOT / "results/guest-selftest/transfer-c24b4df7"
    build = json.loads((evidence / "return-kit-build.json").read_text(encoding="utf-8-sig"))
    iso = VMROOT / "guest-return-kit.iso"
    if digest(iso) != build["iso_sha256"] or digest(ROOT / iso.name) != build["iso_sha256"]:
        raise RuntimeError("Return ISO checksum mismatch")
    snapshots = run_vmrun("listSnapshots", str(ALIAS))
    if "PEGuard before Sysmon v2 2026-10-12" not in snapshots.splitlines():
        raise RuntimeError("Expected existing snapshot is missing")
    original = ROOT.parent / "VMs/Win10-Malware-Lab/Win10-Malware-Lab.vmx"
    original_before = digest(original)
    before = VMX.read_bytes()
    updated = before
    for key, value in ((b"sata0:1.fileName", b"guest-return-kit.iso"),
                       (b"isolation.tools.hgfs.disable", b"FALSE")):
        updated, count = re.subn(rb'(?m)^(' + re.escape(key) + rb'\s*=\s*)"[^"\r\n]*"(\r?)$',
                                 lambda match: match[1] + b'"' + value + b'"' + match[2], updated)
        if count != 1:
            raise RuntimeError(f"Expected exactly one setting: {key!r}")
    backup = evidence / "clone-before-return-media.vmx"
    with backup.open("xb") as stream:
        stream.write(before)
        stream.flush()
        os.fsync(stream.fileno())
    check_clone_stopped()
    if VMX.read_bytes() != before:
        raise RuntimeError("Clone configuration changed during preflight")
    temporary = VMROOT / ("vmx-return-" + uuid.uuid4().hex + ".tmp")
    try:
        with temporary.open("xb") as stream:
            stream.write(updated)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(VMX)
    finally:
        if temporary.exists():
            temporary.unlink()
    if VMX.read_bytes() != updated or digest(original) != original_before:
        raise RuntimeError("Configuration verification failed")
    if run_vmrun("listSnapshots", str(ALIAS)) != snapshots:
        raise RuntimeError("Snapshot inventory changed unexpectedly")
    report = {"time_utc": datetime.now(timezone.utc).isoformat(), "vmx": str(VMX),
              "change_scope": "CD filename and HGFS permission in stopped clone only",
              "cd_image": iso.name, "iso_sha256": digest(iso), "backup": str(backup),
              "vmx_sha256_before": hashlib.sha256(before).hexdigest(),
              "vmx_sha256_after": digest(VMX), "original_vmx_unchanged_during_attachment": True,
              "snapshots_unchanged": True, "snapshot_output": snapshots,
              "network_device_present": False, "clipboard_dragdrop_disabled": True,
              "shared_folder_count": 1, "share_name": "PEGuardReturn",
              "guest_copy_verified": False, "runtime_share_enable": "pending after startup"}
    (evidence / "return-media-attachment.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
