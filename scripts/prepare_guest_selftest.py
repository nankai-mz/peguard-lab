"""Attach the benign v2 kit and snapshot the stopped, isolated clone only."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
VMROOT = ROOT.parent / "VMs" / "PEGuard-Isolated"
VMX = VMROOT / "Win10-Malware-Lab.vmx"
ALIAS = Path("D:/PEGuard-Isolated/Win10-Malware-Lab.vmx")
VMRUN = Path("D:/VMware/vmrun.exe")
SNAPSHOT = "PEGuard before Sysmon v2 2026-10-12"


def run_vmrun(*arguments):
    result = subprocess.run([str(VMRUN), "-T", "ws", *arguments],
        capture_output=True, text=True, errors="replace", timeout=60)
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    return result.stdout.strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_stopped():
    running = run_vmrun("list")
    for line in running.splitlines()[1:]:
        if line.strip() and Path(line.strip()).resolve() == VMX.resolve():
            raise RuntimeError("Power off PEGuard-Isolated before changing its CD or snapshot")
    if list(VMROOT.glob("*.vmss")):
        raise RuntimeError("Suspended state is present; resume and shut down the clone first")
    return running


def isolation(vmx):
    from peguard.vmware import read_vmx
    settings = read_vmx(vmx)
    if any(key.startswith("ethernet") and key.endswith(".present") and value.upper() == "TRUE"
           for key, value in settings.items()):
        raise RuntimeError("Virtual NIC must be absent")
    if settings.get("sharedfolder.maxnum") != "0" or any(
            key.startswith("sharedfolder") and key.endswith(".enabled") and value.upper() == "TRUE"
            for key, value in settings.items()):
        raise RuntimeError("Host shared folders must be disabled")
    for key in ("isolation.tools.copy.disable", "isolation.tools.paste.disable",
                "isolation.tools.dnd.disable", "isolation.tools.hgfs.disable"):
        if settings.get(key, "").upper() != "TRUE":
            raise RuntimeError(f"Isolation flag missing: {key}")
    if settings.get("sata0:1.devicetype") != "cdrom-image":
        raise RuntimeError("Expected existing ISO CD drive")
    return settings


def main():
    sys.path.insert(0, str(ROOT / "src"))
    if ALIAS.resolve() != VMX.resolve() or VMROOT.resolve().name != "PEGuard-Isolated":
        raise RuntimeError("ASCII alias must resolve to the intended workspace clone")
    original = ROOT.parent / "VMs" / "Win10-Malware-Lab" / "Win10-Malware-Lab.vmx"
    original_digest = digest(original)
    running = check_stopped()
    isolation(VMX)
    source = ROOT / "guest-kit-v2.iso"
    destination = VMROOT / source.name
    if not source.is_file():
        raise RuntimeError("Build guest-kit-v2.iso first")
    if destination.exists() and digest(destination) != digest(source):
        raise RuntimeError("Clone already has a different v2 ISO; do not overwrite attached media")
    if not destination.exists():
        shutil.copyfile(source, destination)
    if digest(destination) != digest(source):
        raise RuntimeError("Copied ISO checksum mismatch")
    backup = VMROOT / "Win10-Malware-Lab.vmx.before-smoke-v2.bak"
    if not backup.exists():
        with backup.open("xb") as stream:
            stream.write(VMX.read_bytes())
    check_stopped()
    text = VMX.read_bytes().decode("ascii")
    updated, count = re.subn(r'(?m)^sata0:1.fileName = "[^"]*"\r?$',
                            'sata0:1.fileName = "guest-kit-v2.iso"', text)
    if count != 1:
        raise RuntimeError("Expected exactly one CD image setting")
    if updated != text:
        temporary = VMROOT / "vmx-smoke-v2.tmp"
        with temporary.open("xb") as stream:
            stream.write(updated.encode("ascii"))
        temporary.replace(VMX)
    # VMware manages disk references. Never overwrite the VMX after snapshotting.
    existing = run_vmrun("listSnapshots", str(ALIAS))
    created = SNAPSHOT not in existing.splitlines()
    if created:
        check_stopped()
        run_vmrun("snapshot", str(ALIAS), SNAPSHOT)
    settings = isolation(VMX)
    snapshots = run_vmrun("listSnapshots", str(ALIAS))
    if SNAPSHOT not in snapshots.splitlines():
        raise RuntimeError("Expected self-test snapshot is missing")
    if digest(original) != original_digest:
        raise RuntimeError("Original VMX changed during preparation")
    report = {
        "time_utc": datetime.now(timezone.utc).isoformat(), "vmx": str(VMX),
        "running_before": running, "snapshot": SNAPSHOT, "snapshot_created": created,
        "snapshot_output": snapshots, "cd_image": settings["sata0:1.filename"],
        "iso_sha256": digest(destination), "iso_size": destination.stat().st_size,
        "vmx_backup": str(backup), "original_vmx_sha256": original_digest,
        "original_vmx_unchanged": True, "network_present": False,
        "host_sharing_clipboard_dragdrop_disabled": True,
        "guest_execution": "pending user execution; VM not started by this script",
    }
    output = ROOT / "results" / "dynamic-v2"
    output.mkdir(parents=True, exist_ok=True)
    (output / "preparation.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                                           encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
