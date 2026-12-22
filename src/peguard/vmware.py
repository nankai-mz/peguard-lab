"""Read-only VMware inventory with a temporary ASCII alias for Unicode paths."""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import shutil


def read_vmx(path: Path) -> dict[str, str]:
    if path.suffix.lower() != ".vmx" or not path.is_file():
        raise ValueError("expected an existing .vmx file")
    settings = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = re.match(r'^\s*([A-Za-z0-9_.:]+)\s*=\s*"(.*)"\s*$', line)
        if match:
            settings[match.group(1).lower()] = match.group(2)
    return settings


@contextmanager
def ascii_alias(directory: Path):
    """Map a drive temporarily; vmrun cannot open non-ASCII VMX paths here."""
    if os.name != "nt":
        raise RuntimeError("VMware vmrun adapter currently supports Windows hosts only")
    if not directory.is_dir():
        raise ValueError(f"VM directory does not exist: {directory}")
    occupied = {drive[0].upper() for drive in os.listdrives()} if hasattr(os, "listdrives") else set()
    letter = next((ch for ch in "ZYXWVUTSRQP" if ch not in occupied and not Path(f"{ch}:/").exists()), None)
    if letter is None:
        raise RuntimeError("no free drive letter for VMware path alias")
    drive = f"{letter}:"
    created = subprocess.run(["subst.exe", drive, str(directory)], capture_output=True, text=True)
    if created.returncode != 0:
        raise RuntimeError(f"unable to create temporary drive alias: {created.stderr.strip()}")
    try:
        yield Path(f"{drive}/")
    finally:
        subprocess.run(["subst.exe", drive, "/D"], capture_output=True, text=True, check=True)


def inspect_vm(vmx: Path, vmrun: Path | None = None) -> dict:
    if vmrun is None:
        candidates = [Path(os.environ[key]) / "VMware/VMware Workstation/vmrun.exe"
                      for key in ("ProgramFiles(x86)", "ProgramFiles") if key in os.environ]
        found = shutil.which("vmrun.exe")
        if found:
            candidates.append(Path(found))
        vmrun = next((path for path in candidates if path.is_file()), None)
        if vmrun is None:
            raise ValueError("vmrun.exe not found, specify --vmrun")
    settings = read_vmx(vmx)
    if not vmrun.is_file():
        raise ValueError(f"vmrun executable does not exist: {vmrun}")
    hgfs_disabled = settings.get("isolation.tools.hgfs.disable", "").upper() == "TRUE"
    shared = any(
        key.startswith("sharedfolder") and key.endswith(".enabled") and value.upper() == "TRUE"
        for key, value in settings.items()
    )
    writable_share = any(
        key.startswith("sharedfolder") and key.endswith(".writeaccess") and value.upper() == "TRUE"
        for key, value in settings.items()
    )
    network = settings.get("ethernet0.connectiontype", "unknown")
    network_attached = any(
        re.fullmatch(r"ethernet\d+\.present", key) and value.upper() == "TRUE"
        for key, value in settings.items()
    )
    external_media_attached = any(
        re.fullmatch(r"(?:sata|ide|scsi)\d+:\d+\.present", key)
        and value.upper() == "TRUE"
        and settings.get(key.removesuffix(".present") + ".devicetype", "").lower() == "cdrom-image"
        for key, value in settings.items()
    )
    with ascii_alias(vmx.parent) as alias:
        result = subprocess.run(
            [str(vmrun), "-T", "ws", "listSnapshots", str(alias / vmx.name)],
            capture_output=True, text=True, errors="replace", timeout=30,
        )
    return {
        "vmx": str(vmx.resolve()),
        "display_name": settings.get("displayname", vmx.stem),
        "guest_os": settings.get("guestos"),
        "network_type": network,
        "network_attached": network_attached,
        "external_media_attached": external_media_attached,
        "usb_controller_present": any(
            settings.get(key, "FALSE").upper() == "TRUE"
            for key in ("usb.present", "ehci.present", "usb_xhci.present")
        ),
        "hgfs_disabled": hgfs_disabled,
        "shared_folder_enabled": shared,
        "writable_share_enabled": writable_share,
        "clipboard_disabled": settings.get("isolation.tools.copy.disable", "FALSE").upper() == "TRUE"
                              and settings.get("isolation.tools.paste.disable", "FALSE").upper() == "TRUE",
        "drag_drop_disabled": settings.get("isolation.tools.dnd.disable", "FALSE").upper() == "TRUE",
        "suspended_state_files": bool(list(vmx.parent.glob("*.vmss"))),
        "vmrun_accessible": result.returncode == 0,
        "snapshot_output": result.stdout.strip() if result.returncode == 0 else None,
        "vmrun_error": result.stderr.strip() if result.returncode else None,
        "basic_isolation_checks_passed": (
            result.returncode == 0 and not network_attached and not external_media_attached
            and hgfs_disabled and not shared and not writable_share
            and settings.get("isolation.tools.copy.disable", "FALSE").upper() == "TRUE"
            and settings.get("isolation.tools.paste.disable", "FALSE").upper() == "TRUE"
            and settings.get("isolation.tools.dnd.disable", "FALSE").upper() == "TRUE"
            and not list(vmx.parent.glob("*.vmss"))
        ),
    }
