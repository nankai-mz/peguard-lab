"""Harden a copied VMware lab VM without changing the source VM.

Usage: python scripts/prepare_vm_clone.py SOURCE.vmx CLONE.vmx
The clone must already be a complete, powered-off file copy.
"""

import argparse
from pathlib import Path
import shutil


REMOVE_PREFIXES = (
    b"displayname", b"uuid.", b"vc.uuid", b"ethernet0.",
    b"sharedfolder", b"isolation.tools.", b"checkpoint.vmstate",
    b"sata0:1.",
)
HARDENED = (
    b'displayName = "PEGuard-Isolated"\n'
    b'ethernet0.present = "FALSE"\n'
    b'ethernet0.connectionType = "hostonly"\n'
    b'ethernet0.startConnected = "FALSE"\n'
    b'sharedFolder.maxNum = "0"\n'
    b'isolation.tools.copy.disable = "TRUE"\n'
    b'isolation.tools.paste.disable = "TRUE"\n'
    b'isolation.tools.dnd.disable = "TRUE"\n'
    b'isolation.tools.hgfs.disable = "TRUE"\n'
    b'checkpoint.vmState = ""\n'
    b'sata0:1.present = "FALSE"\n'
    b'sata0:1.startConnected = "FALSE"\n'
)


def prepare(source: Path, clone: Path) -> dict:
    source = source.resolve(strict=True)
    clone = clone.resolve(strict=True)
    if source == clone or source.parent == clone.parent:
        raise ValueError("source and clone VMX must be in separate directories")
    if clone.parent.name != "PEGuard-Isolated":
        raise ValueError("clone directory must be named PEGuard-Isolated")
    if not source.is_file() or not clone.is_file() or clone.suffix.lower() != ".vmx":
        raise ValueError("both source and clone must be existing VMX files")
    if not list(clone.parent.glob("*.vmdk")):
        raise ValueError("clone has no VMDK files")
    backup = clone.with_suffix(".vmx.pre-peguard.bak")
    if backup.exists():
        raise ValueError("clone was already prepared; refusing to overwrite its backup")
    shutil.copy2(clone, backup)
    original = clone.read_bytes()
    kept = [line for line in original.splitlines(keepends=True)
            if not line.lstrip().lower().startswith(REMOVE_PREFIXES)]
    clone.write_bytes(b"".join(kept).rstrip(b"\r\n") + b"\n" + HARDENED)
    state_backup = clone.parent / "clone-state-backup"
    moved = []
    for candidate in clone.parent.iterdir():
        if candidate.is_file() and candidate.suffix.lower() in {".vmss", ".vmem"} and "Snapshot" not in candidate.name:
            state_backup.mkdir(exist_ok=True)
            destination = state_backup / candidate.name
            if destination.exists():
                raise ValueError(f"state backup already contains {candidate.name}")
            candidate.replace(destination)
            moved.append(candidate.name)
    return {"clone_vmx": str(clone), "vmx_backup": str(backup), "moved_suspend_files": moved}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("clone", type=Path)
    args = parser.parse_args()
    print(prepare(args.source, args.clone))
