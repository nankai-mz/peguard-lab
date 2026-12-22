PEGuard isolated VM benign Sysmon smoke test

1. Power off the PEGuard-Isolated VM. Attach guest-kit.iso to its virtual CD/DVD
   drive, then boot and sign in. Keep the virtual network disconnected.
2. In an elevated PowerShell inside the guest, run from the CD drive:
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\guest-install-and-smoke.ps1
   Replace D: with the guest CD drive letter if needed.
3. The script checks the Microsoft signature, installs Sysmon if missing,
   launches and closes Notepad, then writes C:\peguard-sysmon-events.xml.
4. Transfer that XML out through a controlled offline path. Disconnect the
   virtual CD/DVD drive before using the VM for any unknown samples. Never
   enable a host shared folder while running unknown samples.

This is a functional test, not malware detection validation.
