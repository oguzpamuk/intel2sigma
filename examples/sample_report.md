# Operation Paper Lantern: A Loader Campaign Against Logistics Firms

*This is a fictional report written for testing intel2sigma. All indicators are made up and use documentation address ranges.*

## Summary

Since October we have tracked a financially motivated cluster we call Paper Lantern. The group sends invoice-themed phishing emails to logistics companies in Europe. The attachment is an ISO image that contains a shortcut file and a hidden DLL. Once the victim opens the shortcut, a loader we named LANTERNDROP is executed and establishes persistence before pulling a second stage.

More background on the abused binaries is available from Microsoft at https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/rundll32 and the technique is described by MITRE at https://attack.mitre.org/techniques/T1218/011/.

## Initial access

The phishing emails carry an attachment named `Invoice_2291.iso`. When mounted, the victim sees a single shortcut, `Invoice.lnk`. The shortcut runs the following command:

```
C:\Windows\System32\rundll32.exe lantern.dll,StartW
```

The DLL export `StartW` decrypts an embedded configuration and copies the DLL to `C:\ProgramData\LanternSvc\lantern.dll`.

## Persistence

LANTERNDROP creates a scheduled task named `LanternUpdate` that runs every 15 minutes:

```
schtasks.exe /create /tn "LanternUpdate" /tr "rundll32.exe C:\ProgramData\LanternSvc\lantern.dll,StartW" /sc minute /mo 15 /f
```

It also writes a Run key value named `LanternSvc` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.

## Defense evasion

Before contacting its server, the loader adds a Microsoft Defender exclusion for its working directory with PowerShell:

```
powershell.exe -NoProfile -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath 'C:\ProgramData\LanternSvc'"
```

The operators also make heavy use of PowerShell throughout the intrusion, and in some cases they appeared to move laterally, although we could not recover the exact commands.

## Command and control

The loader communicates over HTTPS with `cdn-lantern-update[.]com` and falls back to the IP address 203.0.113.45. The second stage is downloaded from `hxxps://cdn-lantern-update[.]com/assets/font.woff2`. The implant creates a named pipe `\\.\pipe\lantern_ipc_7f3` for communication between its modules.

## Indicators of compromise

| Type | Value |
|---|---|
| SHA256 (lantern.dll) | 3f1a9c0d5e7b2a4486d0c1e9f7a3b5d2c4e6f8a0b1c3d5e7f9a1b3c5d7e9f0a2 |
| SHA256 (Invoice_2291.iso) | a7c4e1f8b2d5093c6e8f1a4b7d0c3e6f9a2b5d8c1e4f7a0b3c6d9e2f5a8b1c4d |
| MD5 (lantern.dll) | 9e107d9d372bb6826bd81d3542a419d6 |
| Domain | cdn-lantern-update[.]com |
| Domain | lantern-telemetry[.]net |
| IP | 203.0.113.45 |
| IP | 198.51.100.23 |
| URL | hxxps://cdn-lantern-update[.]com/assets/font.woff2 |
