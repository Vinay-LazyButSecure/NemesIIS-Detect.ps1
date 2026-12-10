# NemesIIS (CVE-2026-142748) Detection Script

Read-only PowerShell script that checks whether a Windows endpoint is exposed to
**NemesIIS (CVE-2026-142748)**, a critical (CVSS 9.8) pre-authentication remote code
execution flaw in classic ASP.NET on .NET Framework, reachable through IIS.
Microsoft released fixes on December 8, 2026.

> ⚠️ This is a screening tool, not proof that a device is safe. Test it in your own environment first.

![Before and after test](images/NemesIIS-Before-After.png)

## What it checks

| Check | How |
|---|---|
| Windows version and full build | Registry (`DisplayVersion`, `CurrentBuild.UBR`) |
| IIS installed / running | `IIS-WebServer` feature and `W3SVC` service |
| ASP.NET enabled | `IIS-ASPNET*` features |
| Fix installed | KB via `Get-HotFix` **and** `System.Web.dll` file version |
| Restart pending | Windows Update / CBS reboot flags |

The script **changes nothing** on the device. It logs to `C:\Temp\NemesIIS\NemesIIS-Detect.log`.

## Results

| Result | Meaning | Exit code |
|---|---|---|
| 🟢 NOT EXPOSED | Fix installed and active | 0 |
| 🟡 EXPOSED UNTIL RESTART | Fix installed, restart pending | 1 |
| 🔴 POTENTIALLY EXPOSED | IIS + ASP.NET enabled, fix missing | 1 |
| LOW RISK | IIS not installed (patch still recommended) | 0 |
| UNKNOWN | IIS installed, Windows version not in patch map | 1 |
| REVIEW | IIS installed, ASP.NET not detected, fix missing | 1 |

## How to run

**Manually** (PowerShell as Administrator):

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\NemesIIS-Detect.ps1
```

**Intune Remediations**

1. Devices → Scripts and remediations → Remediations → Create
2. Detection script: `NemesIIS-Detect.ps1`
3. Run this script using the logged-on credentials: **No** (runs as SYSTEM)
4. Run script in 64-bit PowerShell: **Yes**
5. Assign to a device group and check the *Pre-remediation detection output* column.

## Supported versions

| Windows version | Update | Fixed System.Web.dll |
|---|---|---|
| Windows 11 24H2 | KB5137282 | 4.8.9366.0 |
| Windows 11 25H2 | KB5137282 | 4.8.9366.0 |
| Windows 11 26H1 / 26H2 | Not yet confirmed (reports UNKNOWN if IIS is installed) | — |

To add a version, confirm the KB in Microsoft's advisory for CVE-2026-142748 and add it to `$PatchMap`.

## Remediation

Full guidance is in the comments at the top of the script. In short:

1. **Patch.** Install the December 2026 .NET Framework cumulative update for your Windows version.
2. **Restart.** The fix is not active until the device restarts.
3. **Remove IIS** where it isn't needed:
   ```powershell
   Disable-WindowsOptionalFeature -Online -FeatureName IIS-WebServerRole -NoRestart
   ```
4. If IIS was internet-facing before patching, check for signs of compromise
   (unexpected `.aspx` files in web folders, unusual child processes of `w3wp.exe`).

## Testing

To test on a lab VM (not a production device), turn on IIS with ASP.NET:

```powershell
Enable-WindowsOptionalFeature -Online -All -NoRestart -FeatureName IIS-WebServerRole, IIS-WebServer, IIS-ASPNET45
```

Run the script, then remove IIS again with the command above.

## Notes

- On Windows 11, the registry `ProductName` still says "Windows 10". This is a known Windows quirk; use the build number (22000 or higher = Windows 11).
- `Get-HotFix` can miss .NET cumulative updates, which is why the script also checks the file version.

## Disclaimer

Provided as-is, without warranty. Review and test before use in your environment.
