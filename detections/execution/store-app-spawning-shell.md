# Non-Microsoft Store App Spawning a Shell

## Title
Non-Microsoft Store App Spawning a Shell

## Goal (ADS)
Catch a Microsoft Store (packaged) app from a non-Microsoft publisher launching PowerShell or cmd, the way a malicious or backdoored Store app runs attacker-supplied commands.

## Description
Detects `powershell.exe`, `pwsh.exe` or `cmd.exe` launched by a process running from a Microsoft Store package folder (`WindowsApps`), excluding packages published by Microsoft. Attackers abuse the Store and MSIX packaging as a trusted distribution channel: the package arrives through a source users and controls trust, and the app later runs shell commands supplied by its operator to stage payloads, set up persistence or open remote access. Third-party Store apps rarely need a shell, so the unusual parent is the signal. Command-line flags are surfaced for triage but do not gate the alert, because a script can be passed through stdin and leave nothing on the command line. Inspired by eSentire's [Vinci RAT report](https://www.esentire.com/blog/vinci-rat-lives-in-the-microsoft-store) (November 2026), where a backdoored Store app delivered a PowerShell RAT.

## MITRE Mapping
- ATT&CK version: v20 (Enterprise)
- Tactic: Execution (TA0002)
- Technique: Command and Scripting Interpreter: PowerShell
- Technique ID: T1059.001 (cmd.exe children also cover T1059.003, Windows Command Shell)
- Detection Strategy: [DET0455](https://attack.mitre.org/detectionstrategies/DET0455)
- Analytic (Windows): [AN1252](https://attack.mitre.org/detectionstrategies/DET0455#AN1252)
- Telemetry: DeviceProcessEvents (the MITRE analytic uses Sysmon 1 and 7, and PowerShell 400, 403 and 4103–4106)

## Strategy Abstract (ADS)
`DeviceProcessEvents` is filtered to shell children (`powershell.exe`, `pwsh.exe`, `cmd.exe`, matched on file name or original file name so renamed copies are caught) whose parent runs from `\Program Files\WindowsApps\` or `<drive>:\WindowsApps\`. The package folder name is extracted from the parent path, and the publisher ID (the last 13 characters of the package folder name) is compared against Microsoft's two publisher IDs: `8wekyb3d8bbwe` (Microsoft Corporation) and `cw5n1h2txyewy` (Microsoft Windows). Everything else alerts. A `SuspiciousFlags` column lists encoded commands, stdin input (`-Command -`), `-NonInteractive`, hidden windows and execution policy bypass for the analyst.

## Technical Context (ADS)
Store and MSIX apps install to `C:\Program Files\WindowsApps\<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>\`. The publisher ID is a hash of the publisher in the package's signing certificate, so a third party cannot reuse Microsoft's. Microsoft's own packages do not share a name prefix (for example `MSTeams_…`, `Microsoft.WindowsTerminal_…`, `MicrosoftWindows.Client.WebExperience_…`), which is why the exclusion uses the publisher ID rather than the folder name. Electron and other script-hosting apps launch shells through their runtime (Node's `child_process`, for example), so the shell's parent is the app's own executable inside the package folder. Malicious use typically looks like PowerShell with `-NoProfile -NonInteractive` and either `-EncodedCommand` or `-Command -` (script piped through stdin), followed by scheduled task creation, outbound connections from `powershell.exe`, and files written to ProgramData or `%TEMP%`.

## Blind Spots and Assumptions (ADS)
- Code executed inside the app's own runtime (for example JavaScript evaluated by an Electron app) never spawns a process.
- Indirect launches that break the parent link: the app creating a scheduled task, or using WMI or COM to start the shell (the parent becomes `svchost.exe` or `WmiPrvSE.exe`).
- Other interpreters and proxies (`wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`) are not in scope.
- A helper executable dropped outside the package folder that then launches the shell.
- Unpackaged apps installed under `AppData\Local\Programs` are not Store apps and are not covered.
- A malicious package signed by Microsoft would be excluded.
- Assumes the standard package folder naming convention, with the publisher ID as the last segment.
- Assumes Defender for Endpoint process telemetry from the host.

## False Positives (ADS)
- Third-party Store developer tools, terminal emulators and IDEs that open shells by design.
- Desktop AI assistants that start local tools or servers through `cmd` or PowerShell (for example, launching tool servers with `npx`).
- Packaged apps whose updater or helper runs a PowerShell or batch script.
- Recognise them by a known publisher, the same command line across many devices, and no encoded, stdin or hidden-window flags. Exclude by publisher ID plus a command-line pattern, not the whole package, so a lookalike cannot hide behind it.

## Severity
- Medium
- Why: The parent is unusual and the pattern matches Store-app backdoors, but some legitimate third-party apps spawn shells. Escalate to High when it correlates with scheduled task creation or outbound PowerShell from the same device.

## Frequency / Lookback
- Run frequency: Every 1 hour
- Lookback period: 4 hours

## KQL Query
```kusto
// Non-Microsoft Microsoft Store (packaged) app spawning a shell
DeviceProcessEvents
| where ActionType == "ProcessCreated"
// Match on original file name too, so renamed shells are caught
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe")
    or ProcessVersionInfoOriginalFileName in~ ("PowerShell.EXE", "pwsh.dll", "Cmd.Exe")
// Store apps install to Program Files\WindowsApps, or <drive>:\WindowsApps when moved to another drive
| where InitiatingProcessFolderPath matches regex @"(?i)(\\Program Files\\WindowsApps\\|^[a-z]:\\WindowsApps\\)"
| extend PackageFolder = extract(@"(?i)\\WindowsApps\\([^\\]+)", 1, InitiatingProcessFolderPath)
// Publisher ID = hash of the signing publisher; a third party cannot reuse Microsoft's
| extend PublisherId = extract(@"_([a-z0-9]{13})$", 1, PackageFolder)
// Exclude Microsoft Corporation and Microsoft Windows packages
| where PublisherId !in~ ("8wekyb3d8bbwe", "cw5n1h2txyewy")
// Triage context only - does not gate the alert
| extend Flags = pack_array(
    iff(ProcessCommandLine matches regex @"(?i)\s[-/](e|ec|en\w*)\s", "Encoded", ""),
    iff(ProcessCommandLine matches regex @"(?i)\s[-/]c\w*\s+-(\s|$)", "StdinCommand", ""),
    iff(ProcessCommandLine matches regex @"(?i)\s[-/]noni\w*", "NonInteractive", ""),
    iff(ProcessCommandLine matches regex @"(?i)\s[-/]w\w*\s+(h\w*|1)\b", "HiddenWindow", ""),
    iff(ProcessCommandLine matches regex @"(?i)\s[-/](ep|ex\w*)\s+bypass", "ExecPolicyBypass", ""))
| extend SuspiciousFlags = strcat_array(set_difference(Flags, dynamic([""])), ", ")
| project
    DeviceId,
    Timestamp,
    ReportId,
    DeviceName,
    AccountName,
    PackageFolder,
    PublisherId,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    FileName,
    ProcessCommandLine,
    SuspiciousFlags
| order by Timestamp desc
```

## Alert Settings
- Title (max 3 variables): Store App {{InitiatingProcessFileName}} Spawned {{FileName}} on {{DeviceName}}
- Description (max 3 variables): Non-Microsoft Store package {{PackageFolder}} launched a shell. Flags: {{SuspiciousFlags}}. Command: {{ProcessCommandLine}}
- Custom Details:
  - PackageFolder: PackageFolder
  - PublisherId: PublisherId
  - SuspiciousFlags: SuspiciousFlags
  - ParentCommandLine: InitiatingProcessCommandLine

## Entity Mapping
- Account: AccountName
- Host: DeviceName
- IP: N/A
- File: FileName
- Process: ProcessCommandLine

## Validation (ADS)
| Date | Method | Environment | Result |
|------|--------|-------------|--------|
| Pending | Sideloaded test MSIX package from a non-Microsoft publisher that launches PowerShell (no Atomic Red Team test exists for this) | Lab | Not yet run |

## Recommended Actions
- Triage playbook: [Suspicious PowerShell or LOLBin Execution](https://oluwatosinogunjimi.github.io/soc-triage-trees/#suspicious-powershell)
- Identify the package from `PackageFolder` and `PublisherId`: is the app known and approved, who published it, and when was it installed (first `DeviceProcessEvents` or `DeviceFileEvents` record from that folder)?
- If `SuspiciousFlags` shows `StdinCommand` or `Encoded`, recover the script content: decode the Base64, and search `DeviceEvents` (`PowerShellCommand`) on the same `DeviceId` around the same `Timestamp`.
- Check for follow-on activity on the device: `ScheduledTaskCreated` events in `DeviceEvents`, outbound connections from `powershell.exe` in `DeviceNetworkEvents`, and new files in ProgramData or `%TEMP%`.
- Review the Store app's own network connections for unknown or newly registered domains.
- Search the estate for the same `PackageFolder` or `PublisherId` to scope other installs.
- If the publisher is unknown and the flags point to hidden or encoded execution, isolate the device, remove the package, block the domains it contacted and remove any persistence before reconnecting.

## Tuning Notes
| Date | Change | Reason |
|------|--------|--------|
| 2026-12-01 | Initial version | Baseline |
