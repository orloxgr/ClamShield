# Defender service controls

Settings → System Integration → Windows Security → Defender services contains
independent, opt-in choices for `WdNisSvc`, `WinDefend` and `MDCoreSvc`.
All three choices default to off. These controls are separate from pausing
Defender's scanning preferences.

A selected choice requests that the service stop and its startup type become
Disabled. ClamShield verifies both properties; a saved choice alone is never
displayed as a stopped service. Requests run immediately, on ClamShield startup,
and at the configured Defender interval. This is application enforcement, not a
boot driver: if Windows restores a service while ClamShield is closed, no retry
runs until ClamShield starts again.

Protected Windows services may reject these requests even for an administrator.
The December 1, 2026 Windows 11 QA test returned service-access refusals for all
three services. Do not describe this feature as guaranteed Defender removal or
permanent disabling on Windows 11. It uses standard service management APIs;
it does not alter service ACLs, take ownership, terminate protected processes,
load a driver, or bypass Tamper Protection or PPL.

Each service's original running state, startup mode and delayed-start choice are
saved to `%ProgramData%\ClamShield\defender-services.json` before any change.
Clearing a choice restores its saved configuration. “Restore Defender” clears
all stop choices and automatic preference enforcement, restores service
configuration, and requests restoration of Defender preferences. Uninstall also
restores managed services and stops if restoration cannot be verified. Updates
retain the backup and requested choices. Failed restoration retains the backup
for a later retry; it is not reported as success.

The backup is bounded JSON data. Service names are restricted to the three fixed
names above, startup modes are validated, and data never becomes executable code.

Microsoft references:

- [Protecting anti-malware services](https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-)
- [Defender compatibility with other security products](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility)
