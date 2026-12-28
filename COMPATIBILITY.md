# Compatibility

This page is written by a scheduled check (`.github/workflows/compatibility.yml`). Do not edit it by hand.

For each Windows build below, the check downloads that build's `termsrv.dll` from Microsoft and runs the engine's patch search on a private copy of it. **"All patches found" means the search succeeded; it is not a live multi-session test on that build.** x64 only.

## Released Windows versions

The newest `termsrv.dll` known for each version.

| Windows version | termsrv.dll | Patch search | Notes |
|---|---|---|---|
| Windows 11 26H2 | 10.0.26100.10248 | ✅ all patches found |  |
| Windows 11 26H1 | 10.0.28000.3779 | ✅ all patches found |  |
| Windows 11 25H2 | 10.0.26100.10248 | ✅ all patches found |  |
| Windows 11 24H2 | 10.0.26100.10248 | ✅ all patches found |  |
| Windows 11 23H2 | 10.0.22621.6783 | ✅ all patches found | the index lists 10.0.22621.6630; Microsoft serves 10.0.22621.6783 |
| Windows 11 22H2 | 10.0.22621.6060 | ✅ all patches found |  |
| Windows 11 21H2 | 10.0.22000.3260 | ✅ all patches found |  |
| Windows 10 22H2 | 10.0.19041.5678 | ✅ all patches found |  |
| Windows 10 21H2 (LTSC 2021) | 10.0.19041.7940 | ✅ all patches found |  |
| Windows 10 1809 (LTSC 2019) | 10.0.17763.9623 | ✅ all patches found |  |

## Insider Preview

The newest build of each Insider branch seen in the last 60 days. The index sometimes lists only a build's base `termsrv.dll`, not the one a later update replaces it with, so treat this as an early warning, not a guarantee.

| Insider build | termsrv.dll | Patch search | Notes |
|---|---|---|---|
| Insider 29728.1002 | 10.0.29728.1002 | ✅ all patches found |  |
| Insider 29716.1013 | 10.0.29716.1001 | ✅ all patches found |  |
| Insider 29712.1000 | 10.0.29712.1000 | ✅ all patches found |  |
| Insider 28120.3722 | 10.0.28000.7 | ❔ not checked | Microsoft's server does not have this file (often a build's base file that a later update replaces) |
| Insider 28020.3805 | 10.0.28000.7 | ❔ not checked | Microsoft's server does not have this file (often a build's base file that a later update replaces) |
| Insider 26340.10280 | 10.0.26100.6 | ❔ not checked | Microsoft's server does not have this file (often a build's base file that a later update replaces) |
| Insider 26320.10270 | 10.0.26100.6 | ❔ not checked | Microsoft's server does not have this file (often a build's base file that a later update replaces) |
| Insider 26220.9836 | 10.0.26100.6 | ❔ not checked | Microsoft's server does not have this file (often a build's base file that a later update replaces) |

Build lists come from [Winbindex](https://winbindex.m417z.com/) (used as an index only). Every file is downloaded from Microsoft's symbol server and checked against the listed SHA-256. When Microsoft serves a newer file of the same branch instead, that file is tested and the Notes column says so.

