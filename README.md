# TermWrap

My rewrite of [rdpwrap](https://github.com/stascorp/rdpwrap)

[![Compatibility check](https://github.com/llccd/TermWrap/actions/workflows/compatibility.yml/badge.svg)](https://github.com/llccd/TermWrap/actions/workflows/compatibility.yml)

## Compared to original rdpwrap

1. Integrated [RDPWrapOffsetFinder](https://github.com/llccd/RDPWrapOffsetFinder), patch offsets are automatically searched, and will survive after installing updates

2. Improved SingleUserPatch which patches all two possible locations

3. Enabled camera and USB redirection for all SKUs by additional wrap of UmRdpService

4. Enabled audio recording redirection for all SKUs by additional wrap of rdpendp.dll

5. x64, x86 (Windows 10 1809 and later) and ARM64, each with TermWrap, UmWrap and EndpWrap

6. Fails safely: when a patch cannot be found or written, nothing is changed and Remote Desktop works as stock Windows. The result is written to the Application event log

7. A setup script that installs, repairs, updates and uninstalls without a reboot

## Compatibility

Does the patch search succeed on current `termsrv.dll` builds? A scheduled check keeps this table up to date.

<!-- compatibility:start -->
| Channel | Status |
|---|---|
| Released Windows 10 and 11 | ✅ 10 of 10 checked builds: all patches found |
| Insider Preview | ✅ 3 of 3 checked builds: all patches found. 5 more could not be checked |

Details per build: [COMPATIBILITY.md](COMPATIBILITY.md). This table is updated by a scheduled check; "found" means the patch search succeeded on that build's `termsrv.dll`, not that it was tested live.
<!-- compatibility:end -->

## Usage

### Install

In PowerShell:

```
irm https://raw.githubusercontent.com/llccd/TermWrap/master/setup/SetupMenu.cmd | iex
```

It asks for administrator rights, downloads the latest release and shows a menu:

```
1) Status
2) Install / repair
3) Settings
4) Uninstall
5) Update
6) Exit
```

Or download a release, put `SetupMenu.cmd` (from the `setup` folder) next to the dlls and double-click it.

Install copies the dlls for your architecture to "%ProgramFiles%\TermWrap\" and restarts the Remote Desktop service, no reboot needed. Remote Desktop sessions are disconnected for about half a minute, so run it from the console if you can. An earlier RDP Wrapper or TermWrap install is removed first (also one made by hand in "%ProgramFiles%\RDP Wrapper\"), with a backup under "%ProgramData%\TermWrap\backups". If Remote Desktop does not come back, the stock Windows service is put back.

Some release dlls need the [Visual C++ v14 Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist); the script says so when it is missing. A static build (see below) does not.

UmWrap and EndpWrap are only needed on server and home editions, Professional/Enterprise editions already has the features enabled. The script installs them there by itself; EndpWrap only from a static build.

Windows Home has no firewall rule for Remote Desktop, so after an install it works from the computer itself only. The script asks during Install whether other computers should be able to connect, and adds a rule only then; Settings has "Connections from other computers" to switch it later. Settings also has "Who may sign in over Remote Desktop" (Home has no "Remote Desktop Users" group, so only administrators can sign in until other accounts are allowed there).

For scripts: `SetupMenu.cmd -Action Status | Install | Update | CheckUpdate | Uninstall` run without questions. `-Extras All` or `-Extras None` decides about UmWrap and EndpWrap whatever the edition, `-Source <folder>` takes the dlls from that folder, `-Firewall Open` or `-Firewall Closed` adds or removes the firewall rule on Windows Home (without it nothing changes, and a new install adds none).

### Update

Choose Update in the menu, or run `SetupMenu.cmd -Action Update`. The latest release is installed when it was published after the installed build was made. Every dll carries what it was built from: its product version is the release tag (`v0.7`) for a build of exactly that tag, and `v0.7-12-gabcdef12` for any other build.

### Uninstall

Choose Uninstall in the menu, or run `SetupMenu.cmd -Action Uninstall`. It goes back to stock Windows and leaves Remote Desktop turned on.

### Event log

Each time the Remote Desktop service starts, TermWrap writes a report to the Application event log (source `TermWrap`). The setup script shows it.

| Event | Meaning |
|---|---|
| 1 | every patch applied |
| 2 | some patches not found, with the reason for each |
| 3 | the search failed, `termsrv.dll` left unpatched |
| 11, 12, 13 | the same for UmWrap |
| 22, 23 | EndpWrap could not apply its patch (it writes nothing when all is well) |

### Enable USB redirection

To enable remote desktop USB redirection, additional group policy settings are required:

`Computer Configuration\Administrative Templates\System\Device Installation\Allow remote access to the Plug and Play interface` -> Enabled

`Computer Configuration\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Device and Resource Redirection\Do not allow supported Plug and Play device redirection` -> Disabled

`Computer Configuration\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Connection Client\RemoteFX USB Device Redirection\Allow RDP redirection of other supported RemoteFX USB devices from this computer` -> Enabled

### Notes on audio recording redirection

Just like UmWrap, EndpWrap is only needed on server and home editions. It gets loaded in all applications that play/record remote audio, and may cause some tricky applications to stuck or crash.

The setup script installs it from a static build: `EndpWrap.dll` goes to the system32 folder, the x86 one to the syswow64 folder, and this registry entry is changed from `rdpendp.dll` to `EndpWrap.dll`:

`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\AudioEnumeratorDll`

On ARM64 Windows the system32 folder serves both ARM64 and x64 applications, so the `EndpWrap.dll` for it is an ARM64X file that loads into both. Build the `EndpWrapARM64` project for the ARM64EC platform (it builds the ARM64 half too); the result is `ARM64EC\Release\EndpWrap.dll`. It needs no `Zydis.dll`. The x86 `EndpWrap.dll` goes to the syswow64 folder as on x64 Windows.

## Build

The normal build is unchanged. A static build links Zydis and the C runtime into the dlls, so neither `Zydis.dll` nor the Visual C++ Redistributable is needed:

```
msbuild TermWrap.sln /p:Configuration=Release /p:Platform=x64 /p:StaticZydis=true
```

Output is in `x64\ReleaseStatic\`. Do the normal build first, then build the static Zydis library; the commands are at the top of `Static.props`. The ARM64 projects take the same switch (output in `ARM64\ReleaseStatic\`).

### Releases

Pushing a tag `v*` builds the static dlls for x64, x86 and ARM64, installs them with the setup script on an x64 and an ARM64 machine, and publishes one zip (`.github/workflows/build.yml`). The zip holds `x64\`, `x86\`, `arm64\` and `SetupMenu.cmd`.

## Contributors

- [llccd](https://github.com/llccd): author
- bobo
- [Black-Seraph](https://github.com/Black-Seraph)
- [iamromulan](https://github.com/iamromulan): fail-safe patching and the event log reports, x86 and ARM64 parity, the static build, the setup script and the compatibility check, from [TermServ Manager](https://github.com/iamromulan/TermServ-Manager)
