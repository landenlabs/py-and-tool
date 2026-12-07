<table border="0">
  <tr>
    <td>
      <!-- VERSION -->v6.08.11<br>
      <!-- DATE -->15-Aug-2026<br>
      macOS &nbsp;|&nbsp; Windows &nbsp;|&nbsp; Linux<br>
      <a href="https://landenlabs.com">Home</a>
    </td>
    <td>
      <a href="https://landenlabs.com">
        <img src="screens/landenlabs_400.webp" width="300" alt="LanDen Labs">
      </a>
    </td>
  </tr>
</table>

<img src="icon.png" width="72" align="left" alt="and-tool icon">

# and-tool (Android Tool)

A CLI wrapper around `adb` for common Android device workflows: inspect or uninstall
packages matching a name pattern, force-stop and clear an app's data, pull recent
crash traces from logcat, and base64 encode/decode stdin.

**By [LanDen Labs](https://github.com/landenlabs) (2026)**

---

## Features

- **Device selection.** Auto-selects the sole connected device, or prompts when
  multiple devices are attached.
- **Package matching.** Every action takes a case-insensitive substring pattern
  against the package name — no need to type the full package id.
- **Actions:**
  - `--info` — detailed `dumpsys` info per matching package: installer, signatures,
    version, flags, and install file path. Add `--verbose` for a fuller breakdown
    (exported activities, per-user runtime permissions, USER_SET/USER_FIXED denials,
    and a trailing active-activities scan) — the same depth as `adb-info.csh`. If
    `pattern` is instead a path to a local `.apk` file, `--info` reads it directly
    with `aapt dump badging` (package/version/permissions/other) — the same as
    `apk-info.csh` — and doesn't need a device attached.
  - `--packages` — table of matching packages: versionName, versionCode, total APK
    size and split count, last update, targetSdk, system flag, installer, plus a
    totals line. Add `--verbose` for install date, debuggable flag, and the
    cache/cache-file-count/data sizes of debuggable apps (via `run-as`) — the same
    layout as `apk_sync.py --packages`.
  - `--uninstall` — force-stop, clear data, then uninstall matching packages.
  - `--stop-and-clear` — force-stop and clear data for matching packages, then open
    each one's app-details settings screen.
  - `--clear` — clear the device's logcat buffer.
  - `--device` — report every attached device (no device-selection prompt):
    manufacturer/model, Android version and API level, build and security patch,
    SoC/hardware/ABI/core count, RAM (plus its nominal size class), `/data`
    storage, screen resolution/density/physical diagonal/refresh rates, battery
    level/status/health/temperature/voltage/power source (plus capacity/SOH on
    Samsung, and cycle count where readable), wifi state/SSID/RSSI/link
    speed/IP, USB link speed and power (read on the host via `system_profiler`
    on macOS or `/sys/bus/usb` on Linux), and uptime. An optional pattern limits
    it to devices whose serial or model contains it.
  - `--trace` — show `FATAL EXCEPTION` crash traces from logcat, falling back to
    generic `java` error lines when there are none. Repeated occurrences of the
    same crash (ignoring the PID, which changes each run) are collapsed to just
    the most recent occurrence, preceded by a count of how many times it
    occurred. Repeat `--trace PATTERN` to only show traces whose text contains
    PATTERN (multiple `--trace` values are OR'd together), or `--trace
    "!PATTERN"` to exclude traces containing PATTERN; include and exclude
    filters can be combined.
  - `--encode` / `--decode` — base64 encode/decode stdin, one line at a time.
  - `--summary` — scans one or more directory trees (no device needed, defaults to
    `.`) and prints one report per Android Gradle project found: module list,
    `namespace`/`applicationId`/`compileSdk`/`targetSdk`/`versionCode`/`versionName`
    per module, AGP and Gradle versions, and the newest `build.gradle` modification
    date. Only `--summary` accepts more than one directory argument. Each argument
    is glob-expanded internally (so `dir*` works even on shells like Windows
    cmd.exe/PowerShell that don't expand wildcards themselves), and overlapping
    directories are deduped. When more than one project is found, a final
    aggregate block reports project/module counts and a count-per-value breakdown
    of AGP version, Gradle version, `compileSdk`, and `targetSdk` across all
    projects/modules.
- **Standard CLI.** `--version`, `--help` with usage examples. Action flags accept
  any unambiguous prefix (e.g. `--info`, `--inf`, `--i`).

---

## Requirements

- Python 3.9 or later
- No third-party packages — uses only the standard library
- `adb` must be on `PATH` and a device attached (not required for `--encode`/`--decode`,
  or for `--info` on a local `.apk` file)
- `aapt` must be on `PATH`, or under an Android SDK's `build-tools/` (checked via
  `$ANDROID_HOME`, `$ANDROID_SDK_ROOT`, or `~/Library/Android/sdk`) — only needed for
  `--info` on a local `.apk` file

---

## Installation

### Run from source

```bash
git clone https://github.com/landenlabs/and-tool.git
cd and-tool
python and-tool.py --help
```

### Build a standalone binary

**macOS / Linux**

```bash
pyinstaller --onefile --name and-tool and-tool.py
```

**Windows**

```powershell
pyinstaller --onefile --name and-tool and-tool.py
```

Both commands use [PyInstaller](https://pyinstaller.org) to produce a self-contained executable.

Pushing a `v*` tag (e.g. `v1.0.0`) triggers `.github/workflows/build.yml`, which builds
macOS and Windows binaries and publishes them to a GitHub Release automatically.

---

## Usage

```bash
and-tool.py --info 'com.google.*'
and-tool.py --verbose --info drop.red
and-tool.py --info build/debug/debug.apk
and-tool.py --stop-and-clear 'atak'
and-tool.py --uninstall 'wx2'
and-tool.py --trace
and-tool.py --trace com.foo --trace com.bar
and-tool.py --trace "!com.foo"
and-tool.py --clear
and-tool.py --device
and-tool.py --encode < input.txt
and-tool.py --summary
and-tool.py --summary dir1 dir2
```

The `pattern` argument defaults to `""`, matching every installed package, for any
action that needs one.

### All action flags

| Flag | Purpose |
| ---- | ------- |
| `--info` | Detailed `dumpsys` info per matching package, or `aapt` info for a local `.apk` path |
| `--verbose` / `-v` | With `--info` on a device package, show activities/permissions/flags; with `--packages`, add install date, debuggable, cache/data sizes; with `--list`/`--list-apk`/`--list-aar`, add timestamp, package, versionName, versionCode |
| `--packages` | Table of version, code, APK size, update date, targetSdk, installer per matching package |
| `--uninstall` | Force-stop, clear data, and uninstall matching packages |
| `--stop-and-clear` | Force-stop and clear data, then open app-details settings |
| `--clear` | Clear the device's logcat buffer |
| `--device` | List attached devices: OS/API level, model, hardware, memory, storage, screen size, battery level/health, wifi, USB speed, uptime |
| `--trace [!]PATTERN` | Show recent crash traces from logcat, deduped to the most recent occurrence of each (repeatable; optional include/`!`exclude substring filter) |
| `--encode` | Base64 encode stdin, one line at a time |
| `--decode` | Base64 decode stdin, one line at a time |
| `--summary` | Per-project reports for Android Gradle projects found under `pattern` (a directory, defaults to `.`) — no device needed |
| `--version` | Print version and exit |
| `--help` | Show full usage and examples |

---

## Project structure

```
and-tool/
├── and-tool.py                  # Main script (single-file CLI; hardcodes VERSION = "vX.Y.Z")
├── VERSION                      # Bare X.Y.Z, mirrors and-tool.py's VERSION literal
├── set-version.bash             # Bump version, commit, tag, push (macOS/Linux)
├── set-version.ps1              # Bump version, commit, tag, push (Windows)
├── icon.png                     # App icon: baked into the release binaries, shown in README
├── icon.icns                    # App icon baked into the macOS release build
├── icon.ico                     # App icon baked into the Windows release build
├── make-icons.py                # Regenerate icon.icns/icon.ico from icon.png
├── requirements.txt
├── README.md
├── LICENSE
├── screens/                     # Images used in this README
└── .github/workflows/build.yml  # Tag-triggered build + GitHub Release
```

---

## Releasing

Versions are bumped with `set-version.bash` (or `set-version.ps1` on Windows), run from
the repo root:

```bash
./set-version.bash -version 1.0.1 -message "Fix trace fallback edge case"
```

This updates `VERSION`, the `VERSION` literal hardcoded in `and-tool.py`, and the
version/date markers at the top of this README that feed the release build above.

---

## License

Apache 2.0 © [LanDen Labs](https://github.com/landenlabs) 2026
