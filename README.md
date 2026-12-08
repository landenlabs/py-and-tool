<table border="0">
  <tr>
    <td>
      <!-- VERSION -->v6.12.05<br>
      <!-- DATE -->07-Dec-2026<br>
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
crash traces from logcat, and a simple base64 encoder/decoder for stdin.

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
    `apk-info.csh` — and doesn't need a device attached. A local `.aab` (Android App
    Bundle) is read with `bundletool dump manifest` the same way, plus its modules and
    native ABIs. For both, a **Signature** section shows whether it verifies
    (`apksigner` for apks, with the v1/v2/v3/v4 schemes used; `jarsigner` for bundles),
    and for each signing certificate the owner/issuer DN, serial, validity (expired
    certificates are flagged), signature and key algorithm, SHA-1 / SHA-256 / MD5
    fingerprints, and the short Java hash older `dumpsys` shows. The key **alias** comes
    from the v1 signature block's file name (e.g. `META-INF/KEY0.RSA` → `KEY0`, upper-cased
    and truncated to 8 chars); v2+-only apks don't record it.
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
  - `--encodeb64` / `--decodeb64` — plain base64 encoder / decoder for stdin, one line
    at a time (ASCII text; nothing Android-specific).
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

Runs on macOS, Windows and Linux. The script uses only the Python standard library
(Python 3.9 or later, nothing to `pip install`); the prebuilt binaries from the GitHub
Release don't need Python at all. The external Android/Java tools below are only needed
for the actions that use them.

| Tool | Needed for | How and-tool finds it |
| ---- | ---------- | --------------------- |
| `adb` (SDK `platform-tools`) | Every device action: `--info`/`--packages` on installed apps, `--install`, `--uninstall`, `--stop-and-clear`, `--clear`, `--trace`, `--log-pid`, `--device`, `--wifi-adb`, `--start` — plus an attached device (USB, or wifi after `--wifi-adb on`) | `PATH`, then `platform-tools/` under `$ANDROID_HOME`, `$ANDROID_SDK_ROOT`, or the default SDK location (`~/Library/Android/sdk` on macOS, `%LOCALAPPDATA%\Android\Sdk` on Windows, `~/Android/Sdk` on Linux) — so a standard Android Studio install works without editing `PATH` |
| `aapt` (SDK `build-tools`) | `--info` on a local `.apk`, package/version columns of `--list`/`--list-apk --verbose`, and the `--install` side-by-side comparison | `PATH`, then the newest `build-tools/<version>/` under the same SDK locations as `adb` |
| `apksigner` (SDK `build-tools`) | Signature verification and signing schemes for a local `.apk`, and the `--install` signing-certificate comparison | Same search as `aapt` (`apksigner.bat` on Windows) |
| `java` | Runs `apksigner`, `bundletool` and `jarsigner` (all Java programs) | `PATH` (or `$JAVA_HOME/bin`) |
| `bundletool` | Package/version/permissions part of `--info` on a local `.aab` (bundles store the manifest in protobuf form, which `aapt` can't read) | `bundletool` on `PATH` (e.g. `brew install bundletool`), else `java -jar $BUNDLETOOL_JAR` — the usual setup on Windows, pointing at `bundletool-all.jar` |
| `jarsigner` (from a JDK, not a JRE) | Verifying a local `.aab`'s signature | `PATH` only (`$JAVA_HOME/bin` is not searched) |
| `gradlew` / `gradlew.bat` | `--clean-gradle` | The wrapper inside each project directory |

No external tools are needed for `--encodeb64`/`--decodeb64`, `--summary`, `--log-time`,
`--list-aar`, or the plain `--list`/`--list-apk` listing. Signing-certificate details
(SHA-1/SHA-256/MD5 fingerprints, owner, validity, alias) are parsed with the standard
library, so `--info` on an `.aab` still shows them without `bundletool`/`jarsigner`.

**When a tool is missing** and-tool prints a readable message instead of a traceback:

- `adb` — every device action exits (status 1) with `Error: adb not found on PATH or under
  an Android SDK's platform-tools (...)` and a hint to install the SDK Platform-Tools.
- `aapt` — `--info` on an `.apk` stops with `Error: aapt not found on PATH or under an
  Android SDK's build-tools.`; `--list-apk --verbose` warns and shows `-` for
  package/version.
- `apksigner` — `--info` on an `.apk` warns and falls back to reading the v1/JAR
  signature block (unverified). Apks signed only with v2+ then show
  `Certificate unavailable`, since those signatures need `apksigner` to read. The
  `--install` comparison warns that it couldn't compare signing certificates.
- `java` — `apksigner`, `bundletool` and `jarsigner` all need it. If it isn't on `PATH`
  (or is only the macOS stub with no runtime installed), and-tool reports
  `java not found on PATH (needed by apksigner)` (or `bundletool`/`jarsigner`) and
  carries on with the same fallbacks as above.
- `bundletool` — `--info` on an `.aab` warns, then still prints modules, native ABIs and
  the signature section.
- `jarsigner` — `--info` on an `.aab` reports `Verified: unknown` but still shows the
  certificate details.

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
and smoke-tests a binary on macOS, Linux and Windows and publishes a GitHub Release with:

| Asset | Runs on |
| ----- | ------- |
| `and-tool-macos-arm64.tar.gz` | Apple Silicon Macs |
| `and-tool-linux-x86_64.tar.gz` | x86-64 Linux (built on Ubuntu 22.04, so glibc 2.35 or newer) |
| `and-tool-windows-x86_64.exe` | 64-bit Windows 10/11 |
| `and-tool.py` | Anywhere with Python 3.9+, including Intel Macs |

The macOS/Linux binaries are packed in `.tar.gz` so they keep their execute permission:

```bash
tar -xzf and-tool-macos-arm64.tar.gz
./and-tool --version
```

The binaries aren't code-signed, so macOS Gatekeeper blocks one downloaded with a browser
until its quarantine flag is cleared (`xattr -d com.apple.quarantine and-tool`), and
Windows SmartScreen may ask for confirmation (**More info → Run anyway**).

---

## Usage

```bash
and-tool.py --info 'com.google.*'
and-tool.py --verbose --info drop.red
and-tool.py --info build/debug/debug.apk
and-tool.py --info build/outputs/bundle/release/app-release.aab
and-tool.py --stop-and-clear 'atak'
and-tool.py --uninstall 'wx2'
and-tool.py --trace
and-tool.py --trace com.foo --trace com.bar
and-tool.py --trace "!com.foo"
and-tool.py --clear
and-tool.py --device
and-tool.py --encodeb64 < input.txt
and-tool.py --decodeb64 < encoded.txt
and-tool.py --summary
and-tool.py --summary dir1 dir2
```

The `pattern` argument defaults to `""`, matching every installed package, for any
action that needs one.

### All action flags

| Flag | Purpose |
| ---- | ------- |
| `--info` | Detailed `dumpsys` info per matching package, or package/version/permissions plus signing certificate (SHA-1/SHA-256/MD5, owner, validity, alias) for a local `.apk` or `.aab` path |
| `--verbose` / `-v` | With `--info` on a device package, show activities/permissions/flags; with `--packages`, add install date, debuggable, cache/data sizes; with `--list`/`--list-apk`/`--list-aar`, add timestamp, package, versionName, versionCode |
| `--packages` | Table of version, code, APK size, update date, targetSdk, installer per matching package |
| `--uninstall` | Force-stop, clear data, and uninstall matching packages |
| `--stop-and-clear` | Force-stop and clear data, then open app-details settings |
| `--clear` | Clear the device's logcat buffer |
| `--device` | List attached devices: OS/API level, model, hardware, memory, storage, screen size, battery level/health, wifi, USB speed, uptime |
| `--trace [!]PATTERN` | Show recent crash traces from logcat, deduped to the most recent occurrence of each (repeatable; optional include/`!`exclude substring filter) |
| `--encodeb64` | Base64 encoder: encode stdin, one line at a time |
| `--decodeb64` | Base64 decoder: decode stdin, one line at a time |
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
├── make-icons.py                # Regenerate icon.icns/icon.ico from icon.png (icons not added yet)
├── requirements.txt
├── README.md
├── LICENSE
├── screens/                     # Images used in this README
└── .github/workflows/build.yml  # Tag-triggered macOS/Linux/Windows build + GitHub Release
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
