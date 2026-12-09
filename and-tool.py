#!/usr/bin/env python3
# ----------------------------------------------------------------------
# Copyright (c) 2026 LanDen Labs - Dennis Lang
# https://landenlabs.com
# ----------------------------------------------------------------------
"""Unified ADB tool: device/package management, crash traces, base64 helpers.

Merges adb-tool.py and adb-legacy.py, dropping their overlapping
"list installed packages" functionality in favor of the single info()/
packages() implementation.
"""

import argparse
import base64
import glob
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

VERSION = "v6.08.11"

RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[00m"


def colored(msg, color):
    return f"{color}{msg}{RESET}"


def _human_size(n):
    """Bytes as B/KB/MB/GB (1024-based)."""
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def _play_prompt_sound():
    """Best-effort non-blocking alert sound when waiting for keyboard input."""
    try:
        if sys.platform == "darwin":
            subprocess.Popen(["afplay", "/System/Library/Sounds/Ping.aiff"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif sys.platform == "win32":
            import winsound
            winsound.MessageBeep(winsound.MB_ICONASTERISK)
        elif sys.stdout.isatty():
            sys.stdout.write("\a")
            sys.stdout.flush()
    except Exception:
        pass


def ask(prompt=""):
    """input() that first plays a sound to get the user's attention."""
    _play_prompt_sound()
    return input(prompt)


class ADBTool:
    def __init__(self):
        self.adb_cmd = [_adb()]
        self._setup_device()

    @staticmethod
    def _echo_cmd(cmd):
        """Prints the actual command line about to run (shell-quoted so it can be copy/pasted)."""
        print(colored("$ " + " ".join(shlex.quote(c) for c in cmd), CYAN))

    def _run_cmd(self, args, capture=True, echo=False):
        """Helper to run shell commands. echo=True prints the full adb command first."""
        full_cmd = self.adb_cmd + args
        if echo:
            self._echo_cmd(full_cmd)
        try:
            # errors="replace": logcat can contain non-UTF-8 bytes, which would otherwise abort the whole read.
            result = subprocess.run(full_cmd, capture_output=capture, text=True, encoding="utf-8", errors="replace")
            return result.stdout.strip() if capture else None
        except Exception as e:
            print(f"Error running {' '.join(full_cmd)}: {e}")
            return ""

    def _setup_device(self):
        """Identifies connected devices and handles selection if multiple exist."""
        listed = [d for d in _list_adb_devices() if d[1] in ("device", "unauthorized")]
        devices = [serial for serial, _, _ in listed]

        if not devices:
            print(colored("No devices found.", RED))
            sys.exit(1)
        elif len(devices) > 1:
            print("--- Multiple devices ---")
            width = max(len(s) for s in devices)
            for i, (serial, state, attrs) in enumerate(listed, 1):
                model = attrs.get("model", "").replace("_", " ")
                extra = " ".join(f"{k}:{attrs[k]}" for k in ("product", "device", "usb") if k in attrs)
                desc = f"{model:<12} {extra}".rstrip()
                if state != "device":
                    desc += colored(f"  [{state}]", RED)
                print(f"  {i}  {serial:<{width}}  {desc}")
            try:
                choice = int(ask(f"Enter device # (1..{len(devices)}): "))
                self.adb_cmd = [_adb(), "-s", devices[choice - 1]]
            except (ValueError, IndexError):
                print(colored("Invalid selection.", RED))
                sys.exit(1)
        else:
            self.adb_cmd = [_adb(), "-s", devices[0]]

        model = self._run_cmd(["shell", "getprop", "ro.product.model"])
        print(f"Adb set to: {' '.join(self.adb_cmd)} ({model})\n")

    def _get_packages(self, partial_name):
        """Retrieves packages whose full name contains partial_name (case-insensitive substring)."""
        cmd1 = self._run_cmd(["shell", "pm", "list", "package"]).splitlines()
        cmd2 = self._run_cmd(["shell", "pm", "list", "package", "-a"]).splitlines()
        all_pkgs = sorted(set(cmd1 + cmd2))

        needle = partial_name.lower()
        return [p.replace("package:", "") for p in all_pkgs if needle in p.lower()]

    def info(self, pattern, verbose=False):
        """Detailed dumpsys info (installer, signatures, version, flags, file path).

        With verbose=True, adds the fuller breakdown from adb-info.csh: exported
        activities, version/last-install lines, flags, per-user runtime
        permissions, and USER_SET/USER_FIXED permission denials.
        """
        for pkg in self._get_packages(pattern):
            print(colored(f"---- {pkg} ----", CYAN))
            dumpsys = self._run_cmd(["shell", "dumpsys", "package", pkg]).splitlines()
            for line in dumpsys:
                if any(key in line for key in ("installerPackage", "signatures", " Package ", "versionName", "pkgFlags")):
                    print(f"  {line.strip()}")

            if verbose:
                self._info_verbose(dumpsys)

            path = self._run_cmd(["shell", "pm", "path", pkg]).replace("package:", "")
            if path:
                print(f"  File info: {self._run_cmd(['shell', 'stat', path])}")
            print()

        if verbose:
            self._active_activities(pattern)

    def _info_verbose(self, dumpsys):
        """Prints the adb-info.csh-style sections for one package's dumpsys output."""
        print(colored("  --Exported Activities--", CYAN))
        for line in dumpsys:
            if "Activity" in line:
                print(f"    {line.strip()}")

        print(colored("  --Versions--", CYAN))
        for line in dumpsys:
            if re.search(r"version[NC]|Hidden ", line):
                print(f"    {line.strip()}")

        print(colored("  --Last Install--", CYAN))
        for line in dumpsys:
            if "last" in line or "Hidden " in line:
                print(f"    {line.strip()}")

        print(colored("  --Flags--", CYAN))
        for line in dumpsys:
            if "flags" in line.lower():
                print(f"    {line.strip()}")

        print(colored("  --User Permissions--", CYAN))
        self._print_user_permissions(dumpsys)

        print(colored("  --User Permissions denied (USER_SET/USER_FIXED)--", CYAN))
        for line in dumpsys:
            if "USER_SET" in line or "USER_FIXED" in line:
                print(f"    {line.strip()}")

    def _print_user_permissions(self, dumpsys):
        """Per-user runtime permission grants, skipping users the package isn't installed for."""
        user = None
        in_runtime = False
        for line in dumpsys:
            match = re.search(r"User (\d+):", line)
            if match:
                if "true" in line:
                    print(f"    {line.strip()}")
                user = match.group(1) if "installed=true" in line else None
                in_runtime = False
                continue
            if "runtime permissions" in line:
                in_runtime = True
                continue
            parts = line.split()
            if in_runtime and user is not None and parts and parts[0].startswith("android.permission"):
                granted = parts[1] if len(parts) > 1 else ""
                print(f"    user {int(user):2d}, {granted:>15} {parts[0]}")

    def _active_activities(self, pattern):
        """Recent activity stack entries mentioning pattern (mirrors the trailing
        'Active activities' section of adb-info.csh: dumpsys activity activities,
        grep -B20 mActivityComponent, filtered to task/intent/component lines)."""
        lines = self._run_cmd(["shell", "dumpsys", "activity", "activities"]).splitlines()
        match_idxs = [i for i, line in enumerate(lines) if "mActivityComponent" in line]

        seen = set()
        context_lines = []
        for idx in match_idxs:
            for j in range(max(0, idx - 20), idx + 1):
                if j not in seen:
                    seen.add(j)
                    context_lines.append(lines[j])

        result = [
            line for line in context_lines
            if any(key in line for key in ("mActivityComponent", "Intent ", "* Task")) and pattern in line
        ]
        if result:
            print(colored("===  Active activities  ===", CYAN))
            for line in result:
                print(line.strip())

    def _sh(self, command, stdin=None, timeout=300):
        """Runs a device shell command (optionally feeding stdin, e.g. to 'sh -s'),
        returning stdout + stderr so run-as refusals are visible."""
        try:
            result = subprocess.run(self.adb_cmd + ["shell", command], input=stdin if stdin is not None else "",
                                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
            return (result.stdout + result.stderr).replace("\r", "")
        except Exception as e:
            print(colored(f"Error running adb shell {command}: {e}", RED))
            return ""

    def _package_table(self, pkgs):
        """pkg -> {code, name, date, installed, installer, target, debug, system, size, apks}
        for every pkg in pkgs, gathered with a handful of device commands (one dumpsys,
        pm list -f, and a single stat over every apk) instead of one dumpsys per package."""
        info = {p: {"pkg": p, "files": {}} for p in pkgs}
        dir2pkg = {}
        listing = self._sh("pm list packages -f </dev/null; pm list packages -f -a </dev/null")
        for line in listing.splitlines():
            if not line.startswith("package:") or "=" not in line:
                continue
            path, pkg = line[len("package:"):].rsplit("=", 1)  # apk paths can contain '='
            pkg = pkg.strip()
            if pkg in info and "dir" not in info[pkg]:
                d = path.rsplit("/", 1)[0]
                info[pkg]["dir"] = d
                dir2pkg[d] = pkg

        script = "dumpsys package packages </dev/null | grep -E '^ +(Package \\[|versionCode=|versionName=|" \
                 "lastUpdateTime=|firstInstallTime=|installerPackageName=|flags=)'\n"
        if dir2pkg:
            script += "stat -c '@@F %s %n' " + " ".join(shlex.quote(d) + "/*.apk" for d in dir2pkg) + " 2>/dev/null\n"
        cur = None
        seen = set()
        for line in self._sh("sh -s", stdin=script, timeout=600).splitlines():
            if line.startswith("@@F "):
                parts = line[4:].split(" ", 1)
                if len(parts) == 2 and parts[0].isdigit() and "/" in parts[1]:
                    d, n = parts[1].rsplit("/", 1)
                    if d in dir2pkg:
                        info[dir2pkg[d]]["files"][n] = int(parts[0])
                continue
            ls = line.strip()
            m = re.match(r"Package \[([^\]]+)\]", ls)
            if m:
                # first section only (later ones are hidden/system copies)
                name = m.group(1)
                cur = info.get(name) if name not in seen else None
                seen.add(name)
                continue
            if cur is None:
                continue
            if ls.startswith("versionCode="):
                m = re.match(r"versionCode=(\d+)", ls)
                if m:
                    cur["code"] = int(m.group(1))
                t = re.search(r"targetSdk=(\d+)", ls)
                if t:
                    cur["target"] = int(t.group(1))
            elif ls.startswith("versionName="):
                cur["name"] = ls.split("=", 1)[1]
            elif ls.startswith("lastUpdateTime="):
                cur["date"] = ls.split("=", 1)[1][:16]
            elif ls.startswith("firstInstallTime="):
                cur["installed"] = ls.split("=", 1)[1][:16]
            elif ls.startswith("installerPackageName="):
                cur["installer"] = ls.split("=", 1)[1]
            elif ls.startswith("flags="):
                cur["debug"] = "DEBUGGABLE" in ls
                cur["system"] = bool(re.search(r"\bSYSTEM\b", ls))

        for e in info.values():
            files = e.pop("files")
            e.pop("dir", None)
            if files:
                e.update(size=sum(files.values()), apks=len(files))
        return info

    def _storage_locked(self):
        """True if user 0 has not been unlocked since boot: credential-encrypted
        app data (/data/user/0) is unavailable, even to run-as."""
        return "0=RUNNING_LOCKED" in self._sh("dumpsys user | grep -m1 'Started users state'", timeout=30)

    def _add_data_sizes(self, info):
        """Adds cache_b/cache_files/data_b (or runas_err/locked) to the debuggable
        entries of info, one run-as per app, in parallel."""
        dbg = [p for p, e in info.items() if e.get("debug")]
        if not dbg:
            return
        if self._storage_locked():
            print(colored("Warning: phone not unlocked since boot; app data is encrypted and unreadable. "
                          "Unlock the screen once, then rerun for cache/data sizes.", YELLOW))
            for p in dbg:
                info[p]["locked"] = True
            return

        def sizes(pkg):
            return pkg, self._sh(f"run-as {pkg} sh -c 'du -sk cache 2>/dev/null | cut -f1; "
                                 f"find cache -type f 2>/dev/null | wc -l; du -sk . 2>/dev/null | cut -f1'",
                                 timeout=120)

        with ThreadPoolExecutor(8) as ex:
            for pkg, out in ex.map(sizes, dbg):
                if out.startswith("run-as:"):
                    info[pkg]["runas_err"] = out.strip().splitlines()[0]
                    continue
                nums = [int(x) for x in out.split() if x.isdigit()][:3] + [0, 0, 0]
                info[pkg].update(cache_b=nums[0] * 1024, cache_files=nums[1], data_b=nums[2] * 1024)

    def packages(self, pattern, verbose=False):
        """Table of matching packages: version, versionCode, apk size/count, last
        update, targetSdk, installer, system flag. verbose adds debuggable plus
        cache/data sizes of debuggable apps (via run-as), mirroring apk_sync.py --packages."""
        pkgs = self._get_packages(pattern)
        if not pkgs:
            print(colored(f"No installed package matches '{pattern}'.", RED))
            return
        info = self._package_table(pkgs)
        if verbose:
            self._add_data_sizes(info)
        rows = sorted(info.values(), key=lambda r: r["pkg"])

        def cut(v, n):
            return v if len(v) <= n else v[: n - 2] + ".."

        cols = [("PACKAGE", lambda r: cut(r["pkg"], 48)),
                ("VERSION", lambda r: cut(r.get("name") or "-", 18)),
                ("CODE", lambda r: str(r.get("code", "-"))),
                ("SIZE", lambda r: _human_size(r["size"]) if "size" in r else "-"),
                ("APKS", lambda r: str(r.get("apks", "-"))),
                ("UPDATED", lambda r: r.get("date", "-")),
                ("TGT", lambda r: str(r.get("target", "-"))),
                ("SYS", lambda r: "yes" if r.get("system") else "-"),
                ("INSTALLER", lambda r: r.get("installer") or "-")]
        if verbose:
            cols += [("INSTALLED", lambda r: r.get("installed", "-")),
                     ("DEBUG", lambda r: "yes" if r.get("debug") else "-"),
                     ("CACHE", lambda r: _human_size(r["cache_b"]) if "cache_b" in r
                      else "locked" if r.get("locked") else "refused" if r.get("runas_err") else "-"),
                     ("FILES", lambda r: str(r["cache_files"]) if "cache_b" in r else "-"),
                     ("DATA", lambda r: _human_size(r["data_b"]) if "data_b" in r else "-")]
        table = [[h for h, _ in cols]] + [[f(r) for _, f in cols] for r in rows]
        widths = [max(len(row[i]) for row in table) for i in range(len(cols))]
        right = {"CODE", "SIZE", "APKS", "TGT", "CACHE", "FILES", "DATA"}
        for n, row in enumerate(table):
            line = "  ".join(c.rjust(w) if cols[i][0] in right else c.ljust(w)
                             for i, (c, w) in enumerate(zip(row, widths))).rstrip()
            print(colored(line, CYAN) if n == 0 else line)

        total = sum(r.get("size", 0) for r in rows)
        summary_line = f"--- {len(rows)} package(s), APKs {_human_size(total)}"
        if verbose:
            dbg = [r for r in rows if r.get("debug")]
            summary_line += (f"; debuggable: {len(dbg)}, with cache files: {sum(1 for r in dbg if r.get('cache_files'))}"
                             f", cache total {_human_size(sum(r.get('cache_b', 0) for r in dbg))}"
                             f", data total {_human_size(sum(r.get('data_b', 0) for r in dbg))}")
        print(summary_line)
        if verbose:
            for r in rows:
                if r.get("runas_err") and not r.get("locked"):
                    print(f"    {r['pkg']}: {r['runas_err']}")

    def install(self, target):
        """Installs an apk, returning the installed package name on success, or
        None if resolution failed, the user declined, or the install ultimately failed.
        If the installed apk is byte-for-byte identical to the on-disk apk, skips the
        install entirely."""
        apk = _resolve_apk_to_install(target)
        if not apk:
            return None

        pkg_name = _get_apk_package_name(apk)
        installed = bool(pkg_name and pkg_name in self._get_packages(pkg_name))

        if installed:
            old, identical = self._installed_pkg_details(pkg_name, apk)
            new = _apk_details(apk)
            print(colored(f"Existing install of {pkg_name} vs new apk {apk}:", CYAN))
            warnings = _print_install_comparison(old, new)
            if identical:
                print(colored(f"Installed {pkg_name} is identical to {apk} - skipping install.", CYAN))
                return pkg_name
            for color, msg in warnings:
                print(colored(msg, color))
            if warnings:
                print()
            answer = ask(colored(f"Install {apk} over existing {pkg_name}? [y/N]: ", YELLOW)).strip().lower()
            if answer != "y":
                print("Skipping install.")
                return None

        print(f"Installing {apk} ...")
        output = self._install_apk(apk)
        if "Success" not in output and pkg_name:
            answer = ask(colored(f"Install failed. Uninstall existing {pkg_name} and retry install? [y/N]: ", YELLOW)).strip().lower()
            if answer == "y":
                self._uninstall_pkg(pkg_name)
                print(f"Retrying install of {apk} ...")
                output = self._install_apk(apk)

                if "Success" not in output:
                    answer = ask(colored(f"Install still failed. Clear any remaining data for {pkg_name} and retry install? [y/N]: ", YELLOW)).strip().lower()
                    if answer == "y":
                        self._uninstall_pkg(pkg_name, clear_data=True)
                        print(f"Retrying install of {apk} ...")
                        output = self._install_apk(apk)

        return pkg_name if "Success" in output else None

    def start(self, pattern):
        """Launches an installed app matching pattern (case-insensitive substring
        on package name); prompts to choose when multiple packages match."""
        matches = self._get_packages(pattern)
        if not matches:
            print(colored(f"No installed package matches '{pattern}'.", RED))
            return
        pkg = matches[0] if len(matches) == 1 else _prompt_pkg_choice(matches)
        if pkg:
            self.launch(pkg)

    def launch(self, pkg):
        """Launches pkg's default activity via the monkey trick, avoiding the need
        to know its launch activity's class name."""
        print(f"Starting {pkg} ...")
        self._run_cmd(["shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"], capture=False, echo=True)

    def wifi_adb(self, enable):
        """Toggles adb-over-wifi on the connected device. Enabling switches adbd
        to tcpip mode and connects to the device's wlan0 IP on port 5555;
        disabling switches the device back to USB mode."""
        if enable:
            ip_out = self._run_cmd(["shell", "ip", "-f", "inet", "addr", "show", "wlan0"])
            match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", ip_out)
            if not match:
                print(colored("Could not determine device wifi IP (is wlan0 connected?).", RED))
                return
            addr = match.group(1)
            print(f"Switching {' '.join(self.adb_cmd)} to tcpip mode on port 5555...")
            self._run_cmd(["tcpip", "5555"], capture=False, echo=True)
            time.sleep(1)
            print(f"Connecting to {addr}:5555 ...")
            connect_cmd = [_adb(), "connect", f"{addr}:5555"]
            self._echo_cmd(connect_cmd)
            subprocess.run(connect_cmd)
        else:
            print(f"Switching {' '.join(self.adb_cmd)} back to USB mode...")
            self._run_cmd(["usb"], capture=False, echo=True)

    def _install_apk(self, apk):
        """Runs adb install, printing and returning its combined stdout+stderr."""
        cmd = self.adb_cmd + ["install", "-r", "-t", "-d", "-i", "com.android.vending", apk]
        self._echo_cmd(cmd)
        result = subprocess.run(cmd, capture_output=True, text=True)
        output = (result.stdout + result.stderr).strip()
        print(output)
        return output

    def _installed_pkg_details(self, pkg_name, apk):
        """Collects the installed pkg_name's details for the side-by-side install
        comparison, as a dict shaped like _apk_details(). Version, installer and
        pkgFlags come from dumpsys (what the device actually applied); signing certs
        come from the pulled base apk via apksigner, falling back to dumpsys's
        signature list if the pull or apksigner fails. Returns (details, identical),
        identical being True if the installed base apk is byte-for-byte the apk."""
        details = {"package": pkg_name, "versionName": None, "versionCode": None, "installer": None,
                   "flags": None, "sha256": None, "short": None, "dumpsys_sigs": None,
                   "size": None, "modified": None}
        dumpsys = self._run_cmd(["shell", "dumpsys", "package", pkg_name]).splitlines()
        patterns = {
            "versionCode": r"^versionCode=(\d+)",
            "versionName": r"^versionName=(.*)$",
            "installer": r"^installerPackageName=(.*)$",
            "modified": r"^lastUpdateTime=(.*)$",
            "flags": r"^pkgFlags=\[(.*)\]",
            "dumpsys_sigs": r"^signatures=PackageSignatures\{.*?signatures:\[([^\]]*)\]",
        }
        for line in dumpsys:
            stripped = line.strip()
            for key, pattern in patterns.items():
                match = details[key] is None and re.match(pattern, stripped)
                if match:
                    details[key] = match.group(1).strip()
        if details["flags"] is not None:
            details["flags"] = details["flags"].split()
        if details["dumpsys_sigs"]:
            details["dumpsys_sigs"] = [sig.strip().upper() for sig in details["dumpsys_sigs"].split(",") if sig.strip()]

        identical = False
        installed_apk = self._pull_installed_apk(pkg_name)
        if installed_apk:
            try:
                details["size"] = os.path.getsize(installed_apk)
                identical = _files_identical(installed_apk, apk)
                details["sha256"], details["short"] = _get_apk_certs(installed_apk)
            finally:
                os.remove(installed_apk)
        return details, identical

    def _pull_installed_apk(self, pkg_name):
        """Pulls the installed base apk for pkg_name to a temp file; returns its
        local path, or None if the package has no path or the pull fails."""
        paths = [line.replace("package:", "", 1) for line in self._run_cmd(["shell", "pm", "path", pkg_name]).splitlines() if line.startswith("package:")]
        if not paths:
            return None
        device_path = next((p for p in paths if os.path.basename(p) == "base.apk"), paths[0])

        fd, local_path = tempfile.mkstemp(suffix=".apk")
        os.close(fd)
        cmd = self.adb_cmd + ["pull", device_path, local_path]
        self._echo_cmd(cmd)
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0 or os.path.getsize(local_path) == 0:
            os.remove(local_path)
            return None
        return local_path

    def _backup_enabled(self):
        """Best-effort check of the device's Backup Manager state via 'bmgr enabled'.
        Returns True/False, or None if the state can't be determined (e.g. bmgr
        unavailable), in which case callers should skip warning rather than guess."""
        output = self._run_cmd(["shell", "bmgr", "enabled"]).lower()
        if "disabled" in output:
            return False
        if "enabled" in output:
            return True
        return None

    def _uninstall_pkg(self, pkg, clear_data=False):
        print(f"Stopping {pkg}...")
        self._run_cmd(["shell", "am", "force-stop", pkg], capture=False, echo=True)
        if self._backup_enabled() is False:
            print(colored(f"Warning: device backup is disabled - {pkg}'s data will not be recoverable after this uninstall.", YELLOW))
        print(f"Uninstalling {pkg}...")
        if clear_data:
            self._run_cmd(["shell", "pm", "uninstall", pkg], capture=False, echo=True)
        else:
            self._run_cmd(["shell", "pm", "uninstall", "-k", pkg], capture=False, echo=True)

    def uninstall(self, pattern):
        for pkg in self._get_packages(pattern):
            answer = ask(colored(f"Uninstall {pkg}? [y/N]: ", YELLOW)).strip().lower()
            if answer != "y":
                print(f"Skipping {pkg}")
                continue
            self._uninstall_pkg(pkg)

    def stop_and_clear(self, pattern):
        for pkg in self._get_packages(pattern):
            print(f"== Processing {pkg}")
            self._run_cmd(["shell", "am", "force-stop", pkg], capture=False, echo=True)
            self._run_cmd(["shell", "pm", "clear", "--user", "0", pkg], capture=False, echo=True)
            self._run_cmd(["shell", "am", "start", "-a", "android.settings.APPLICATION_DETAILS_SETTINGS", "-d", f"package:{pkg}"], capture=False, echo=True)

    def clear_logs(self):
        print("Clearing logcat...")
        self._run_cmd(["logcat", "-c"], capture=False, echo=True)

    def _get_pids(self, partial_name):
        """Retrieves (pid, name) pairs from `ps -A` whose process name contains
        partial_name (case-insensitive substring); a process name is usually the
        package name, but can be suffixed (e.g. 'pkg:service') for a named process."""
        lines = self._run_cmd(["shell", "ps", "-A"]).splitlines()
        needle = partial_name.lower()
        matches = []
        for line in lines[1:]:  # skip header
            parts = line.split()
            if len(parts) < 2:
                continue
            pid, name = parts[1], parts[-1]
            if needle in name.lower():
                matches.append((pid, name))
        return matches

    def log_pid(self, pattern):
        """Finds running process(es) matching pattern (case-insensitive substring
        of process name via `ps -A`), prompting to choose when more than one
        matches, then dumps that process's log via `adb logcat --pid=<pid> -d`."""
        matches = self._get_pids(pattern)
        if not matches:
            print(colored(f"No running process matches '{pattern}'.", RED))
            return

        if len(matches) == 1:
            pid, name = matches[0]
        else:
            print(colored("--- Multiple processes found ---", YELLOW))
            for i, (pid, name) in enumerate(matches, 1):
                print(f"  {i}  {name} (pid {pid})")
            choice = ask(f"Enter # (1..{len(matches)}): ").strip()
            try:
                idx = int(choice)
                if not 1 <= idx <= len(matches):
                    raise ValueError
            except ValueError:
                print(colored("Invalid selection.", RED))
                return
            pid, name = matches[idx - 1]

        print(colored(f"---- Log for {name} (pid {pid}) ----", CYAN))
        for line in self._run_cmd(["logcat", f"--pid={pid}", "-d"], echo=True).splitlines():
            print(_colorize_logcat_line(line))

    @staticmethod
    def _parse_trace_filters(filters):
        """Split raw --trace values into (include, exclude) substring lists; a leading '!' marks exclude."""
        include, exclude = [], []
        for raw in filters or []:
            raw = raw.strip()
            if not raw:
                continue
            if raw.startswith("!"):
                exclude.append(raw[1:])
            else:
                include.append(raw)
        return include, exclude

    def trace(self, filters=None):
        """Show FATAL EXCEPTION crash traces, deduped to the most recent occurrence of each, falling back to generic java errors."""
        print(colored("---- Show Traces ----", YELLOW))
        lines = self._run_cmd(["logcat", "-d"]).splitlines()
        include, exclude = self._parse_trace_filters(filters)

        traces = {}  # dedup signature -> {"header": str, "body": list, "count": int, "order": int}
        order = []
        show = False
        proc_id = None
        header = None
        body = []

        def signature(body_lines):
            # PID varies run to run even for the identical crash, so ignore it when deduping.
            return tuple(re.sub(r"PID:\s*\d+", "PID:<pid>", line) for line in body_lines)

        def flush():
            if header is None:
                return
            key = signature(body)
            entry = traces.get(key)
            if entry is None:
                entry = {"count": 0, "order": len(order)}
                traces[key] = entry
                order.append(key)
            entry["header"] = header
            entry["body"] = body
            entry["count"] += 1

        for line in lines:
            line = line.strip()
            if "FATAL EXCEPTION" in line:
                flush()
                show = True
                parts = [p for p in line.split("FATAL")[0].split("E") if p]
                proc_id = parts[-1] if parts else "_none_"
                header = line
                body = []
            elif show and proc_id and proc_id in line:
                parts = [p for p in line.split(proc_id) if p]
                if len(parts) > 1:
                    body.append(parts[1])
            elif show:
                flush()
                show = False
                proc_id = None
                header = None
                body = []
        flush()

        include = [p.lower() for p in include]
        exclude = [p.lower() for p in exclude]

        def text_matches(text):
            text = text.lower()
            if include and not any(p in text for p in include):
                return False
            if exclude and any(p in text for p in exclude):
                return False
            return True

        def matches(entry):
            return text_matches(entry["header"] + "\n" + "\n".join(entry["body"]))

        shown = 0
        for key in order:
            entry = traces[key]
            if not matches(entry):
                continue
            shown += 1
            if entry["count"] > 1:
                print(colored(f"---- {entry['count']}x duplicate, showing most recent ----", YELLOW))
            print(entry["header"])
            for body_line in entry["body"]:
                print(body_line)
            print(colored("---- End Trace ----\n", YELLOW))

        if not traces:
            print(colored("---- Show Error logs with 'java' ----", YELLOW))
            for line in self._run_cmd(["logcat", "-d", "*:E"]).splitlines():
                if "java" in line and text_matches(line):
                    print(line)
        elif shown == 0:
            print(colored("---- No traces matched the given --trace filter ----", YELLOW))


# ---------------------------------------------------------------------------
# --log-time: reformat a saved `adb logcat -v threadtime` file for readability
# when diagnosing startup/UI-responsiveness delays
# ---------------------------------------------------------------------------

# Full `-v threadtime` line: 'MM-DD HH:MM:SS.mmm PID TID LEVEL TAG: msg'.
_LOGCAT_LINE_RE = re.compile(
    r'^(\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})\s+(\d+)\s+(\d+)\s+([A-Z])\s+([^:]*):\s*(.*)$'
)
# Colorized wrappers (e.g. pidcat) often drop the date and PID, leaving just
# 'HH:MM:SS.mmm TID LEVEL TAG: msg'.
_LOGCAT_LINE_NO_PID_RE = re.compile(
    r'^(\d{2}:\d{2}:\d{2}\.\d{3})\s+(\d+)\s+([A-Z])\s+([^:]*):\s*(.*)$'
)
# ALog's own tagStr() prefixes every message with 'Tmain#' or 'T<javaThreadId>#',
# which lets us recover the thread name when there's no PID column to compare against.
_TMAIN_MSG_RE = re.compile(r'^Tmain#')
_TID_MSG_RE = re.compile(r'^T(\d+)#')

_ANSI_ESCAPE_RE = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')

_LOG_LEVEL_COLORS = {"F": RED, "E": RED, "W": YELLOW, "I": CYAN}

# Default (`-v brief`) logcat format: 'LEVEL/TAG(PID): msg', e.g. 'I/ActivityManager( 1234): ...'.
_LOGCAT_BRIEF_LEVEL_RE = re.compile(r'^([A-Z])/')


def _strip_ansi(line):
    """Removes ANSI escape sequences (e.g. SGR color codes) so a pre-colored
    log file still matches the plain logcat format."""
    return _ANSI_ESCAPE_RE.sub("", line)


def _colorize_logcat_line(line):
    """Colors a raw (`-v brief` format) logcat line by its level, same palette
    as --log-time (F/E red, W yellow, I cyan); lines with no recognized level
    prefix (D/V, or a wrapped stack-trace continuation line) print unchanged."""
    match = _LOGCAT_BRIEF_LEVEL_RE.match(line)
    if match and match.group(1) in _LOG_LEVEL_COLORS:
        return colored(line, _LOG_LEVEL_COLORS[match.group(1)])
    return line


def _msg_thread_hint(msg):
    """Recovers a thread label from ALog's embedded 'Tmain#'/'T<id>#' message
    prefix, or None if the message has no such prefix."""
    if _TMAIN_MSG_RE.match(msg):
        return "main"
    match = _TID_MSG_RE.match(msg)
    return match.group(1) if match else None


def _parse_logcat_line(line):
    """Parses one logcat line into a dict, or None if the line doesn't match
    either the full `-v threadtime` format or the date/PID-less format some
    colorized wrappers (e.g. pidcat) produce (e.g. logcat's own
    '--------- beginning of main' markers match neither)."""
    match = _LOGCAT_LINE_RE.match(line)
    if match:
        date_str, pid, tid, level, tag, msg = match.groups()
        try:
            # logcat's threadtime format omits the year; anchor to a fixed one and
            # correct for a Dec->Jan rollover afterwards (see log_time).
            ts = datetime.strptime(date_str + " 2001", "%m-%d %H:%M:%S.%f %Y")
        except ValueError:
            return None
        thread = "main" if tid == pid else tid
        return {"ts": ts, "thread": thread, "level": level, "tag": tag.strip(), "msg": msg}

    match = _LOGCAT_LINE_NO_PID_RE.match(line)
    if match:
        time_str, tid, level, tag, msg = match.groups()
        try:
            ts = datetime.strptime(time_str, "%H:%M:%S.%f")
        except ValueError:
            return None
        # Thread not yet resolved: this tid's name (if any line for it carries
        # ALog's 'Tmain#'/'T<id>#' hint) is filled in across the whole file by
        # log_time, so every line for a given tid gets the same label even if
        # this particular message happens not to carry the hint itself.
        return {"ts": ts, "tid": tid, "hint": _msg_thread_hint(msg), "level": level, "tag": tag.strip(), "msg": msg}

    return None


def _normalize_log_msg(msg):
    """Blanks out numbers/addresses so otherwise-identical repeated log lines
    (differing only by a counter, size, or object hash) compare equal."""
    return re.sub(r'0x[0-9a-fA-F]+|@[0-9a-fA-F]{4,}|\d+', '#', msg)


def _format_log_row(rec, base_ts, elapsed_width, thread_width):
    elapsed = (rec["ts"] - base_ts).total_seconds()
    line = f"+{elapsed:{elapsed_width}.3f} {rec['thread']:>{thread_width}} {rec['level']} {rec['tag']}: {rec['msg']}"
    return colored(line, _LOG_LEVEL_COLORS[rec["level"]]) if rec["level"] in _LOG_LEVEL_COLORS else line


def log_time(path, gap_seconds=1.0, collapse_min=5):
    """Reformats a saved adb logcat file (full `-v threadtime`, or the date/PID-
    less variant some colorized wrappers like pidcat produce) to make startup
    delays easier to spot: the thread column becomes 'main' for the main
    thread (via PID==TID, or -- when there's no PID column -- via ALog's own
    embedded 'Tmain#'/'T<id>#' message prefix), the timestamp column becomes
    an offset from the first line, a marker is inserted at any gap >=
    gap_seconds, and runs of >= collapse_min consecutive lines that are
    structurally identical (same thread/level/tag, message differing only by
    numbers/addresses) are collapsed to their first and last entry. Any ANSI
    color escape codes already in the file (e.g. from a pre-colored log) are
    stripped before parsing."""
    try:
        with open(os.path.expanduser(path), encoding="utf-8", errors="replace") as f:
            lines = [_strip_ansi(line) for line in f.readlines()]
    except OSError as e:
        print(colored(f"Error reading {path}: {e}", RED))
        return

    records = [_parse_logcat_line(line) or {"raw": line.rstrip("\n")} for line in lines]
    matched = [r for r in records if "ts" in r]

    # Correct for a Dec->Jan rollover: logcat's timestamp has no year, and all
    # lines were parsed onto the same anchor year, so a later line whose clock
    # time is far behind the previous one crossed into the following year.
    prev_ts = None
    year_bump = timedelta(days=0)
    for rec in matched:
        rec["ts"] += year_bump
        if prev_ts is not None and rec["ts"] < prev_ts - timedelta(hours=12):
            year_bump += timedelta(days=366)
            rec["ts"] += timedelta(days=366)
        prev_ts = rec["ts"]

    if not matched:
        print(colored(
            f"No parseable logcat lines found in {path} "
            "(expected 'adb logcat -v threadtime' format: 'MM-DD HH:MM:SS.mmm PID TID LEVEL TAG: msg', "
            "or a colorized wrapper's 'HH:MM:SS.mmm TID LEVEL TAG: msg').",
            RED,
        ))
        return

    # Resolve the date/PID-less format's unresolved records: any line for a
    # given tid that carried ALog's 'Tmain#'/'T<id>#' message hint names that
    # tid for every line sharing it, not just the ones with the hint.
    tid_names = {}
    for rec in matched:
        if "hint" in rec and rec["hint"] is not None:
            tid_names.setdefault(rec["tid"], rec["hint"])
    for rec in matched:
        if "hint" in rec:
            rec["thread"] = tid_names.get(rec["tid"], rec["tid"])

    base_ts = matched[0]["ts"]
    total_elapsed = (matched[-1]["ts"] - base_ts).total_seconds()
    elapsed_width = len(str(int(total_elapsed))) + 4  # digits + '.' + 3 decimals
    thread_width = max(len("main"), max(len(r["thread"]) for r in matched))
    if collapse_min < 2:
        collapse_min = len(records) + 1  # disabled: no run can ever be this long

    def signature(rec):
        return (rec["thread"], rec["level"], rec["tag"], _normalize_log_msg(rec["msg"]))

    prev_ts = None
    i, n = 0, len(records)
    while i < n:
        rec = records[i]
        if "ts" not in rec:
            print(rec["raw"])
            i += 1
            continue

        if prev_ts is not None:
            gap = (rec["ts"] - prev_ts).total_seconds()
            if gap >= gap_seconds:
                print(colored(f"\n----- GAP {gap:.3f}s -----\n", YELLOW))

        sig = signature(rec)
        j = i + 1
        while j < n and "ts" in records[j] and signature(records[j]) == sig:
            j += 1
        run = records[i:j]

        if len(run) >= collapse_min:
            print(_format_log_row(run[0], base_ts, elapsed_width, thread_width))
            span = (run[-1]["ts"] - run[0]["ts"]).total_seconds()
            print(colored(f"    ... {len(run) - 2} similar lines omitted ({span:.3f}s) ...", CYAN))
            print(_format_log_row(run[-1], base_ts, elapsed_width, thread_width))
            prev_ts = run[-1]["ts"]
            i = j
        else:
            print(_format_log_row(rec, base_ts, elapsed_width, thread_width))
            prev_ts = rec["ts"]
            i += 1


def _get_apk_package_name(apk_path):
    """Extracts the package name from a local .apk via aapt dump badging, or None if unavailable."""
    aapt = _find_aapt()
    if not aapt:
        return None
    result = subprocess.run([aapt, "dump", "badging", apk_path], capture_output=True, text=True)
    if result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        if line.startswith("package:"):
            match = re.search(r"name='([^']+)'", line)
            if match:
                return match.group(1)
    return None


def _sdk_roots():
    """Candidate Android SDK roots: $ANDROID_HOME, $ANDROID_SDK_ROOT, then the platform's
    default Android Studio install location."""
    roots = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    if sys.platform == "win32":
        local_appdata = os.environ.get("LOCALAPPDATA")
        if local_appdata:
            roots.append(os.path.join(local_appdata, "Android", "Sdk"))
    elif sys.platform == "darwin":
        roots.append(os.path.expanduser("~/Library/Android/sdk"))
    else:
        roots.append(os.path.expanduser("~/Android/Sdk"))
    return [r for r in roots if r and os.path.isdir(r)]


_ADB_PATH = None


def _find_adb():
    """Locates adb on PATH, falling back to <sdk>/platform-tools; None if not found."""
    global _ADB_PATH
    if _ADB_PATH is None:
        _ADB_PATH = shutil.which("adb") or ""
        if not _ADB_PATH:
            exe = "adb.exe" if sys.platform == "win32" else "adb"
            for sdk_root in _sdk_roots():
                candidate = os.path.join(sdk_root, "platform-tools", exe)
                if os.path.isfile(candidate):
                    _ADB_PATH = candidate
                    break
    return _ADB_PATH or None


def _adb():
    """Returns the adb executable path, or exits with a readable message if it can't be found."""
    adb = _find_adb()
    if not adb:
        print(colored("Error: adb not found on PATH or under an Android SDK's platform-tools "
                      "($ANDROID_HOME, $ANDROID_SDK_ROOT, or the default SDK location).", RED), file=sys.stderr)
        print("Install the Android SDK Platform-Tools and add the platform-tools folder to PATH.", file=sys.stderr)
        sys.exit(1)
    return adb


_JAVA_MISSING_RE = re.compile(r"Unable to locate a Java Runtime|No Java runtime present|java: (command )?not found"
                              r"|'java' is not recognized|JAVA_HOME is not set|No such file or directory.*\bjava\b",
                              re.IGNORECASE)


def _run_java_tool(cmd, label):
    """Runs a Java-based tool (apksigner, bundletool, jarsigner). Returns (result, problem):
    problem is a readable reason the tool couldn't run (Java missing, tool failed to start),
    else None. result is None when the tool wasn't run at all."""
    if not shutil.which("java") and not os.path.isfile(os.path.join(os.environ.get("JAVA_HOME", ""), "bin",
                                                                   "java.exe" if sys.platform == "win32" else "java")):
        return None, f"java not found on PATH (needed by {label}); install a JDK and add its bin folder to PATH"
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    except OSError as exc:
        return None, f"could not run {label}: {exc}"
    if result.returncode != 0 and _JAVA_MISSING_RE.search(result.stdout + result.stderr):
        return result, f"{label} could not start Java (no Java runtime installed?); install a JDK and add it to PATH"
    return result, None


def _find_sdk_tool(name):
    """Locates a build-tool by name on PATH, falling back to the newest Android SDK build-tools dir."""
    tool = shutil.which(name)
    if tool:
        return tool
    sdk_roots = _sdk_roots()

    # apksigner ships as a shell script on Unix but a .bat on Windows; aapt/aapt2 get a .exe.
    candidate_names = [name, name + ".exe"] if sys.platform == "win32" else [name]
    if sys.platform == "win32" and name == "apksigner":
        candidate_names = ["apksigner.bat"] + candidate_names

    for sdk_root in sdk_roots:
        if not sdk_root or not os.path.isdir(sdk_root):
            continue
        build_tools = os.path.join(sdk_root, "build-tools")
        if not os.path.isdir(build_tools):
            continue
        for version in sorted(os.listdir(build_tools), reverse=True):
            for candidate_name in candidate_names:
                candidate = os.path.join(build_tools, version, candidate_name)
                if os.path.isfile(candidate):
                    return candidate
    return None


def _find_aapt():
    return _find_sdk_tool("aapt")


def _find_apksigner():
    return _find_sdk_tool("apksigner")


_WARNED = set()


def _warn_once(message):
    """Prints a yellow warning the first time a given message is seen."""
    if message not in _WARNED:
        _WARNED.add(message)
        print(colored(f"Warning: {message}", YELLOW))


def _java_bytes_hash(data):
    """Java's Arrays.hashCode(byte[]) (signed bytes, 32-bit wraparound), which is what
    android.content.pm.Signature.hashCode() returns for a cert's DER encoding."""
    h = 1
    for b in data:
        h = (31 * h + (b - 256 if b > 127 else b)) & 0xFFFFFFFF
    return h


def _get_apk_certs(apk_path):
    """Returns (sha256_digests, short_hashes) for apk_path's signing certs from a
    single `apksigner verify --print-certs-pem` run. sha256_digests are uppercase hex
    (as newer Android dumpsys shows them); short_hashes are the Java Signature.hashCode()
    hex older dumpsys shows. Both None if apksigner is unavailable or finds no certs."""
    apksigner = _find_apksigner()
    if not apksigner:
        return None, None
    result, problem = _run_java_tool([apksigner, "verify", "--print-certs-pem", apk_path], "apksigner")
    if problem:
        _warn_once(problem)
    if result is None or result.returncode != 0:
        return None, None
    pems = re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", result.stdout, re.DOTALL)
    digests, shorts = [], []
    for pem in pems:
        der = base64.b64decode("".join(pem.split()))
        digest = hashlib.sha256(der).hexdigest().upper()
        if digest not in digests:
            digests.append(digest)
            shorts.append("%x" % _java_bytes_hash(der))
    return (digests or None), (shorts or None)


# --- Signing-certificate parsing (stdlib-only DER/ASN.1 reader) ---------------

_OID_NAMES = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "STREET",
    "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "SERIALNUMBER", "1.2.840.113549.1.9.1": "EMAILADDRESS",
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519",
    "1.2.840.113549.1.1.4": "MD5withRSA", "1.2.840.113549.1.1.5": "SHA1withRSA",
    "1.2.840.113549.1.1.11": "SHA256withRSA", "1.2.840.113549.1.1.12": "SHA384withRSA",
    "1.2.840.113549.1.1.13": "SHA512withRSA", "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "SHA1withECDSA", "1.2.840.10045.4.3.2": "SHA256withECDSA",
    "1.2.840.10045.4.3.3": "SHA384withECDSA", "1.2.840.10045.4.3.4": "SHA512withECDSA",
    "1.2.840.10040.4.3": "SHA1withDSA", "2.16.840.1.101.3.4.3.2": "SHA256withDSA",
    "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
}


def _der_tlv(data, pos):
    """Reads one DER TLV at pos; returns (tag, content_start, content_end)."""
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        num = length & 0x7F
        length = int.from_bytes(data[pos:pos + num], "big")
        pos += num
    return tag, pos, pos + length


def _der_children(data, start, end):
    """Yields (tag, content_start, content_end, tlv_start) for each TLV in data[start:end]."""
    pos = start
    while pos < end:
        tag, c_start, c_end = _der_tlv(data, pos)
        yield tag, c_start, c_end, pos
        pos = c_end


def _der_oid(raw):
    first = raw[0]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for b in raw[1:]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _der_name(data, start, end):
    """Formats an X.509 Name as an RFC 2253-style DN (most specific RDN first, like keytool)."""
    rdns = []
    for _, s_start, s_end, _ in _der_children(data, start, end):           # SET (RDN)
        for _, a_start, a_end, _ in _der_children(data, s_start, s_end):   # SEQ { OID, value }
            (_, o_start, o_end, _), (v_tag, v_start, v_end, _) = list(_der_children(data, a_start, a_end))[:2]
            oid = _der_oid(data[o_start:o_end])
            raw = data[v_start:v_end]
            text = raw.decode("utf-16-be" if v_tag == 0x1E else "utf-8", errors="replace")
            rdns.append(f"{_OID_NAMES.get(oid, oid)}={text}")
    return ", ".join(reversed(rdns))


def _der_time(data, tag, start, end):
    text = data[start:end].decode("ascii").rstrip("Z")
    if tag == 0x17:  # UTCTime YYMMDDHHMM[SS]
        year = int(text[:2])
        text = ("19" if year >= 50 else "20") + text
    fmt = "%Y%m%d%H%M%S" if len(text) >= 14 else "%Y%m%d%H%M"
    return datetime.strptime(text[:14] if len(text) >= 14 else text, fmt)


def _parse_x509(der):
    """Parses the parts of a DER X.509 certificate that matter for app signing.
    Returns a dict; fingerprints are always present, other fields only if parsing succeeds."""
    info = {
        "sha1": hashlib.sha1(der).hexdigest().upper(),
        "sha256": hashlib.sha256(der).hexdigest().upper(),
        "md5": hashlib.md5(der).hexdigest().upper(),
        "short": "%x" % _java_bytes_hash(der),
    }
    try:
        _, c_start, c_end = _der_tlv(der, 0)
        cert_parts = list(_der_children(der, c_start, c_end))
        _, t_start, t_end, _ = cert_parts[0]
        tbs = list(_der_children(der, t_start, t_end))
        if tbs[0][0] == 0xA0:  # explicit [0] version
            tbs = tbs[1:]
        serial, _sig_alg, issuer, validity, subject, spki = tbs[:6]
        info["serial"] = der[serial[1]:serial[2]].hex().lstrip("0") or "0"
        info["issuer"] = _der_name(der, issuer[1], issuer[2])
        info["subject"] = _der_name(der, subject[1], subject[2])
        (nb_tag, nb_s, nb_e, _), (na_tag, na_s, na_e, _) = list(_der_children(der, validity[1], validity[2]))[:2]
        info["not_before"] = _der_time(der, nb_tag, nb_s, nb_e)
        info["not_after"] = _der_time(der, na_tag, na_s, na_e)
        _, sa_s, sa_e, _ = cert_parts[1]
        sig_oid = next(_der_children(der, sa_s, sa_e))
        info["sig_alg"] = _OID_NAMES.get(_der_oid(der[sig_oid[1]:sig_oid[2]]), _der_oid(der[sig_oid[1]:sig_oid[2]]))
        alg_seq, key_bits = list(_der_children(der, spki[1], spki[2]))[:2]
        alg_parts = list(_der_children(der, alg_seq[1], alg_seq[2]))
        key_alg = _OID_NAMES.get(_der_oid(der[alg_parts[0][1]:alg_parts[0][2]]), "?")
        info["key_alg"] = key_alg
        if key_alg == "RSA":
            # BIT STRING: 1 unused-bits byte, then SEQ { INTEGER modulus, INTEGER exponent }
            _, r_s, r_e = _der_tlv(der, key_bits[1] + 1)
            mod = next(_der_children(der, r_s, r_e))
            info["key_size"] = int.from_bytes(der[mod[1]:mod[2]], "big").bit_length()
        elif key_alg == "EC" and len(alg_parts) > 1 and alg_parts[1][0] == 0x06:
            info["key_size"] = _OID_NAMES.get(_der_oid(der[alg_parts[1][1]:alg_parts[1][2]]), "?")
    except (IndexError, ValueError, StopIteration):
        pass
    return info


def _pkcs7_certs(block):
    """Returns the DER certificates embedded in a PKCS#7 SignedData block (a v1/JAR
    signature file such as META-INF/CERT.RSA)."""
    try:
        _, ci_s, ci_e = _der_tlv(block, 0)                        # ContentInfo
        explicit = [c for c in _der_children(block, ci_s, ci_e) if c[0] == 0xA0][0]
        _, sd_s, sd_e = _der_tlv(block, explicit[1])              # SignedData
        for tag, c_s, c_e, _ in _der_children(block, sd_s, sd_e):
            if tag == 0xA0:                                       # [0] IMPLICIT certificates
                return [block[tlv:end] for _, _, end, tlv in _der_children(block, c_s, c_e)]
    except (IndexError, ValueError):
        pass
    return []


def _jar_signers(path):
    """Returns [(signer_file_name, [cert_info, ...]), ...] for each v1/JAR signature
    block (META-INF/*.RSA|DSA|EC) in an apk/aab zip. The block's file name comes from
    the signing key alias (jarsigner/AGP upper-case it and truncate to 8 chars)."""
    signers = []
    try:
        with zipfile.ZipFile(path) as zf:
            for name in zf.namelist():
                if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", name, re.IGNORECASE):
                    certs = [_parse_x509(der) for der in _pkcs7_certs(zf.read(name))]
                    signers.append((os.path.basename(name), certs))
    except (zipfile.BadZipFile, OSError):
        pass
    return signers


def _apksigner_report(apk_path):
    """Runs `apksigner verify --verbose --print-certs-pem`. Returns (verified, scheme_lines,
    certs, errors), or a readable reason string if apksigner is unavailable or can't run."""
    apksigner = _find_apksigner()
    if not apksigner:
        return "apksigner not found on PATH or under an Android SDK's build-tools"
    result, problem = _run_java_tool([apksigner, "verify", "--verbose", "--print-certs-pem", apk_path], "apksigner")
    if problem:
        return problem
    out = result.stdout
    schemes = [line.strip() for line in out.splitlines() if line.startswith("Verified ")]
    errors = [line.strip() for line in (out + result.stderr).splitlines() if line.startswith("ERROR")]
    certs, seen = [], set()
    for pem in re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", out, re.DOTALL):
        der = base64.b64decode("".join(pem.split()))
        cert = _parse_x509(der)
        if cert["sha256"] not in seen:
            seen.add(cert["sha256"])
            certs.append(cert)
    rotation = [line.strip() for line in out.splitlines() if "lineage" in line.lower() or "rotation" in line.lower()]
    return result.returncode == 0, schemes + rotation, certs, errors


def _colon_hex(hex_text):
    return ":".join(hex_text[i:i + 2] for i in range(0, len(hex_text), 2))


def _print_cert(cert, indent="    "):
    if "subject" in cert:
        print(f"{indent}Owner:      {cert['subject']}")
        if cert.get("issuer") != cert["subject"]:
            print(f"{indent}Issuer:     {cert['issuer']}")
        print(f"{indent}Serial:     {cert['serial']}")
        expired = cert["not_after"] < datetime.now()
        until = cert["not_after"].strftime("%Y-%m-%d")
        print(f"{indent}Valid:      {cert['not_before'].strftime('%Y-%m-%d')} until "
              + (colored(until + " (EXPIRED)", RED) if expired else until))
        key = cert.get("key_alg", "?")
        if cert.get("key_size"):
            key += f" {cert['key_size']}" + (" bits" if isinstance(cert["key_size"], int) else "")
        print(f"{indent}Algorithm:  {cert.get('sig_alg', '?')}, key {key}")
    print(f"{indent}SHA-1:      {_colon_hex(cert['sha1'])}")
    print(f"{indent}SHA-256:    {_colon_hex(cert['sha256'])}")
    print(f"{indent}MD5:        {_colon_hex(cert['md5'])}")
    print(f"{indent}Java hash:  {cert['short']}   (Signature.hashCode(), as older dumpsys shows)")
    if "Android Debug" in cert.get("subject", ""):
        print(colored(f"{indent}Note: signed with the Android debug keystore", YELLOW))


def _print_alias_lines(signers, indent="    "):
    """Prints the v1 signer-file name(s) as the key alias hint."""
    if signers:
        for name, _ in signers:
            stem = os.path.splitext(name)[0]
            print(f"{indent}Alias:      {stem}   (from META-INF/{name}; derived from the key alias, "
                  "upper-cased, max 8 chars)")
    else:
        print(f"{indent}Alias:      not recorded (no v1/JAR signature block; v2+ schemes don't store the alias)")


def print_apk_signature(apk_path):
    """Prints the signing schemes, certificate details/fingerprints, and alias hint for a local apk."""
    print()
    print(colored("=== Signature ===", CYAN))
    signers = _jar_signers(apk_path)
    report = _apksigner_report(apk_path)
    if isinstance(report, str):
        print(colored(f"    {report}.", YELLOW))
        print(colored("    Showing the v1/JAR signature block only (not verified).", YELLOW))
        certs = [c for _, cs in signers for c in cs]
    else:
        verified, schemes, certs, errors = report
        print("    Verified:   " + ("yes" if verified else colored("NO - does not verify", RED)))
        for line in schemes:
            if line.endswith(": true") or "lineage" in line.lower() or "rotation" in line.lower():
                print(f"    {line}")
        for line in errors:
            print(colored(f"    {line}", RED))
        if not certs:
            certs = [c for _, cs in signers for c in cs]
    _print_alias_lines(signers)
    if not certs:
        if isinstance(report, str):
            print(colored("    Certificate unavailable: no v1/JAR signature block, and v2+ signatures need "
                          "apksigner to read.", YELLOW))
        else:
            print(colored("    No signing certificate found (unsigned apk?).", YELLOW))
    for i, cert in enumerate(certs, 1):
        if len(certs) > 1:
            print(f"    Signer #{i}:")
        _print_cert(cert)


def print_aab_signature(aab_path):
    """Prints the v1/JAR signature details for a local .aab (bundles only carry JAR signing)."""
    print()
    print(colored("=== Signature ===", CYAN))
    signers = _jar_signers(aab_path)
    if not signers:
        print(colored("    Not signed (no META-INF/*.RSA|DSA|EC signature block).", YELLOW))
        return
    jarsigner = shutil.which("jarsigner")
    result, problem = _run_java_tool([jarsigner, "-verify", aab_path], "jarsigner") if jarsigner else (None, None)
    if not jarsigner:
        print("    Verified:   unknown (jarsigner not found on PATH; it comes with a JDK - certificate read without verifying)")
    elif problem:
        print(f"    Verified:   unknown ({problem}; certificate read without verifying)")
    else:
        ok = result.returncode == 0 and "jar verified" in result.stdout
        print("    Verified:   " + ("yes (jarsigner)" if ok else colored("NO - jarsigner -verify failed", RED)))
    print("    Scheme:     v1 (JAR signing) - this is the upload key; Play App Signing re-signs installed apks")
    _print_alias_lines(signers)
    for name, certs in signers:
        for cert in certs:
            _print_cert(cert)


def _apk_details(apk_path):
    """Collects a local apk's details for the side-by-side install comparison:
    package, versionName/Code, manifest-derived pkgFlags, signing certs, size, mtime."""
    aapt = _find_aapt()
    pkg, version_name, version_code = _get_apk_badging(aapt, apk_path) if aapt else (None, None, None)
    sha256, short = _get_apk_certs(apk_path)
    st = os.stat(apk_path)
    return {"package": pkg, "versionName": version_name, "versionCode": version_code, "installer": None,
            "flags": _get_apk_manifest_flags(aapt, apk_path) if aapt else None,
            "sha256": sha256, "short": short, "dumpsys_sigs": None, "size": st.st_size,
            "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")}


# pkgFlags _get_apk_manifest_flags() can derive from a manifest; only these are
# compared, since dumpsys may also report device-assigned ones (SYSTEM, ...).
_MANIFEST_FLAGS = ("DEBUGGABLE", "HAS_CODE", "ALLOW_CLEAR_USER_DATA", "TEST_ONLY", "ALLOW_BACKUP", "KILL_AFTER_RESTORE")


def _signatures_match(old, new):
    """True/False if the installed (old) and new apk signing certs match, or None if
    they can't be compared. Prefers certs from the pulled apk, else dumpsys's list
    (SHA-256 on newer Android, short Java hash on older)."""
    if not new["sha256"]:
        return None
    if old["sha256"]:
        return set(old["sha256"]) == set(new["sha256"])
    sigs = old["dumpsys_sigs"]
    if not sigs:
        return None
    if all(len(sig) == 64 for sig in sigs):
        return set(sigs) == set(new["sha256"])
    return {sig.lower() for sig in sigs} == set(new["short"] or [])


def _print_install_comparison(old, new):
    """Prints the installed package (old) and the new apk side by side, marking rows
    that differ, and returns a list of (color, message) warnings for differences that
    matter: signing certificate, DEBUGGABLE/other manifest flags, version downgrade."""
    def sig_text(d):
        sigs = d["sha256"] or d["dumpsys_sigs"]
        return ", ".join(sig[:16] + "..." if len(sig) > 16 else sig for sig in sigs) if sigs else "?"

    def size_text(d):
        return f"{d['size']:,}" if d["size"] is not None else "?"

    sig_same = _signatures_match(old, new)
    rows = [
        ("versionName", old["versionName"], new["versionName"], None),
        ("versionCode", old["versionCode"], new["versionCode"], None),
        ("signature", sig_text(old), sig_text(new), sig_same),
    ]
    old_flags, new_flags = set(old["flags"] or []), set(new["flags"] or [])
    flags_known = old["flags"] is not None and new["flags"] is not None
    for flag in _MANIFEST_FLAGS:
        same = (flag in old_flags) == (flag in new_flags) if flags_known else None
        if flag in old_flags or flag in new_flags or flag == "DEBUGGABLE":
            rows.append((flag, "yes" if flag in old_flags else "no" if old["flags"] is not None else "?",
                         "yes" if flag in new_flags else "no" if new["flags"] is not None else "?", same))
    for flag in sorted(old_flags - set(_MANIFEST_FLAGS)):
        rows.append((flag, "yes", "", None))
    rows += [
        ("installer", old["installer"], "", None),
        ("size", size_text(old), size_text(new), None),
        ("updated", old["modified"], new["modified"], None),
    ]

    def cell(value):
        return "?" if value is None else str(value)

    w0 = max(len(r[0]) for r in rows)
    w1 = max([len("Installed")] + [len(cell(r[1])) for r in rows])
    w2 = max([len("New apk")] + [len(cell(r[2])) for r in rows])
    print(f"  {'':<{w0}}  {'Installed':<{w1}}  New apk")
    print(f"  {'-' * w0}  {'-' * w1}  {'-' * w2}")
    for label, a, b, same in rows:
        if same is None and label in ("versionName", "versionCode"):
            same = cell(a) == cell(b)
        if label in ("versionName", "versionCode"):
            mark = colored("same", CYAN) if same else colored("changed", YELLOW)
        else:
            mark = "" if same is None else colored("same", CYAN) if same else colored("DIFFERENT", RED)
        print(f"  {label:<{w0}}  {cell(a):<{w1}}  {cell(b):<{w2}}  {mark}".rstrip())
    print()

    warnings = []
    if sig_same is False:
        msg = ("WARNING: signing certificate differs from the installed package - a plain install will fail "
               "(INSTALL_FAILED_UPDATE_INCOMPATIBLE); replacing it requires an uninstall, which erases app data.")
        warnings.append((RED, msg))
    elif sig_same is None:
        warnings.append((YELLOW, "Note: could not compare signing certificates (apksigner unavailable or apk pull failed)."))
    if flags_known and ("DEBUGGABLE" in old_flags) != ("DEBUGGABLE" in new_flags):
        warnings.append((RED, "WARNING: DEBUGGABLE differs - installed is %s, new apk is %s." % (
            "debuggable" if "DEBUGGABLE" in old_flags else "not debuggable",
            "debuggable" if "DEBUGGABLE" in new_flags else "not debuggable")))
    if flags_known:
        other = sorted(f for f in (old_flags ^ new_flags) & set(_MANIFEST_FLAGS) if f != "DEBUGGABLE")
        if other:
            warnings.append((YELLOW, f"Note: other pkgFlags differ: {' '.join(other)}"))
    if old["versionCode"] and new["versionCode"] and old["versionCode"].isdigit() and new["versionCode"].isdigit() \
            and int(new["versionCode"]) < int(old["versionCode"]):
        warnings.append((YELLOW, f"Note: new versionCode {new['versionCode']} is a downgrade from {old['versionCode']}."))
    return warnings


def _files_identical(path_a, path_b):
    """Returns True if two files are byte-for-byte identical, comparing size first
    then SHA-256 digest."""
    if os.path.getsize(path_a) != os.path.getsize(path_b):
        return False
    return _sha256_file(path_a) == _sha256_file(path_b)


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _get_apk_manifest_flags(aapt, apk_path):
    """Derives dumpsys-style pkgFlags (DEBUGGABLE, HAS_CODE, ALLOW_CLEAR_USER_DATA,
    ALLOW_BACKUP, TEST_ONLY, KILL_AFTER_RESTORE) from the manifest's <application> boolean
    attributes, applying Android's documented defaults for any attribute that's absent."""
    defaults = {"debuggable": False, "hasCode": True, "allowClearUserData": True, "allowBackup": True, "testOnly": False,
                "killAfterRestore": True}
    # Ordered by ApplicationInfo flag bit value, matching dumpsys's pkgFlags order.
    flag_names = {"debuggable": "DEBUGGABLE", "hasCode": "HAS_CODE", "allowClearUserData": "ALLOW_CLEAR_USER_DATA",
                  "testOnly": "TEST_ONLY", "allowBackup": "ALLOW_BACKUP", "killAfterRestore": "KILL_AFTER_RESTORE"}

    result = subprocess.run([aapt, "dump", "xmltree", apk_path, "AndroidManifest.xml"], capture_output=True, text=True)
    if result.returncode != 0:
        return None

    # Matched by android:attr resource ID rather than name, since obfuscated apks can
    # have the attribute names stripped (aapt then prints "A: :(0x0101000f)=...").
    attr_ids = {0x0101000f: "debuggable", 0x0101000c: "hasCode", 0x01010005: "allowClearUserData",
                0x01010280: "allowBackup", 0x01010272: "testOnly", 0x0101029c: "killAfterRestore"}
    backup_agent_id = 0x0101027f

    values = dict(defaults)
    has_backup_agent = False
    app_indent = None
    attr_indent = None
    for line in result.stdout.splitlines():
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if app_indent is None:
            if stripped.startswith("E: application"):
                app_indent = indent
            continue
        if stripped.startswith("E: ") and (indent <= app_indent or attr_indent is None):
            break  # past <application>, or it has no attributes of its own before its first child
        if not stripped.startswith("A: "):
            continue
        # Only the <application> element's own attributes, not its children's. Its attributes
        # are listed before any child element, so the first one fixes their indent depth.
        if attr_indent is None:
            attr_indent = indent
        if indent != attr_indent:
            continue
        match = re.match(r"A: [^(]*\((0x[0-9a-fA-F]+)\)=(?:\(type 0x12\)(0x[0-9a-fA-F]+))?", stripped)
        if not match:
            continue
        attr_id = int(match.group(1), 16)
        if attr_id == backup_agent_id:
            has_backup_agent = True
        elif attr_id in attr_ids and match.group(2):
            values[attr_ids[attr_id]] = match.group(2) != "0x0"

    # The package parser only sets KILL_AFTER_RESTORE when backup is allowed AND the app
    # declares an android:backupAgent; without an agent, killAfterRestore is ignored.
    values["killAfterRestore"] = values["killAfterRestore"] and values["allowBackup"] and has_backup_agent
    return [flag_names[key] for key in flag_names if values[key]]


def apk_info(apk_path):
    """Prints package/version/permission/other info for a local .apk (mirrors apk-info.csh)."""
    aapt = _find_aapt()
    if not aapt:
        print(colored("Error: aapt not found on PATH or under an Android SDK's build-tools.", RED))
        return

    result = subprocess.run([aapt, "dump", "badging", apk_path], capture_output=True, text=True)
    if result.returncode != 0:
        print(colored(f"Error running aapt dump badging {apk_path}: {result.stderr.strip()}", RED))
        return
    lines = result.stdout.splitlines()

    print(apk_path)

    print(colored("=== Package ===", CYAN))
    for line in lines:
        if "package" in line.lower():
            for token in line.split():
                print(f"    {token}")

    print()
    print(colored("=== Version ===", CYAN))
    version_lines = [line for line in lines if "version" in line.lower()]
    for line in version_lines:
        for token in line.split():
            if "name" in token.lower():
                print(f"    {token}")
    version_tokens = sorted(token for line in version_lines for token in line.split() if "version" in token.lower())
    for token in version_tokens:
        print(f"    {token}")

    print()
    print(colored("=== Permissions ===", CYAN))
    perms = sorted(re.sub(r".*name=", "   ", line) for line in lines if "permission" in line.lower())
    for perm in perms:
        print(perm)

    print()
    print(colored("=== Other ===", CYAN))
    for line in lines:
        if re.search(r"(debug|native|testOnly|launchable)", line, re.IGNORECASE):
            print(f"    {line.strip()}")

    flags = _get_apk_manifest_flags(aapt, apk_path)
    if flags is not None:
        print(f"    pkgFlags=[ {' '.join(flags)} ]")

    print_apk_signature(apk_path)


_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _bundletool_cmd():
    """Returns the command prefix to run bundletool (a wrapper on PATH, or `java -jar` on
    $BUNDLETOOL_JAR), or None if unavailable."""
    tool = shutil.which("bundletool")
    if tool:
        return [tool]
    jar = os.environ.get("BUNDLETOOL_JAR")
    java = shutil.which("java")
    if jar and os.path.isfile(jar) and java:
        return [java, "-jar", jar]
    return None


def aab_info(aab_path):
    """Prints package/version/permission/other info plus signature details for a local
    .aab (Android App Bundle). The manifest is read via `bundletool dump manifest`
    because bundles store it in protobuf form, which aapt can't read."""
    print(aab_path)
    try:
        with zipfile.ZipFile(aab_path) as zf:
            names = zf.namelist()
    except (zipfile.BadZipFile, OSError) as exc:
        print(colored(f"Error: not a readable .aab ({exc})", RED))
        return
    modules = sorted({n.split("/", 1)[0] for n in names if n.endswith("/manifest/AndroidManifest.xml")})

    bundletool = _bundletool_cmd()
    manifest = None
    if not bundletool:
        print(colored("Warning: bundletool not found on PATH (or $BUNDLETOOL_JAR); package/version/permissions "
                      "unavailable. Install it with 'brew install bundletool'.", YELLOW))
    else:
        result, problem = _run_java_tool(bundletool + ["dump", "manifest", "--bundle", aab_path], "bundletool")
        xml_start = result.stdout.find("<manifest") if result else -1
        if problem:
            print(colored(f"Warning: {problem}; package/version/permissions unavailable.", YELLOW))
        elif result.returncode != 0 or xml_start < 0:
            err = (result.stderr.strip().splitlines() or ["unknown error"])[-1]
            print(colored(f"Error running bundletool dump manifest: {err}", RED))
        else:
            import xml.etree.ElementTree as ET
            try:
                manifest = ET.fromstring(result.stdout[xml_start:])
            except ET.ParseError as exc:
                print(colored(f"Error parsing bundle manifest: {exc}", RED))

    if manifest is not None:
        a = lambda el, key: el.get(_ANDROID_NS + key)
        sdk = manifest.find("uses-sdk")
        print(colored("=== Package ===", CYAN))
        print(f"    name='{manifest.get('package')}'")
        if a(manifest, "compileSdkVersion"):
            print(f"    compileSdkVersion='{a(manifest, 'compileSdkVersion')}'")
        if sdk is not None:
            for key in ("minSdkVersion", "targetSdkVersion", "maxSdkVersion"):
                if a(sdk, key):
                    print(f"    {key}='{a(sdk, key)}'")

        print()
        print(colored("=== Version ===", CYAN))
        print(f"    versionName='{a(manifest, 'versionName')}'")
        print(f"    versionCode='{a(manifest, 'versionCode')}'")

        print()
        print(colored("=== Permissions ===", CYAN))
        perms = sorted({a(el, "name") for tag in ("uses-permission", "uses-permission-sdk-23")
                        for el in manifest.findall(tag) if a(el, "name")})
        for perm in perms:
            print(f"    {perm}")

        print()
        print(colored("=== Other ===", CYAN))
        app = manifest.find("application")
        if app is not None:
            for key in ("debuggable", "testOnly", "allowBackup", "extractNativeLibs", "usesCleartextTraffic"):
                if a(app, key) is not None:
                    print(f"    {key}={a(app, key)}")
            for activity in app.findall("activity") + app.findall("activity-alias"):
                for intent in activity.findall("intent-filter"):
                    actions = {a(x, "name") for x in intent.findall("action")}
                    cats = {a(x, "name") for x in intent.findall("category")}
                    if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
                        print(f"    launchable-activity: name='{a(activity, 'name')}'")

    print(f"    modules=[ {' '.join(modules)} ]")
    abis = sorted({n.split("/")[2] for n in names if re.match(r"[^/]+/lib/[^/]+/", n)})
    if abis:
        print(f"    native-code=[ {' '.join(abis)} ]")

    print_aab_signature(aab_path)


def _format_age(mtime_ts):
    """Formats a mtime as: 'MMM dd yyyy' if >30 days old, '#days'/'#hours'/'#mins' otherwise."""
    delta = datetime.now() - datetime.fromtimestamp(mtime_ts)
    seconds = delta.total_seconds()
    days = seconds / 86400
    if days > 30:
        return datetime.fromtimestamp(mtime_ts).strftime("%b %d %Y")
    if days > 2:
        return f"{int(days)} days"
    hours = seconds / 3600
    if hours > 1:
        return f"{int(hours)} hours"
    minutes = seconds / 60
    return f"{max(0, int(minutes))} mins"


def _find_by_ext(directory, ext):
    """Recursively finds files under directory ending in ext (mirrors find-apk.csh's `find . -name *.ext`)."""
    rows = []
    for root, _dirs, files in os.walk(directory):
        for name in files:
            if name.lower().endswith(ext):
                path = os.path.join(root, name)
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                rows.append((name, f"{st.st_size:,}", st.st_mtime, path))
    rows.sort(key=lambda row: row[0].lower())
    return rows


def _get_apk_badging(aapt, apk_path):
    """Returns (package, versionName, versionCode) from `aapt dump badging`, each None if unavailable."""
    result = subprocess.run([aapt, "dump", "badging", apk_path], capture_output=True, text=True)
    for line in result.stdout.splitlines():
        if line.startswith("package:"):
            fields = dict(re.findall(r"(\w+)='([^']*)'", line))
            return fields.get("name"), fields.get("versionName"), fields.get("versionCode")
    return None, None, None


def _get_aar_manifest_info(aar_path):
    """Returns (package, versionName, versionCode) from the plain-text AndroidManifest.xml
    inside an .aar (a zip). AARs usually carry only a package, so the versions are often None."""
    try:
        with zipfile.ZipFile(aar_path) as zf:
            manifest = zf.read("AndroidManifest.xml").decode("utf-8", errors="replace")
    except (OSError, KeyError, zipfile.BadZipFile):
        return None, None, None

    def attr(pattern):
        match = re.search(pattern, manifest)
        return match.group(1) if match else None

    return (attr(r'\bpackage\s*=\s*"([^"]*)"'),
            attr(r'android:versionName\s*=\s*"([^"]*)"'),
            attr(r'android:versionCode\s*=\s*"([^"]*)"'))


def _print_file_list(directory, ext, label, verbose=False):
    """Prints one find-apk.csh-style section: header, then name/size/age/path columns.
    With verbose, also prints the full timestamp plus package, versionName and versionCode
    (from aapt for .apk files, from the embedded manifest for .aar files)."""
    print(colored(f"===== {label} ====", YELLOW))
    found = _find_by_ext(directory, ext)
    if not found:
        return

    if not verbose:
        rows = [(name, size, _format_age(mtime), path) for name, size, mtime, path in found]
        widths = [max(len(row[i]) for row in rows) for i in range(3)]
        for name, size, age, path in rows:
            print(f"  {name.ljust(widths[0])}  {size.rjust(widths[1])}  {age.ljust(widths[2])}  {path}")
        return

    aapt = _find_aapt() if ext == ".apk" else None
    if ext == ".apk" and not aapt:
        print(colored("  Warning: aapt not found on PATH or under an Android SDK's build-tools; package/version unavailable.", RED))

    header = ("Name", "Size", "Timestamp", "Age", "Package", "versionName", "versionCode", "Path")
    rows = []
    for name, size, mtime, path in found:
        if ext == ".apk":
            pkg, version_name, version_code = _get_apk_badging(aapt, path) if aapt else (None, None, None)
        else:
            pkg, version_name, version_code = _get_aar_manifest_info(path)
        timestamp = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S")
        rows.append((name, size, timestamp, _format_age(mtime),
                     pkg or "-", version_name or "-", version_code or "-", path))

    widths = [max(len(row[i]) for row in rows + [header]) for i in range(len(header) - 1)]

    def fmt(row):
        cells = [row[i].rjust(widths[i]) if i == 1 else row[i].ljust(widths[i]) for i in range(len(widths))]
        return "  " + "  ".join(cells) + "  " + row[-1]

    print(colored(fmt(header), CYAN))
    for row in rows:
        print(fmt(row))


def _find_apks(root, needle=None):
    """Recursively finds *.apk under root, optionally filtered by a case-insensitive
    substring of the filename. Returns paths sorted oldest-first (falls back to ctime
    if mtime is unavailable), so the newest match is always last."""
    needle = needle.lower() if needle else None
    rows = []
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if not name.lower().endswith(".apk"):
                continue
            if needle and needle not in name.lower():
                continue
            path = os.path.join(dirpath, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            rows.append((path, getattr(st, "st_mtime", None) or st.st_ctime))
    rows.sort(key=lambda row: row[1])
    return [path for path, _mtime in rows]


def _prompt_apk_choice(matches):
    """Numbered prompt (1-based, oldest first) with 'n' always meaning newest (last)."""
    print(colored("--- Multiple APKs found (oldest first, newest last) ---", YELLOW))
    for i, path in enumerate(matches, 1):
        print(f"  {i}  {path}")
    choice = ask(f"Enter # (1..{len(matches)}), or 'n' for newest: ").strip().lower()
    if choice == "n":
        return matches[-1]
    try:
        idx = int(choice)
        if 1 <= idx <= len(matches):
            return matches[idx - 1]
    except ValueError:
        pass
    print(colored("Invalid selection.", RED))
    return None


def _prompt_pkg_choice(matches):
    """Numbered prompt (1-based) for selecting one of several matching packages."""
    print(colored("--- Multiple packages found ---", YELLOW))
    for i, pkg in enumerate(matches, 1):
        print(f"  {i}  {pkg}")
    choice = ask(f"Enter # (1..{len(matches)}): ").strip()
    try:
        idx = int(choice)
        if 1 <= idx <= len(matches):
            return matches[idx - 1]
    except ValueError:
        pass
    print(colored("Invalid selection.", RED))
    return None


def _resolve_apk_to_install(target):
    """Resolves --install's argument to a single .apk path: a full path installs
    directly; a directory searches it for every .apk; anything else is treated as
    a case-insensitive substring filter searched from '.'. Prompts on multiple matches."""
    if target and target.lower().endswith(".apk") and os.path.isfile(target):
        return target

    if target and os.path.isdir(target):
        matches = _find_apks(target)
    else:
        matches = _find_apks(".", needle=target or None)

    if not matches:
        print(colored("No matching .apk found.", RED))
        return None
    if len(matches) == 1:
        return matches[0]
    return _prompt_apk_choice(matches)


def list_apk(directory, verbose=False):
    _print_file_list(directory, ".apk", "APKs", verbose)


def list_aar(directory, verbose=False):
    _print_file_list(directory, ".aar", "AAR", verbose)


def list_all(directory, verbose=False):
    list_aar(directory, verbose)
    list_apk(directory, verbose)


# ---------------------------------------------------------------------------
# --summary: per-project reports for build.gradle Android projects
# ---------------------------------------------------------------------------

GRADLE_SKIP_DIRS = {".git", ".gradle", ".idea", "build", "node_modules", "out"}

_AGP_VERSION_PATTERNS = (
    re.compile(r'com\.android\.tools\.build:gradle:([0-9][\w.\-]*)'),
    re.compile(r'id\s*\(?\s*["\']com\.android\.(?:application|library|base)["\']\s*\)?\s*version\s*["\']([0-9][\w.\-]*)["\']'),
)


def _read_text(path):
    if not path:
        return ""
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def _resolve_gradle_file(directory, stem):
    """Returns the first of stem.gradle.kts / stem.gradle found in directory, or None."""
    for name in (f"{stem}.gradle.kts", f"{stem}.gradle"):
        path = os.path.join(directory, name)
        if os.path.isfile(path):
            return path
    return None


def _has_android_block(text):
    return bool(re.search(r'\bandroid\s*\{', text))


def _find_gradle_projects(root):
    """Recursively finds Android Gradle project roots under root.

    A project root is a directory containing settings.gradle(.kts) (its modules
    come from that file's include(...) statements), or -- absent that -- a
    standalone directory whose build.gradle(.kts) declares an android {} block.
    Does not descend further once a project root is found, so a project's own
    modules aren't also reported as separate top-level projects.
    """
    projects = []
    for dirpath, dirnames, _filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in GRADLE_SKIP_DIRS)
        if _resolve_gradle_file(dirpath, "settings"):
            projects.append(dirpath)
            dirnames[:] = []
            continue
        build_file = _resolve_gradle_file(dirpath, "build")
        if build_file and _has_android_block(_read_text(build_file)):
            projects.append(dirpath)
            dirnames[:] = []
    return projects


def _parse_settings_modules(text):
    """Extracts module paths from include(...) statements, Groovy (include ':app',
    ':lib') and Kotlin DSL (include("app")) alike, including multi-line lists."""
    modules = []
    for call in re.finditer(r'\binclude\s*\(?\s*((?:["\'][^"\']+["\']\s*,?\s*)+)\)?', text):
        for name in re.finditer(r'["\']([^"\']+)["\']', call.group(1)):
            modules.append(name.group(1).lstrip(":"))
    return modules


def _parse_module_gradle(text):
    """Extracts common android{} fields from a module's build.gradle(.kts) text."""
    def find(pattern):
        m = re.search(pattern, text)
        return m.group(1) if m else None

    is_app = bool(re.search(
        r'(id\s*\(?\s*["\']com\.android\.application["\']|apply\s+plugin:\s*["\']com\.android\.application["\'])',
        text,
    ))
    return {
        "is_app": is_app,
        "namespace": find(r'namespace\s*=?\s*["\']([^"\']+)["\']'),
        "applicationId": find(r'applicationId\s*=?\s*["\']([^"\']+)["\']'),
        "compileSdk": find(r'compileSdk(?:Version)?\s*=?\s*(\d+)'),
        "targetSdk": find(r'targetSdk(?:Version)?\s*=?\s*(\d+)'),
        "versionCode": find(r'versionCode\s*=?\s*(\d+)'),
        "versionName": find(r'versionName\s*=?\s*["\']([^"\']+)["\']'),
    }


def _find_agp_version(texts, root):
    """Searches buildscript classpath / plugins-DSL version declarations first,
    falling back to gradle/libs.versions.toml's [versions] agp entry."""
    for text in texts:
        for pattern in _AGP_VERSION_PATTERNS:
            match = pattern.search(text)
            if match:
                return match.group(1)
    toml_text = _read_text(os.path.join(root, "gradle", "libs.versions.toml"))
    match = re.search(r'^\s*agp\s*=\s*["\']([0-9][\w.\-]*)["\']', toml_text, re.MULTILINE)
    return match.group(1) if match else None


def _find_gradle_version(root):
    props_text = _read_text(os.path.join(root, "gradle", "wrapper", "gradle-wrapper.properties"))
    match = re.search(r'gradle-([0-9][\w.\-]*)-(?:bin|all)\.zip', props_text)
    return match.group(1) if match else None


def _record_mtime(mtimes, path):
    try:
        mtimes.append(os.path.getmtime(path))
    except OSError:
        pass


_MODULE_FIELDS = ("namespace", "applicationId", "compileSdk", "targetSdk", "versionCode", "versionName")


def _print_module_fields(info):
    present = [(label, info[label]) for label in _MODULE_FIELDS if info.get(label) is not None]
    if not present:
        print("      (none)")
        return
    width = max(len(label) for label, _value in present)
    for label, value in present:
        print(f"      {(label + ':').ljust(width + 1)} {value}")


def print_gradle_summary(root, module_names, modules_info, agp_version, gradle_version, last_mod_ts):
    print(colored(f"==== {root} ====", YELLOW))
    print(f"  Last modified:  {_format_age(last_mod_ts) if last_mod_ts else 'unknown'}")
    print(f"  Modules:        [{', '.join(module_names)}]")
    print(f"  AGP version:    {agp_version or 'unknown'}")
    print(f"  Gradle version: {gradle_version or 'unknown'}")
    for name, info in modules_info:
        print(colored(f"  {name}", CYAN))
        _print_module_fields(info)
    print()


def _print_gradle_project_summary(root):
    """Builds and prints one project's report: module list, sdk/version fields
    (one line per module that defines the field), AGP/Gradle versions, and the
    newest mtime across the project's build.gradle files. Returns
    (module_count, agp_version, gradle_version, modules_info) for --summary's
    final aggregate report across projects."""
    settings_file = _resolve_gradle_file(root, "settings")
    if settings_file:
        module_names = _parse_settings_modules(_read_text(settings_file)) or ["."]
        module_dirs = [(name, os.path.join(root, name.replace(":", os.sep))) for name in module_names]
    else:
        module_dirs = [(os.path.basename(os.path.abspath(root)) or root, root)]

    gradle_texts = []
    modules_info = []
    mtimes = []

    root_build_file = _resolve_gradle_file(root, "build")
    if root_build_file:
        gradle_texts.append(_read_text(root_build_file))
        _record_mtime(mtimes, root_build_file)

    for name, module_dir in module_dirs:
        build_file = _resolve_gradle_file(module_dir, "build")
        if not build_file:
            modules_info.append((name, {}))
            continue
        text = _read_text(build_file)
        gradle_texts.append(text)
        modules_info.append((name, _parse_module_gradle(text)))
        _record_mtime(mtimes, build_file)

    agp_version = _find_agp_version(gradle_texts, root)
    gradle_version = _find_gradle_version(root)
    last_mod = max(mtimes) if mtimes else None

    print_gradle_summary(root, [name for name, _dir in module_dirs], modules_info, agp_version, gradle_version, last_mod)
    return len(module_dirs), agp_version, gradle_version, modules_info


def _natural_sort_key(value):
    """Sorts dotted version-like strings ('8.9.2' < '9.4.1') and plain integers
    ('35' < '36') numerically instead of lexically."""
    return [int(part) if part.isdigit() else part for part in re.split(r'(\d+)', value)]


def _format_value_counts(counter):
    if not counter:
        return "(none)"
    items = sorted(counter.items(), key=lambda kv: _natural_sort_key(kv[0]))
    return ", ".join(f"{value}({count})" for value, count in items)


def print_gradle_overall_summary(project_count, module_count, agp_counts, gradle_counts, compile_sdk_counts, target_sdk_counts):
    print(colored("==== Summary ====", YELLOW))
    print(f"  Number of projects: {project_count}")
    print(f"  Number of modules:  {module_count}")
    print(f"  AGP version:        {_format_value_counts(agp_counts)}")
    print(f"  Gradle version:     {_format_value_counts(gradle_counts)}")
    print(f"  Compile Sdk:        {_format_value_counts(compile_sdk_counts)}")
    print(f"  Target Sdk:         {_format_value_counts(target_sdk_counts)}")


def _expand_dir_patterns(patterns):
    """Expands each pattern to existing directories via glob, so wildcards (e.g.
    'dir*') work even on shells that don't expand them themselves -- notably
    Windows cmd.exe/PowerShell, unlike bash/zsh. A literal directory name with no
    wildcard just matches itself. Returns (dirs, unmatched_patterns), both deduped/
    ordered by first encounter (dirs by real path)."""
    seen = set()
    dirs = []
    unmatched = []
    for pattern in patterns:
        matches = [p for p in sorted(glob.glob(pattern)) if os.path.isdir(p)]
        if not matches:
            unmatched.append(pattern)
            continue
        for path in matches:
            real = os.path.realpath(path)
            if real not in seen:
                seen.add(real)
                dirs.append(path)
    return dirs, unmatched


def summary(directories):
    """Scans each directory tree in `directories` (globs expanded via
    _expand_dir_patterns) for Android Gradle projects (see _find_gradle_projects)
    and prints one report per project found, deduped by real path in case the
    given directories overlap."""
    dirs, unmatched = _expand_dir_patterns(directories)
    for pattern in unmatched:
        print(colored(f"No directory matches '{pattern}'.", RED))

    seen = set()
    roots = []
    for directory in dirs:
        for root in _find_gradle_projects(directory):
            real = os.path.realpath(root)
            if real not in seen:
                seen.add(real)
                roots.append(root)

    if not roots:
        if dirs:
            print(colored(f"No build.gradle android projects found under {', '.join(dirs)}.", RED))
        return

    module_count = 0
    agp_counts = Counter()
    gradle_counts = Counter()
    compile_sdk_counts = Counter()
    target_sdk_counts = Counter()

    for root in sorted(roots):
        project_modules, agp_version, gradle_version, modules_info = _print_gradle_project_summary(root)
        module_count += project_modules
        if agp_version:
            agp_counts[agp_version] += 1
        if gradle_version:
            gradle_counts[gradle_version] += 1
        for _name, info in modules_info:
            if info.get("compileSdk"):
                compile_sdk_counts[info["compileSdk"]] += 1
            if info.get("targetSdk"):
                target_sdk_counts[info["targetSdk"]] += 1

    if len(roots) > 1:
        print_gradle_overall_summary(len(roots), module_count, agp_counts, gradle_counts, compile_sdk_counts, target_sdk_counts)


def _find_gradle_clean_targets(root):
    """Finds directories to run `gradlew clean` in, one level deep: for each
    subdirectory of root, checks it for build.gradle(.kts); if absent, checks
    one level further into its own subdirectories. Stops descending a branch
    as soon as a build.gradle(.kts) is found there."""
    targets = []
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name)
        if not os.path.isdir(path) or name in GRADLE_SKIP_DIRS:
            continue
        if _resolve_gradle_file(path, "build"):
            targets.append(path)
            continue
        for sub_name in sorted(os.listdir(path)):
            sub_path = os.path.join(path, sub_name)
            if not os.path.isdir(sub_path) or sub_name in GRADLE_SKIP_DIRS:
                continue
            if _resolve_gradle_file(sub_path, "build"):
                targets.append(sub_path)

    return targets


def _run_gradle_clean(directory):
    """Runs the project's gradlew wrapper (gradlew.bat on Windows, ./gradlew
    elsewhere) with the `clean` task in directory; warns and skips if the
    wrapper is missing."""
    wrapper_name = "gradlew.bat" if os.name == "nt" else "gradlew"
    if not os.path.isfile(os.path.join(directory, wrapper_name)):
        print(colored(f"No {wrapper_name} found in {directory}, skipping.", RED))
        return
    print(colored(f"==== {directory} ====", YELLOW))
    wrapper = wrapper_name if os.name == "nt" else f"./{wrapper_name}"
    subprocess.run(f"{wrapper} clean", cwd=directory, shell=True)


def clean_gradle(directories):
    """Scans each directory tree in `directories` (globs expanded via
    _expand_dir_patterns) one level deep for build.gradle(.kts) projects (see
    _find_gradle_clean_targets) and runs `gradlew clean` in each, deduped by
    real path in case the given directories overlap."""
    dirs, unmatched = _expand_dir_patterns(directories)
    for pattern in unmatched:
        print(colored(f"No directory matches '{pattern}'.", RED))

    seen = set()
    targets = []
    for directory in dirs:
        for target in _find_gradle_clean_targets(directory):
            real = os.path.realpath(target)
            if real not in seen:
                seen.add(real)
                targets.append(target)

    if not targets:
        if dirs:
            print(colored(f"No build.gradle project found one level deep under {', '.join(dirs)}.", RED))
        return

    for target in sorted(targets):
        _run_gradle_clean(target)


# ---- --device: attached device report ------------------------------------

_DEVICE_PROPS = (
    "ro.product.manufacturer", "ro.product.model", "ro.product.device", "ro.build.version.release",
    "ro.build.version.sdk", "ro.build.version.security_patch", "ro.build.display.id", "ro.build.type",
    "ro.hardware", "ro.board.platform", "ro.soc.manufacturer", "ro.soc.model", "ro.product.cpu.abi",
    "ro.kernel.qemu", "sys.usb.config",
)

# One adb round-trip per device: each section is introduced by an '@@name' marker line.
_DEVICE_SCRIPT = (
    "for p in " + " ".join(_DEVICE_PROPS) + "; do echo \"$p=$(getprop $p)\"; done\n"
    "echo @@meminfo; head -3 /proc/meminfo\n"
    "echo @@df; df -k /data 2>/dev/null | tail -1\n"
    "echo @@nproc; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo\n"
    "echo @@wm; wm size 2>/dev/null; wm density 2>/dev/null\n"
    "echo @@display; dumpsys display 2>/dev/null | grep -m1 mBaseDisplayInfo\n"
    "echo @@battery; dumpsys battery 2>/dev/null\n"
    "echo @@cycle; cat /sys/class/power_supply/battery/cycle_count 2>/dev/null\n"
    "echo @@wifi_on; settings get global wifi_on 2>/dev/null\n"
    "echo @@wifi; dumpsys wifi 2>/dev/null | grep -m1 'mWifiInfo SSID'\n"
    "echo @@uptime; cat /proc/uptime\n"
)

_BATTERY_STATUS = {"1": "unknown", "2": "charging", "3": "discharging", "4": "not charging", "5": "full"}
_BATTERY_HEALTH = {"1": "unknown", "2": "good", "3": "overheat", "4": "dead", "5": "over voltage",
                   "6": "unspecified failure", "7": "cold"}
_RAM_CLASSES_GB = (0.5, 1, 1.5, 2, 3, 4, 6, 8, 10, 12, 16, 18, 24, 32, 48, 64)


def _list_adb_devices():
    """Parses 'adb devices -l' -> [(serial, state, {usb, product, model, device, transport_id})]."""
    output = subprocess.run([_adb(), "devices", "-l"], capture_output=True, text=True,
                            encoding="utf-8", errors="replace").stdout
    devices = []
    for line in output.splitlines()[1:]:
        parts = line.split()
        if not parts or line.startswith("*"):
            continue
        attrs, state_words = {}, []
        for part in parts[1:]:
            key, sep, value = part.partition(":")
            if sep and key in ("usb", "product", "model", "device", "transport_id"):
                attrs[key] = value
            else:
                state_words.append(part)
        devices.append((parts[0], " ".join(state_words), attrs))
    return devices


def _parse_device_sections(output):
    """Splits _DEVICE_SCRIPT output into {'props': {...}, section_name: text}."""
    sections, props, current, lines = {}, {}, None, []
    for line in output.replace("\r", "").splitlines():
        if line.startswith("@@"):
            if current:
                sections[current] = "\n".join(lines).strip()
            current, lines = line[2:].strip(), []
        elif current is None:
            key, sep, value = line.partition("=")
            if sep:
                props[key.strip()] = value.strip()
        else:
            lines.append(line)
    if current:
        sections[current] = "\n".join(lines).strip()
    sections["props"] = props
    return sections


def _probe_device(serial):
    try:
        result = subprocess.run([_adb(), "-s", serial, "shell", _DEVICE_SCRIPT], capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=60)
        return _parse_device_sections(result.stdout)
    except subprocess.TimeoutExpired:
        return {"props": {}, "error": "timed out querying device"}


def _usb_speed_label(speed_text):
    """'480 Mb/s' -> '480 Mb/s (USB 2.0 High Speed)'."""
    match = re.search(r"([\d.]+)\s*([GM])b", speed_text or "", re.I)
    if not match:
        return speed_text
    mbps = float(match.group(1)) * (1000 if match.group(2).upper() == "G" else 1)
    if mbps <= 1.5:
        label = "USB 1.x Low Speed"
    elif mbps <= 12:
        label = "USB 1.x Full Speed"
    elif mbps <= 480:
        label = "USB 2.0 High Speed"
    elif mbps <= 5000:
        label = "USB 3.x SuperSpeed 5 Gbps"
    elif mbps <= 10000:
        label = "USB 3.x SuperSpeed+ 10 Gbps"
    else:
        label = "USB 3.2/4 %g Gbps" % (mbps / 1000)
    return f"{speed_text} ({label})"


def _host_usb_info():
    """serial -> {'speed': str, 'power': str} for USB devices seen by the host (macOS or Linux)."""
    info = {}
    if sys.platform == "darwin":
        import json
        for data_type in ("SPUSBHostDataType", "SPUSBDataType"):
            try:
                out = subprocess.run(["system_profiler", "-json", data_type], capture_output=True, text=True,
                                     timeout=30).stdout
                tree = json.loads(out or "{}")
            except (OSError, ValueError, subprocess.TimeoutExpired):
                continue

            def walk(node):
                if isinstance(node, dict):
                    serial = node.get("USBDeviceKeySerialNumber") or node.get("serial_num")
                    speed = node.get("USBDeviceKeyLinkSpeed") or node.get("speed") or node.get("device_speed")
                    if serial and speed:
                        info[serial] = {"speed": str(speed).replace("Up to ", ""),
                                        "power": node.get("USBDeviceKeyPowerAllocation", "")}
                    for value in node.values():
                        walk(value)
                elif isinstance(node, list):
                    for value in node:
                        walk(value)

            walk(tree)
            if info:
                break
    elif sys.platform.startswith("linux"):
        for serial_path in glob.glob("/sys/bus/usb/devices/*/serial"):
            base = os.path.dirname(serial_path)
            serial, speed = _read_text(serial_path).strip(), _read_text(os.path.join(base, "speed")).strip()
            if serial and speed:
                max_power = _read_text(os.path.join(base, "bMaxPower")).strip()
                info[serial] = {"speed": f"{speed} Mb/s", "power": max_power}
    return info


def _fmt_duration(seconds):
    seconds = int(seconds)
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    return (f"{days}d " if days else "") + f"{hours}h {rem // 60}m"


def _device_memory_line(meminfo):
    values = {m.group(1): int(m.group(2)) * 1024 for m in re.finditer(r"^(\w+):\s+(\d+) kB", meminfo, re.M)}
    total = values.get("MemTotal")
    if not total:
        return None
    gib = total / 1024 ** 3
    ram_class = next((c for c in _RAM_CLASSES_GB if c >= gib), None)
    line = f"{_human_size(total)} usable" + (f" (~{ram_class:g} GB device)" if ram_class else "")
    if "MemAvailable" in values:
        line += f", {_human_size(values['MemAvailable'])} available"
    return line


def _device_storage_line(df_line):
    fields = df_line.split()
    if len(fields) >= 4 and fields[1].isdigit() and fields[3].isdigit():
        total, free = int(fields[1]) * 1024, int(fields[3]) * 1024
        return f"/data {_human_size(total)} total, {_human_size(free)} free ({free * 100 // max(total, 1)}%)"
    return None


def _device_screen_line(wm, display):
    size = re.search(r"Physical size: (\d+)x(\d+)", wm)
    override = re.search(r"Override size: (\d+x\d+)", wm)
    density = re.search(r"Physical density: (\d+)", wm)
    real = re.search(r"real (\d+) x (\d+)", display)
    w, h = (int(size.group(1)), int(size.group(2))) if size else \
        ((int(real.group(1)), int(real.group(2))) if real else (None, None))
    if not w:
        return None
    parts = [f"{w}x{h} px"]
    if override:
        parts[0] += f" (override {override.group(1)})"
    if density:
        parts.append(f"{density.group(1)} dpi (density)")
    xy_dpi = re.search(r"density \d+ \(([\d.]+) x ([\d.]+)\) dpi", display)
    if xy_dpi and real:
        xdpi, ydpi = float(xy_dpi.group(1)), float(xy_dpi.group(2))
        rw, rh = int(real.group(1)), int(real.group(2))
        if xdpi > 0 and ydpi > 0:
            wi, hi = rw / xdpi, rh / ydpi
            parts.append(f'{(wi * wi + hi * hi) ** 0.5:.1f}" diagonal ({wi:.1f}" x {hi:.1f}")')
    rates = sorted({float(r) for r in re.findall(r"fps=([\d.]+)", display)}, reverse=True)
    if rates:
        parts.append("/".join(f"{r:g}" for r in rates) + " Hz")
    return ", ".join(parts)


def _device_battery_line(battery, cycle_text):
    fields = {}
    for line in battery.splitlines():
        match = re.match(r"^  ([A-Za-z][\w ]*?):\s*(.*)$", line)
        if match and match.group(1) not in fields:
            fields[match.group(1)] = match.group(2).strip()
    if "level" not in fields:
        return None, None
    level = int(fields["level"]) * 100 // max(int(fields.get("scale", "100") or 100), 1)
    status = _BATTERY_STATUS.get(fields.get("status"), fields.get("status", "?"))
    health = _BATTERY_HEALTH.get(fields.get("health"), fields.get("health", "?"))
    parts = [f"{level}% {status}", f"health {health}"]
    temp = fields.get("temperature", "")
    if temp.lstrip("-").isdigit():
        parts.append(f"{int(temp) / 10:.1f}°C")
    volt = fields.get("voltage", "")
    if volt.isdigit():
        parts.append(f"{int(volt) / 1000 if int(volt) > 100 else int(volt):.2f} V")
    if fields.get("technology"):
        parts.append(fields["technology"])
    powered = [name for name in ("AC", "USB", "Wireless", "Dock") if fields.get(f"{name} powered") == "true"]
    parts.append("powered by " + "+".join(powered) if powered else "on battery")
    cycles = cycle_text.strip() if cycle_text.strip().isdigit() else None
    if not cycles:
        cycle_match = re.search(r"^\s*(?:Charge |Charging )?cycle[ _]count:\s*(\d+)", battery, re.I | re.M)
        cycles = cycle_match.group(1) if cycle_match and cycle_match.group(1) != "0" else None
    if cycles:
        parts.append(f"{cycles} cycles")
    # Samsung extras: ASOC = remaining capacity vs. design, BSOH = battery state of health.
    asoc = re.search(r"mSavedBatteryAsoc: \[(\d+)\]", battery)
    bsoh = re.search(r"mSavedBatteryBsoh: (\d+)", battery)
    first_use = re.search(r"FirstUseDate: \[(\d{4})(\d{2})(\d{2})\]", battery)
    if asoc:
        parts.append(f"capacity {asoc.group(1)}%")
    if bsoh:
        parts.append(f"SOH {bsoh.group(1)}%")
    if first_use:
        parts.append("in use since " + "-".join(first_use.groups()))
    color = RED if health not in ("good", "unknown") or level < 15 else (YELLOW if level < 30 else None)
    return ", ".join(parts), color


def _device_wifi_line(wifi_on, wifi):
    if wifi_on.strip() == "0":
        return "disabled"
    state = re.search(r"Supplicant state: (\w+)", wifi)
    if not state:
        return "enabled" if wifi_on.strip() else None
    if state.group(1) != "COMPLETED":
        return f"enabled, not connected ({state.group(1).lower()})"
    ssid = re.search(r"SSID: (.*?), BSSID", wifi)
    parts = [f"connected {ssid.group(1) if ssid else '?'}"]
    for regex, fmt in ((r"RSSI: (-?\d+)", "{} dBm"), (r"Link speed: (\d+)Mbps", "{} Mbps"),
                       (r"Frequency: (\d+)MHz", "{} MHz"), (r"Wi-Fi standard: (\w+)", "{}"),
                       (r"IP: /?([\d.]+)", "IP {}")):
        match = re.search(regex, wifi)
        if match:
            parts.append(fmt.format(match.group(1)))
    return ", ".join(parts)


def _print_device_report(serial, state, attrs, data, usb_host):
    props = data.get("props", {})
    model = props.get("ro.product.model") or attrs.get("model", "").replace("_", " ") or "?"
    print(colored(f"---- {model} ({serial}) ----", CYAN))
    if state != "device":
        print(colored(f"  State      {state} -- no details available", RED))
        print()
        return
    if data.get("error"):
        print(colored(f"  Error      {data['error']}", RED))

    def row(label, value, color=None):
        if value:
            text = f"  {label:<10} {value}"
            print(colored(text, color) if color else text)

    wireless = ":" in serial or "._adb-tls-connect._tcp" in serial
    emulator = props.get("ro.kernel.qemu") == "1" or serial.startswith("emulator-")
    kind = "emulator" if emulator else ("wireless adb" if wireless else "usb")
    row("Device", " ".join(filter(None, [props.get("ro.product.manufacturer"), model,
                                         f"({props['ro.product.device']})" if props.get("ro.product.device") else ""]))
        + f" [{kind}]")
    row("Android", "%s (API %s), build %s, patch %s, %s" % (
        props.get("ro.build.version.release", "?"), props.get("ro.build.version.sdk", "?"),
        props.get("ro.build.display.id", "?"), props.get("ro.build.version.security_patch", "?") or "n/a",
        props.get("ro.build.type", "?")))
    soc = " ".join(filter(None, [props.get("ro.soc.manufacturer"), props.get("ro.soc.model")]))
    hw = props.get("ro.hardware", "")
    board = props.get("ro.board.platform", "")
    hw_parts = [soc or hw, f"hardware {hw}" if soc and hw and hw != props.get("ro.soc.model") else "",
                f"board {board}" if board and board not in (hw, props.get("ro.soc.model")) else "",
                props.get("ro.product.cpu.abi", ""),
                f"{data['nproc']} cores" if data.get("nproc", "").isdigit() else ""]
    row("Hardware", ", ".join(p for p in hw_parts if p))
    row("Memory", _device_memory_line(data.get("meminfo", "")))
    row("Storage", _device_storage_line(data.get("df", "")))
    row("Screen", _device_screen_line(data.get("wm", ""), data.get("display", "")))
    battery, battery_color = _device_battery_line(data.get("battery", ""), data.get("cycle", ""))
    row("Battery", battery, battery_color)
    row("WiFi", _device_wifi_line(data.get("wifi_on", ""), data.get("wifi", "")))
    if kind == "usb":
        host = usb_host.get(serial)
        usb_parts = [_usb_speed_label(host["speed"]) if host else "link speed unknown (host did not report it)"]
        if host and host.get("power"):
            usb_parts.append(host["power"])
        if props.get("sys.usb.config"):
            usb_parts.append(f"functions {props['sys.usb.config']}")
        row("USB", ", ".join(usb_parts), YELLOW if host and "480" in host["speed"] else None)
    uptime = data.get("uptime", "").split()
    if uptime:
        try:
            row("Uptime", _fmt_duration(float(uptime[0])))
        except ValueError:
            pass
    print()


def device_report(pattern=""):
    """--device: report OS, model, hardware, memory, screen, battery, wifi and USB details
    for every attached device (optionally only those whose serial/model contains pattern)."""
    devices = _list_adb_devices()
    needle = pattern.lower()
    if needle:
        devices = [d for d in devices if needle in d[0].lower() or needle in d[2].get("model", "").lower()]
    if not devices:
        print(colored("No devices found." + (f" (matching '{pattern}')" if pattern else ""), RED))
        return
    with ThreadPoolExecutor(max_workers=len(devices) + 1) as pool:
        usb_future = pool.submit(_host_usb_info)
        probes = [pool.submit(_probe_device, serial) if state == "device" else None
                  for serial, state, _ in devices]
        usb_host = usb_future.result()
        results = [p.result() if p else {} for p in probes]
    print(f"{len(devices)} device(s) attached\n")
    for (serial, state, attrs), data in zip(devices, results):
        _print_device_report(serial, state, attrs, data, usb_host)


def do_encode_b64():
    """Base64-encode stdin, one line at a time (a plain base64 text encoder, unrelated to Android)."""
    for line in sys.stdin:
        print(base64.b64encode(line.rstrip().encode("ascii")).decode("ascii"))


def do_decode_b64():
    """Base64-decode stdin, one line at a time (a plain base64 text decoder, unrelated to Android)."""
    for line in sys.stdin:
        print(base64.b64decode(line.rstrip().encode("ascii")).decode("ascii"))


def main():
    parser = argparse.ArgumentParser(
        description="Android Tool - Unified ADB Utility",
        epilog="""
    Usage Examples
        View info for specific apps:
           and-tool.py --info 'com.google.*'
        View fuller info (activities, permissions, flags) for installed apps:
           and-tool.py --verbose --info drop.red
        Table of matching packages (version, code, apk size, updated, targetSdk, installer):
           and-tool.py --packages drop.red
        Add install date, debuggable, and cache/data sizes of debuggable apps:
           and-tool.py --verbose --packages drop.red
        View info and signing details (SHA-1/SHA-256, owner, validity, alias) for a
        local .apk or .aab file (no device required):
           and-tool.py --info build/debug/debug.apk
           and-tool.py --info build/outputs/bundle/release/app-release.aab
        Stop and clear data for an app:
            and-tool.py --stop-and-clear 'atak'
        Uninstall apps matching a pattern:
            and-tool.py --uninstall 'wx2'
        Show recent crash traces from the attached device, deduped to the most
        recent occurrence of each (preceded by a count when duplicated); optionally
        filter by a substring of the trace text (repeat --trace to OR multiple
        include patterns, or prefix with '!' to exclude):
            and-tool.py --trace
            and-tool.py --trace com.foo --trace com.bar
            and-tool.py --trace "!com.foo"
        Clear device logs:
            and-tool.py --clear
        List attached devices with OS/API level, model, hardware, memory,
        storage, screen size, battery level/health, wifi, USB speed and uptime
        (optionally only devices whose serial or model contains a pattern):
            and-tool.py --device
            and-tool.py --device SM-X510
        Base64-encode / base64-decode stdin, one line at a time (plain text
        helpers, no device required):
            and-tool.py --encodeb64 < input.txt
            and-tool.py --decodeb64 < encoded.txt
        List .apk/.aar files under the current (or given) directory:
            and-tool.py --list
            and-tool.py --list-apk build/
            and-tool.py --list-aar build/
        Add --verbose to also show timestamp, package, versionName, versionCode:
            and-tool.py --verbose --list
        Report module list, sdk/version fields, AGP/Gradle versions, and last
        build.gradle modification date for every Android project found under the
        current (or given) director(ies):
            and-tool.py --summary
            and-tool.py --summary ~/projects
            and-tool.py --summary dir1 dir2
        Run './gradlew clean' for every Android project found one directory
        level deep under the current (default) or given director(ies); repeat
        --clean-gradle to scan more than one directory:
            and-tool.py --clean-gradle
            and-tool.py --clean-gradle ~/projects
            and-tool.py --clean-gradle dir1 --clean-gradle dir2
        Install an apk (searches and prompts if there are multiple matches; if the
        apk's package is already installed, shows its --info summary and asks to
        confirm. If the installed apk is byte-for-byte identical to the on-disk apk,
        skips the install instead of prompting. If the installed and new apk are
        signed with different certs, confirming uninstalls the old copy first instead
        of waiting for adb install to fail; otherwise, on an install failure, offers
        to uninstall and retry):
            and-tool.py --install
            and-tool.py --install build/
            and-tool.py --install debug
            and-tool.py --install build/debug/debug.apk
        Launch an installed app (only launches if the pattern matches a single
        package, otherwise prompts to choose which one; add --start to --install to
        launch the just-installed apk, or use --start alone with no pattern to
        install from the current directory and then launch it):
            and-tool.py --start com.full.package.name
            and-tool.py --start full
            and-tool.py --install --start
            and-tool.py --start
        Enable or disable adb over wifi on the connected (USB) device (combine
        with --start to launch an app right after toggling):
            and-tool.py --wifi-adb on
            and-tool.py --wifi-adb off
            and-tool.py --wifi-adb on --start full
        Reformat a saved adb logcat file (full '-v threadtime', or the
        date/PID-less format some colorized wrappers like pidcat produce;
        ANSI color codes already in the file are stripped) to make startup/UI
        delays easier to spot (no device required): shows 'main' for the main
        thread, replaces the timestamp with an offset from the first line,
        marks gaps, and collapses runs of near-identical lines to their
        first/last entry:
            and-tool.py --log-time ~/Downloads/log.txt
            and-tool.py --log-time log.txt --gap-seconds 0.5
            and-tool.py --log-time log.txt --collapse-min 0
        Dump the logcat for a running process, matched by partial package/process
        name; prompts with a numbered list to choose when more than one process
        matches:
            and-tool.py --log-pid drop.red

    Action flags accept any unambiguous prefix, e.g. --info, --inf, --i
    """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    actions = parser.add_mutually_exclusive_group(required=False)
    for name in ("uninstall", "packages", "info", "stop-and-clear", "clear", "encodeb64", "decodeb64", "list-apk", "list-aar", "list", "install", "summary", "device"):
        if name == "device":
            help_text = ("device action using adb (accepts any unambiguous prefix): list every attached device with its "
                         "Android/API level, model, hardware, memory, storage, screen size, battery level/health, wifi "
                         "connection, USB link speed and uptime; optional pattern filters by serial or model")
        elif name == "info":
            help_text = ("info action using adb, or for a local .apk (aapt + apksigner) or .aab (bundletool) file: "
                         "package/version/permissions plus signing certificate SHA-1/SHA-256/MD5, owner, validity "
                         "and key alias (accepts any unambiguous prefix)")
        elif name == "encodeb64":
            help_text = ("base64 encoder (no device required): reads stdin and prints each line base64-encoded, "
                         "one output line per input line (accepts any unambiguous prefix)")
        elif name == "decodeb64":
            help_text = ("base64 decoder (no device required): reads base64 text from stdin and prints each line "
                         "decoded, one output line per input line (accepts any unambiguous prefix)")
        elif name in ("uninstall", "packages", "stop-and-clear", "clear", "install"):
            help_text = f"{name} action using adb (accepts any unambiguous prefix)"
        else:
            help_text = f"{name} action (accepts any unambiguous prefix)"
        actions.add_argument(f"--{name}", dest="action", action="store_const", const=name, help=help_text)
    actions.add_argument(
        "--trace",
        dest="trace_filters",
        nargs="?",
        const="",
        action="append",
        default=None,
        metavar="[!]PATTERN",
        help="trace action using adb (accepts any unambiguous prefix): show FATAL EXCEPTION crash traces from logcat, "
        "deduped to the most recent occurrence of each (preceded by a count when there were duplicates). Repeat "
        "--trace PATTERN to only show traces whose text contains PATTERN (case-insensitive, OR'd together), or --trace '!PATTERN' to "
        "exclude traces containing PATTERN; include and exclude filters can be combined. With no PATTERN, shows all traces",
    )
    actions.add_argument("--wifi-adb", dest="wifi_adb", choices=["on", "off"], help="Enable or disable adb over wifi on the connected device. Can be combined with --start to launch an app right after toggling")
    actions.add_argument(
        "--log-pid",
        dest="log_pid_pattern",
        metavar="PARTIAL_PKG_NAME",
        help="log-pid action using adb: finds running process(es) whose name contains PARTIAL_PKG_NAME "
        "(case-insensitive substring, via 'adb shell ps -A'), prompting to choose by number when more than "
        "one matches, then dumps that process's log via 'adb logcat --pid=<pid> -d'",
    )
    actions.add_argument(
        "--clean-gradle",
        dest="clean_gradle_dirs",
        nargs="?",
        const=".",
        action="append",
        default=None,
        metavar="DIR",
        help="clean-gradle action: scans DIR (default '.') one level deep for build.gradle projects and runs 'gradlew clean' in each; repeat --clean-gradle DIR to scan multiple directories",
    )
    actions.add_argument(
        "--log-time",
        dest="log_time_path",
        metavar="LOGFILE",
        help="log-time action (no device required): reformats a saved adb logcat file (full '-v threadtime', or the "
        "date/PID-less format some colorized wrappers like pidcat produce; any ANSI color codes already in the file "
        "are stripped) to make startup/UI-responsiveness delays easier to spot -- shows the thread column as 'main' "
        "for the main thread, replaces the timestamp column with an offset from the first line, marks gaps of "
        "--gap-seconds or more, and collapses runs of --collapse-min or more consecutive structurally-identical "
        "lines to their first/last entry",
    )

    parser.add_argument("patterns", nargs="*", default=[], help="Partial package name (substring match, case-insensitive), a path to a local .apk/.aab file for --info (or .apk for --install), a directory to search for --list/--list-apk/--list-aar/--install (defaults to '.'), one or more directories to search for --summary (defaults to '.'), or a partial .apk filename for --install. Defaults to matching every installed package")
    parser.add_argument("--start", action="store_true", help="Launch an installed app using adb, matching pattern. With --install, launches the just-installed apk instead of matching pattern against installed packages. Alone with no pattern, installs an apk found under '.' first, then launches it")
    parser.add_argument("--verbose", "-v", action="store_true", help="With --info, show fuller dumpsys breakdown: activities, permissions, flags. With --packages, add install date, debuggable, and cache/data sizes of debuggable apps (run-as). With --list/--list-apk/--list-aar, also show timestamp, package, versionName, versionCode")
    parser.add_argument("--gap-seconds", type=float, default=1.0, metavar="SECS", help="With --log-time, mark gaps of at least SECS between consecutive log lines (default 1.0)")
    parser.add_argument("--collapse-min", type=int, default=5, metavar="N", help="With --log-time, collapse runs of at least N consecutive structurally-identical log lines (default 5); use 0 to disable collapsing")
    parser.add_argument("--version", "-V", action="version", version=f"and-tool {VERSION}")

    args = parser.parse_args()

    if (not args.action and not args.start and not args.wifi_adb and args.clean_gradle_dirs is None
            and args.trace_filters is None and not args.log_time_path and not args.log_pid_pattern):
        parser.error("one of the action arguments is required")
    if args.start and args.action and args.action != "install":
        parser.error("--start can only be combined with --install")
    if len(args.patterns) > 1 and args.action != "summary":
        parser.error("only --summary accepts more than one directory argument")
    if args.clean_gradle_dirs is not None and args.patterns:
        parser.error("--clean-gradle takes its directories via repeated '--clean-gradle DIR', not positional arguments")
    if args.trace_filters is not None and args.patterns:
        parser.error("--trace takes its filters via repeated '--trace [!]PATTERN', not positional arguments")
    if args.log_time_path and args.patterns:
        parser.error("--log-time takes its file via '--log-time LOGFILE', not positional arguments")

    if args.clean_gradle_dirs is not None:
        return clean_gradle(args.clean_gradle_dirs)

    if args.action == "encodeb64":
        return do_encode_b64()
    if args.action == "decodeb64":
        return do_decode_b64()
    if args.trace_filters is not None:
        return ADBTool().trace(args.trace_filters)
    if args.log_time_path:
        return log_time(args.log_time_path, gap_seconds=args.gap_seconds, collapse_min=args.collapse_min)
    if args.log_pid_pattern:
        return ADBTool().log_pid(args.log_pid_pattern)

    pattern = args.patterns[0] if args.patterns else ""

    if args.action == "info" and pattern and os.path.isfile(pattern):
        if pattern.lower().endswith(".apk"):
            return apk_info(pattern)
        if pattern.lower().endswith(".aab"):
            return aab_info(pattern)

    if args.action == "device":
        return device_report(pattern)
    if args.action == "list-apk":
        return list_apk(pattern or ".", verbose=args.verbose)
    if args.action == "list-aar":
        return list_aar(pattern or ".", verbose=args.verbose)
    if args.action == "list":
        return list_all(pattern or ".", verbose=args.verbose)
    if args.action == "summary":
        return summary(args.patterns or ["."])

    tool = ADBTool()
    if args.wifi_adb:
        tool.wifi_adb(args.wifi_adb == "on")
        if not args.start:
            return

    if args.action == "uninstall":
        tool.uninstall(pattern)
    elif args.action == "packages":
        tool.packages(pattern, verbose=args.verbose)
    elif args.action == "info":
        tool.info(pattern, verbose=args.verbose)
    elif args.action == "stop-and-clear":
        tool.stop_and_clear(pattern)
    elif args.action == "clear":
        tool.clear_logs()
    elif args.action == "install":
        pkg = tool.install(pattern)
        if pkg and args.start:
            tool.launch(pkg)
    elif args.start:
        if pattern:
            tool.start(pattern)
        else:
            pkg = tool.install(pattern)
            if pkg:
                tool.launch(pkg)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)
