#!/usr/bin/env python3
"""Hide functionfs 'adb' (/dev/usb-ffs/adb) and KSU/susfs4ksu mounts from user apps in procfs mount views."""

import pathlib
import sys

TARGET = "\tif (r->mnt_id >= DEFAULT_KSU_MNT_ID)\n\t\treturn 0;\n"
INJECT = (
    "\tif (r->mnt_id >= DEFAULT_KSU_MNT_ID)\n"
    "\t\treturn 0;\n"
    "\tif (susfs_is_current_app_uid()) {\n"
    "\t\tif (sb && sb->s_type && sb->s_type->name &&\n"
    '\t\t    !strcmp(sb->s_type->name, "functionfs") &&\n'
    '\t\t    r->mnt_devname && !strcmp(r->mnt_devname, "adb"))\n'
    "\t\t\treturn 0;\n"
    "\t\tif (r->mnt_devname && (!strcmp(r->mnt_devname, \"KSU\") ||\n"
    '\t\t    strstr(r->mnt_devname, "susfs4ksu") ||\n'
    '\t\t    strstr(r->mnt_devname, "adb_root")))\n'
    "\t\t\treturn 0;\n"
    "\t}\n"
)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <fs/proc_namespace.c>", file=sys.stderr)
        return 2

    path = pathlib.Path(sys.argv[1])
    if not path.is_file():
        print(f"[-] {path} not found; skipping adb mount hide", file=sys.stderr)
        return 0

    src = path.read_text(encoding="utf-8")
    changed = False

    if '!strcmp(r->mnt_devname, "adb")' not in src:
        count = src.count(TARGET)
        if count == 0:
            print(f"[-] {path}: anchor not found (SUSFS_SUS_MOUNT absent?)", file=sys.stderr)
            return 0
        src = src.replace(TARGET, INJECT)
        changed = True
        print(f"[+] Patched {path}: hid functionfs 'adb' + KSU/susfs4ksu mounts in {count} procfs view(s)")

    open_target = "\tif (static_branch_likely(&susfs_is_hide_sus_mnts_for_non_su_procs_enabled)) {\n"
    open_inject = "\tif (static_branch_likely(&susfs_is_hide_sus_mnts_for_non_su_procs_enabled) || susfs_is_current_app_uid()) {\n"
    if open_target in src:
        open_count = src.count(open_target)
        src = src.replace(open_target, open_inject)
        changed = True
        print(f"[+] Patched {path}: forced app UIDs through susfs_show_* in {open_count} open handler(s)")

    if changed:
        path.write_text(src, encoding="utf-8")
    else:
        print(f"[*] {path} already patched for adb functionfs mount hide")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
