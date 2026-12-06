#!/usr/bin/env python3
"""Hide /dev/usb-ffs/adb (functionfs 'adb') from user apps in procfs mount views."""

import pathlib
import sys

TARGET = "\tif (r->mnt_id >= DEFAULT_KSU_MNT_ID)\n\t\treturn 0;\n"
INJECT = (
    "\tif (r->mnt_id >= DEFAULT_KSU_MNT_ID)\n"
    "\t\treturn 0;\n"
    "\tif (susfs_is_current_app_uid() && sb && sb->s_type && sb->s_type->name &&\n"
    '\t    !strcmp(sb->s_type->name, "functionfs") &&\n'
    '\t    r->mnt_devname && !strcmp(r->mnt_devname, "adb"))\n'
    "\t\treturn 0;\n"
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
    if '!strcmp(r->mnt_devname, "adb")' in src:
        print(f"[*] {path} already patched for adb functionfs mount hide")
        return 0

    count = src.count(TARGET)
    if count == 0:
        print(f"[-] {path}: anchor not found (SUSFS_SUS_MOUNT absent?)", file=sys.stderr)
        return 0

    path.write_text(src.replace(TARGET, INJECT), encoding="utf-8")
    print(f"[+] Patched {path}: hid functionfs 'adb' mount in {count} procfs view(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
