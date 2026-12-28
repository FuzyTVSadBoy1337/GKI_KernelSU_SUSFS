#!/usr/bin/env python3
"""
susfs_hide_adb_deep.py — 10-Layer Deep Kernel-Level Stealth Suite for GKI (UID >= 10000 user apps & isolated services).

Zero KMI/ABI breakage:
  - Modifies only function bodies & static initializers; adds only static inline helpers.
  - 0 changes to exported struct layouts or Module.symvers CRCs.
  - All app-facing filters are strictly gated by susfs_is_current_app_uid(), preserving 100% normal
    operation for root (0), system (1000), shell/adbd (2000), init, and vendor daemons.

Layers:
  1. fs/proc/version.c             : Synchronize /proc/version with SUSFS spoofed uname() ([CRITICAL-3] fix).
  2. kernel/utsname_sysctl.c       : Synchronize /proc/sys/kernel/{osrelease,version} with SUSFS spoofed uname().
  3. fs/susfs.c                    : Boot-tick-0 silent SUSFS log (susfs_is_log_enabled=false), rename
                                     'susfs_sdcard_monitor' kthread -> 'kworker/sd_mon', and pre-seed exact
                                     stock Xiaomi 14 HyperOS 4 (6.1.157) uname/version at boot tick 0.
  4. kernel/printk/printk.c        : Enforce dmesg_restrict = 1 from boot tick 0 ([MEDIUM-13] fix).
  5. fs/namei.c                    : VFS lookup (-ENOENT) stealth for /dev/socket/adbd, ffs.adb, susfs4ksu,
                                     and /proc/fs/jbd2/loop* (preserves stock -EACCES on /data/adb & /dev/usb-ffs).
  6. fs/readdir.c                  : getdents/getdents64 stealth for adbd, ffs.adb, susfs4ksu, and /proc/fs/jbd2/loop*-8.
  7. net/unix/af_unix.c            : Hide adbd, jdwp, @zn_*, zygisk, magisk, ksu, lspd, tricky, susfs, frida
                                     from /proc/net/unix.
  8. net/ipv4/tcp_ipv4.c & ipv6    : Hide ADB TCP (5555) and debug ports (27042, 27043) in active & TIME_WAIT views.
  9. drivers/usb/gadget/configfs.c : Strip 'adb' / 'ffs.adb' from USB gadget configuration strings read by user apps.
 10. fs/proc/array.c               : Always report TracerPid: 0 in /proc/<pid>/status for user apps.
"""

import pathlib
import re
import sys

STOCK_61157_RELEASE = "6.1.157-android14-11-g14047afecd8b-ab16012876"
STOCK_61157_VERSION = "#1 SMP PREEMPT Tue Aug  4 11:44:32 UTC 2026"


def ensure_include(src: str, header: str, guard: str = "CONFIG_KSU_SUSFS") -> str:
    inc_line = f"#include <{header}>"
    if inc_line in src:
        return src
    extra = "#include <linux/cred.h>\n#include <linux/sched.h>\n" if header == "linux/susfs_def.h" else ""
    block = f"#ifdef {guard}\n{extra}{inc_line}\n#endif\n"
    matches = list(re.finditer(r"^#include\s+[<\"][^\n]+[>\"]\n", src[:6000], re.MULTILINE))
    if matches:
        last_m = matches[-1]
        return src[: last_m.end()] + block + src[last_m.end() :]
    return block + src


def extract_uname_spoof_from_sys_c(root: pathlib.Path):
    """Extract exact extern declarations and call snippet used by SUSFS in kernel/sys.c."""
    sys_c = root / "kernel" / "sys.c"
    if not sys_c.is_file():
        return None, None
    txt = sys_c.read_text(encoding="utf-8")
    # Find extern block before SYSCALL_DEFINE1(newuname, ...)
    m_nu = re.search(r"SYSCALL_DEFINE1\(newuname,", txt)
    if not m_nu:
        return None, None
    window_before = txt[max(0, m_nu.start() - 600) : m_nu.start()]
    extern_blocks = list(
        re.finditer(
            r"#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n(.*?)#endif[^\n]*\n",
            window_before,
            re.DOTALL,
        )
    )
    window_after = txt[m_nu.start() : m_nu.start() + 700]
    call_blocks = list(
        re.finditer(
            r"#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n(.*?)#endif[^\n]*\n",
            window_after,
            re.DOTALL,
        )
    )
    if not extern_blocks or not call_blocks:
        return None, None
    return extern_blocks[-1].group(1), call_blocks[0].group(1)


def patch_proc_version_and_sysctl(root: pathlib.Path) -> None:
    extern_body, call_body = extract_uname_spoof_from_sys_c(root)
    if not extern_body or not call_body:
        print("[-] Could not extract SUSFS uname spoof hooks from kernel/sys.c; skipping version/sysctl sync", file=sys.stderr)
        return

    # 1. fs/proc/version.c
    ver_c = root / "fs" / "proc" / "version.c"
    if ver_c.is_file():
        src = ver_c.read_text(encoding="utf-8")
        if "CONFIG_KSU_SUSFS_SPOOF_UNAME" not in src:
            pat = re.compile(
                r"static int version_proc_show\(struct seq_file \*m, void \*v\)\s*\{\s*"
                r"seq_printf\(m,\s*linux_proc_banner,\s*"
                r"utsname\(\)->sysname,\s*"
                r"utsname\(\)->release,\s*"
                r"utsname\(\)->version\);\s*"
                r"return 0;\s*\}",
                re.DOTALL,
            )
            if pat.search(src):
                repl = (
                    "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
                    + extern_body
                    + "#endif\n\n"
                    "static int version_proc_show(struct seq_file *m, void *v)\n"
                    "{\n"
                    "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
                    "\tstruct new_utsname tmp;\n\n"
                    "\tdown_read(&uts_sem);\n"
                    "\tmemcpy(&tmp, utsname(), sizeof(tmp));\n"
                    + call_body
                    + "\tup_read(&uts_sem);\n"
                    "\tseq_printf(m, linux_proc_banner,\n"
                    "\t\ttmp.sysname,\n"
                    "\t\ttmp.release,\n"
                    "\t\ttmp.version);\n"
                    "\treturn 0;\n"
                    "#else\n"
                    "\tseq_printf(m, linux_proc_banner,\n"
                    "\t\tutsname()->sysname,\n"
                    "\t\tutsname()->release,\n"
                    "\t\tutsname()->version);\n"
                    "\treturn 0;\n"
                    "#endif\n"
                    "}"
                )
                src = pat.sub(lambda _: repl, src, count=1)
                if "static_branch_" in call_body:
                    src = ensure_include(src, "linux/jump_label.h", "CONFIG_KSU_SUSFS_SPOOF_UNAME")
                src = ensure_include(src, "linux/string.h", "CONFIG_KSU_SUSFS_SPOOF_UNAME")
                ver_c.write_text(src, encoding="utf-8")
                print(f"[+] Patched {ver_c}: synced /proc/version with SUSFS spoofed uname")
            else:
                print(f"[-] {ver_c}: version_proc_show anchor not matched", file=sys.stderr)

    # 2. kernel/utsname_sysctl.c
    uts_c = root / "kernel" / "utsname_sysctl.c"
    if uts_c.is_file():
        src = uts_c.read_text(encoding="utf-8")
        if "CONFIG_KSU_SUSFS_SPOOF_UNAME" not in src:
            fn_anchor = "static int proc_do_uts_string("
            copy_anchor = "\t\tmemcpy(tmp_data, get_uts(table), sizeof(tmp_data));\n"
            if fn_anchor in src and copy_anchor in src:
                extern_wrap = "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n" + extern_body + "#endif\n\n"
                fn_idx = src.index(fn_anchor)
                inject_copy = (
                    copy_anchor
                    + "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
                    "\t\t{\n"
                    "\t\t\tstruct new_utsname tmp;\n\n"
                    "\t\t\tmemcpy(&tmp, utsname(), sizeof(tmp));\n"
                    + "\n".join("\t\t" + ln if ln.strip() else ln for ln in call_body.splitlines())
                    + "\n"
                    "\t\t\tif ((void *)table->data == (void *)init_uts_ns.name.release)\n"
                    "\t\t\t\tstrscpy(tmp_data, tmp.release, sizeof(tmp_data));\n"
                    "\t\t\telse if ((void *)table->data == (void *)init_uts_ns.name.version)\n"
                    "\t\t\t\tstrscpy(tmp_data, tmp.version, sizeof(tmp_data));\n"
                    "\t\t}\n"
                    "#endif\n"
                )
                src = src.replace(copy_anchor, inject_copy, 1)
                fn_idx = src.index(fn_anchor)
                src = src[:fn_idx] + extern_wrap + src[fn_idx:]
                if "static_branch_" in call_body:
                    src = ensure_include(src, "linux/jump_label.h", "CONFIG_KSU_SUSFS_SPOOF_UNAME")
                uts_c.write_text(src, encoding="utf-8")
                print(f"[+] Patched {uts_c}: synced /proc/sys/kernel/{{osrelease,version}} with SUSFS spoofed uname")
            else:
                print(f"[-] {uts_c}: proc_do_uts_string anchor not matched", file=sys.stderr)


def patch_susfs_and_printk(root: pathlib.Path) -> None:
    # 3. fs/susfs.c: silent log from boot tick 0 + stealth kthread name + pre-seed 6.1.157 stock uname
    susfs_c = root / "fs" / "susfs.c"
    if susfs_c.is_file():
        src = susfs_c.read_text(encoding="utf-8")
        changed = []
        if "DEFINE_STATIC_KEY_TRUE(susfs_is_log_enabled);" in src:
            src = src.replace(
                "DEFINE_STATIC_KEY_TRUE(susfs_is_log_enabled);",
                "DEFINE_STATIC_KEY_FALSE(susfs_is_log_enabled);",
            )
            src = src.replace(
                "static_branch_likely(&susfs_is_log_enabled)",
                "static_branch_unlikely(&susfs_is_log_enabled)",
            )
            changed.append("static_key log default=false")
        elif "bool susfs_is_log_enabled __read_mostly = true;" in src:
            src = src.replace(
                "bool susfs_is_log_enabled __read_mostly = true;",
                "bool susfs_is_log_enabled __read_mostly = false;",
            )
            changed.append("bool log default=false")

        if '"susfs_sdcard_monitor"' in src:
            src = src.replace('"susfs_sdcard_monitor"', '"kworker/sd_mon"')
            changed.append("kthread->kworker/sd_mon")

        # Pre-seed stock Xiaomi 14 HyperOS 4 (6.1.157) uname at susfs_init() if running on 6.1.157
        init_m = re.search(r"(void susfs_init\(void\)\s*\{\\?\n)", src)
        if init_m and "STOCK_61157_PRESEED" not in src and "my_uname" in src:
            has_static_key = "susfs_is_uname_spoof_buffer_set" in src
            has_seqlock = "susfs_uname_seqlock" in src
            has_spinlock = "susfs_spin_lock_uname" in src
            lock_in = (
                "\t\twrite_seqlock(&susfs_uname_seqlock);\n"
                if has_seqlock
                else ("\t\tspin_lock(&susfs_spin_lock_uname);\n" if has_spinlock else "")
            )
            lock_out = (
                "\t\twrite_sequnlock(&susfs_uname_seqlock);\n"
                if has_seqlock
                else ("\t\tspin_unlock(&susfs_spin_lock_uname);\n" if has_spinlock else "")
            )
            enable_key = (
                "\t\tif (!static_key_enabled(&susfs_is_uname_spoof_buffer_set))\n"
                "\t\t\tstatic_branch_enable(&susfs_is_uname_spoof_buffer_set);\n"
                if has_static_key
                else ""
            )
            preseed = (
                "#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n"
                "\t/* STOCK_61157_PRESEED */\n"
                '\tif (!strncmp(utsname()->release, "6.1.157-", 8) && my_uname.release[0] == \'\\0\') {\n'
                + lock_in
                + f'\t\tstrscpy(my_uname.release, "{STOCK_61157_RELEASE}", __NEW_UTS_LEN);\n'
                + f'\t\tstrscpy(my_uname.version, "{STOCK_61157_VERSION}", __NEW_UTS_LEN);\n'
                + lock_out
                + enable_key
                + "\t}\n"
                "#endif\n"
            )
            src = src[: init_m.start()] + "void susfs_init(void) {\n" + preseed + src[init_m.end() :]
            changed.append("6.1.157 stock uname pre-seed")

        if changed:
            susfs_c.write_text(src, encoding="utf-8")
            print(f"[+] Patched {susfs_c}: {', '.join(changed)}")

    # 4. kernel/printk/printk.c: enforce dmesg_restrict = 1 from boot tick 0
    printk_c = root / "kernel" / "printk" / "printk.c"
    if printk_c.is_file():
        src = printk_c.read_text(encoding="utf-8")
        old_line = "int dmesg_restrict = IS_ENABLED(CONFIG_SECURITY_DMESG_RESTRICT);"
        if old_line in src:
            src = src.replace(old_line, "int dmesg_restrict = 1;", 1)
            printk_c.write_text(src, encoding="utf-8")
            print(f"[+] Patched {printk_c}: enforced dmesg_restrict = 1 at boot tick 0")


def patch_vfs_namei_and_readdir(root: pathlib.Path) -> None:
    # 5. fs/namei.c: hide /dev/socket/adbd, ffs.adb, susfs4ksu, and /proc/fs/jbd2/loop* on lookup
    namei_c = root / "fs" / "namei.c"
    if namei_c.is_file():
        src = namei_c.read_text(encoding="utf-8")
        if "susfs_hide_vfs_component" not in src:
            wc_anchor = "static const char *walk_component(struct nameidata *nd, int flags)\n{"
            ol_anchor = "static const char *open_last_lookups(struct nameidata *nd,"
            if wc_anchor in src and ol_anchor in src:
                helper = (
                    "#ifdef CONFIG_KSU_SUSFS\n"
                    "static inline bool susfs_hide_vfs_component(const struct dentry *dir, const struct qstr *name)\n"
                    "{\n"
                    "\tconst unsigned char *n;\n"
                    "\tunsigned int nlen;\n"
                    "\tconst unsigned char *p;\n"
                    "\tunsigned int plen;\n\n"
                    "\tif (!susfs_is_current_app_uid() || !name || !name->name)\n"
                    "\t\treturn false;\n"
                    "\tn = name->name;\n"
                    "\tnlen = name->len;\n"
                    '\tif (nlen == 7 && !memcmp(n, "ffs.adb", 7))\n'
                    "\t\treturn true;\n"
                    '\tif (nlen == 9 && !memcmp(n, "susfs4ksu", 9))\n'
                    "\t\treturn true;\n"
                    "\tif (!dir || !dir->d_name.name)\n"
                    "\t\treturn false;\n"
                    "\tp = dir->d_name.name;\n"
                    "\tplen = dir->d_name.len;\n"
                    '\tif (nlen == 4 && !memcmp(n, "adbd", 4) &&\n'
                    '\t    plen == 6 && !memcmp(p, "socket", 6))\n'
                    "\t\treturn true;\n"
                    '\tif (plen == 4 && !memcmp(p, "jbd2", 4) &&\n'
                    '\t    nlen >= 6 && !memcmp(n, "loop", 4))\n'
                    "\t\treturn true;\n"
                    "\treturn false;\n"
                    "}\n"
                    "#endif\n\n"
                )
                wc_idx = src.index(wc_anchor)
                # Inject inside walk_component right after local declarations + LAST_NORM guard
                m_wc_norm = re.search(
                    r"(if\s*\(unlikely\(nd->last_type\s*!=\s*LAST_NORM\)\)\s*\{.*?\n\t\}\n)",
                    src[wc_idx : wc_idx + 1200],
                    re.DOTALL,
                )
                ol_idx = src.index(ol_anchor)
                m_ol_body = re.search(
                    r"(nd->flags\s*\|=\s*op->intent;\n)",
                    src[ol_idx : ol_idx + 1200],
                )
                if m_wc_norm and m_ol_body:
                    ol_pos = ol_idx + m_ol_body.end()
                    ol_inject = (
                        "#ifdef CONFIG_KSU_SUSFS\n"
                        "\tif (nd->last_type == LAST_NORM && susfs_hide_vfs_component(nd->path.dentry, &nd->last))\n"
                        "\t\treturn ERR_PTR(-ENOENT);\n"
                        "#endif\n"
                    )
                    src = src[:ol_pos] + ol_inject + src[ol_pos:]

                    wc_pos = wc_idx + m_wc_norm.end()
                    wc_inject = (
                        "#ifdef CONFIG_KSU_SUSFS\n"
                        "\tif (susfs_hide_vfs_component(nd->path.dentry, &nd->last))\n"
                        "\t\treturn ERR_PTR(-ENOENT);\n"
                        "#endif\n"
                    )
                    src = src[:wc_pos] + wc_inject + src[wc_pos:]
                    src = src[:wc_idx] + helper + src[wc_idx:]
                    src = ensure_include(src, "linux/susfs_def.h")
                    namei_c.write_text(src, encoding="utf-8")
                    print(f"[+] Patched {namei_c}: VFS lookup stealth for /dev/socket/adbd, ffs.adb, susfs4ksu, jbd2/loop*")
                else:
                    print(f"[-] {namei_c}: inner walk_component/open_last_lookups anchors not found", file=sys.stderr)

    # 6. fs/readdir.c: hide adbd, ffs.adb, susfs4ksu, and /proc/fs/jbd2/loop*-8 in filldir/filldir64/compat_filldir
    readdir_c = root / "fs" / "readdir.c"
    if readdir_c.is_file():
        src = readdir_c.read_text(encoding="utf-8")
        if "susfs_hide_dirent_name" not in src:
            pat = re.compile(
                r"(#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n)"
                r"(\tinode = ilookup\(buf->sb, ino\);\n.*?\t\t(return (?:true|0);)\n)",
                re.DOTALL,
            )
            matches = list(pat.finditer(src))
            if matches:
                helper = (
                    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n"
                    "static inline bool susfs_hide_dirent_name(const struct super_block *sb, const char *name, int namlen)\n"
                    "{\n"
                    "\tif (!susfs_is_current_app_uid() || !name || namlen <= 0)\n"
                    "\t\treturn false;\n"
                    '\tif (namlen == 4 && !memcmp(name, "adbd", 4))\n'
                    "\t\treturn true;\n"
                    '\tif (namlen == 7 && !memcmp(name, "ffs.adb", 7))\n'
                    "\t\treturn true;\n"
                    '\tif (namlen == 9 && !memcmp(name, "susfs4ksu", 9))\n'
                    "\t\treturn true;\n"
                    "\tif (sb && sb->s_type && sb->s_type->name &&\n"
                    '\t    !strcmp(sb->s_type->name, "proc") &&\n'
                    '\t    namlen >= 6 && !memcmp(name, "loop", 4) &&\n'
                    "\t    name[namlen - 2] == '-' && name[namlen - 1] == '8')\n"
                    "\t\treturn true;\n"
                    "\treturn false;\n"
                    "}\n"
                    "#endif\n\n"
                )
                for m in reversed(matches):
                    ret_stmt = m.group(3)
                    guard = f"\tif (susfs_hide_dirent_name(buf->sb, name, namlen))\n\t\t{ret_stmt}\n"
                    src = src[: m.end(1)] + guard + src[m.end(1) :]
                first_cb = src.find("struct linux_dirent {")
                if first_cb == -1:
                    first_cb = src.find("static ")
                src = src[:first_cb] + helper + src[first_cb:]
                src = ensure_include(src, "linux/susfs_def.h", "CONFIG_KSU_SUSFS_SUS_PATH")
                readdir_c.write_text(src, encoding="utf-8")
                print(f"[+] Patched {readdir_c}: hid adbd, ffs.adb, susfs4ksu, jbd2/loop*-8 in {len(matches)} filldir callback(s)")
            else:
                print(f"[-] {readdir_c}: SUSFS filldir anchor not found", file=sys.stderr)


def patch_af_unix(root: pathlib.Path) -> None:
    # 7. net/unix/af_unix.c: hide adbd, jdwp, @zn_*, zygisk, magisk, ksu, lspd, tricky, susfs, frida
    path = root / "net" / "unix" / "af_unix.c"
    if not path.is_file():
        return
    src = path.read_text(encoding="utf-8")
    if "susfs_hide_adb_unix_addr" in src:
        return

    anchor = "static int unix_seq_show(struct seq_file *seq, void *v)\n{"
    idx = src.find(anchor)
    if idx == -1:
        print(f"[-] {path}: unix_seq_show anchor not found", file=sys.stderr)
        return

    helper = (
        "#ifdef CONFIG_KSU_SUSFS\n"
        "static inline bool susfs_hide_adb_unix_addr(const struct unix_address *addr)\n"
        "{\n"
        "\tconst char *p;\n"
        "\tint len;\n\n"
        "\tif (!addr || addr->len <= (int)sizeof(short))\n"
        "\t\treturn false;\n"
        "\tp = addr->name->sun_path;\n"
        "\tlen = addr->len - (int)sizeof(short);\n"
        "\tif (len > 0 && p[0] == '\\0') {\n"
        "\t\tp++;\n"
        "\t\tlen--;\n"
        "\t}\n"
        "\tif (len <= 0)\n"
        "\t\treturn false;\n"
        '\tif (strnstr(p, "adbd", len) ||\n'
        '\t    strnstr(p, "jdwp", len) ||\n'
        '\t    strnstr(p, "zn_", len) ||\n'
        '\t    strnstr(p, "zygisk", len) ||\n'
        '\t    strnstr(p, "magisk", len) ||\n'
        '\t    strnstr(p, "kernelsu", len) ||\n'
        '\t    strnstr(p, "ksud", len) ||\n'
        '\t    strnstr(p, "lspd", len) ||\n'
        '\t    strnstr(p, "lsposed", len) ||\n'
        '\t    strnstr(p, "tricky", len) ||\n'
        '\t    strnstr(p, "susfs", len) ||\n'
        '\t    strnstr(p, "frida", len))\n'
        "\t\treturn true;\n"
        "\treturn false;\n"
        "}\n"
        "#endif\n\n"
    )

    lock_anchor = "\t\tunix_state_lock(s);\n"
    lock_pos = src.find(lock_anchor, idx)
    if lock_pos == -1 or lock_pos - idx > 1500:
        print(f"[-] {path}: unix_state_lock(s) not found inside unix_seq_show", file=sys.stderr)
        return

    inject = (
        "\t\tunix_state_lock(s);\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\t\tif (susfs_is_current_app_uid() && susfs_hide_adb_unix_addr(u->addr)) {\n"
        "\t\t\tunix_state_unlock(s);\n"
        "\t\t\treturn 0;\n"
        "\t\t}\n"
        "#endif\n"
    )
    src = src[:lock_pos] + inject + src[lock_pos + len(lock_anchor) :]
    src = src[:idx] + helper + src[idx:]
    src = ensure_include(src, "linux/susfs_def.h")
    path.write_text(src, encoding="utf-8")
    print(f"[+] Patched {path}: hid adbd/jdwp/zn_/zygisk/ksu/lspd/tricky/frida sockets in /proc/net/unix")


def patch_tcp_file(path: pathlib.Path, funcs: list) -> None:
    # 8. net/ipv4/tcp_ipv4.c & net/ipv6/tcp_ipv6.c: hide ports 5555, 27042, 27043
    if not path.is_file():
        return
    src = path.read_text(encoding="utf-8")
    if "susfs_hide_debug_tcp_port" in src:
        return

    helper = (
        "#ifdef CONFIG_KSU_SUSFS\n"
        "static inline bool susfs_hide_debug_tcp_port(__u16 srcp, __u16 destp)\n"
        "{\n"
        "\tif (!susfs_is_current_app_uid())\n"
        "\t\treturn false;\n"
        "\treturn srcp == 5555 || destp == 5555 ||\n"
        "\t       srcp == 27042 || destp == 27042 ||\n"
        "\t       srcp == 27043 || destp == 27043;\n"
        "}\n"
        "#endif\n\n"
    )

    patched_count = 0
    first_fn_idx = None
    for func_name in funcs:
        fn_idx = src.find(func_name)
        if fn_idx == -1:
            continue
        if first_fn_idx is None or fn_idx < first_fn_idx:
            first_fn_idx = fn_idx
        chunk = src[fn_idx : fn_idx + 1800]
        m_s = re.search(r"^[ \t]*srcp[ \t]*=[ \t]*ntohs\([^\n]+\);\n", chunk, re.MULTILINE)
        m_d = re.search(r"^[ \t]*destp[ \t]*=[ \t]*ntohs\([^\n]+\);\n", chunk, re.MULTILINE)
        if not m_s or not m_d:
            continue
        pos = fn_idx + max(m_s.end(), m_d.end())
        inject = (
            "#ifdef CONFIG_KSU_SUSFS\n"
            "\tif (susfs_hide_debug_tcp_port(srcp, destp))\n"
            "\t\treturn;\n"
            "#endif\n"
        )
        src = src[:pos] + inject + src[pos:]
        patched_count += 1

    if patched_count > 0 and first_fn_idx is not None:
        src = src[:first_fn_idx] + helper + src[first_fn_idx:]
        src = ensure_include(src, "linux/susfs_def.h")
        path.write_text(src, encoding="utf-8")
        print(f"[+] Patched {path}: hid ports 5555/27042/27043 in {patched_count} TCP procfs view(s)")


def patch_usb_configfs(root: pathlib.Path) -> None:
    # 9. drivers/usb/gadget/configfs.c: strip adb / ffs.adb from USB gadget configuration strings
    path = root / "drivers" / "usb" / "gadget" / "configfs.c"
    if not path.is_file():
        return
    src = path.read_text(encoding="utf-8")
    if "susfs_strip_adb_cfg" in src:
        return

    pat = re.compile(
        r"(static ssize_t gadget_config_name_configuration_show\([^\)]*\)\s*\{)(.*?)(^\})",
        re.MULTILINE | re.DOTALL,
    )
    m = pat.search(src)
    if not m:
        print(f"[-] {path}: gadget_config_name_configuration_show not found", file=sys.stderr)
        return

    body = m.group(2)
    rm = re.search(r"(\treturn\s+ret;\n)", body)
    if not rm:
        return

    strip_code = (
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\t/* susfs_strip_adb_cfg */\n"
        "\tif (ret > 0 && susfs_is_current_app_uid() && strstr(page, \"adb\")) {\n"
        "\t\tchar *p;\n"
        "\t\twhile ((p = strstr(page, \",ffs.adb\")) != NULL)\n"
        "\t\t\tmemmove(p, p + 8, strlen(p + 8) + 1);\n"
        "\t\twhile ((p = strstr(page, \"ffs.adb,\")) != NULL)\n"
        "\t\t\tmemmove(p, p + 8, strlen(p + 8) + 1);\n"
        "\t\twhile ((p = strstr(page, \",adb\")) != NULL)\n"
        "\t\t\tmemmove(p, p + 4, strlen(p + 4) + 1);\n"
        "\t\twhile ((p = strstr(page, \"adb,\")) != NULL)\n"
        "\t\t\tmemmove(p, p + 4, strlen(p + 4) + 1);\n"
        "\t\tif (!strcmp(page, \"adb\\n\") || !strcmp(page, \"adb\") ||\n"
        "\t\t    !strcmp(page, \"ffs.adb\\n\") || !strcmp(page, \"ffs.adb\"))\n"
        "\t\t\tret = scnprintf(page, PAGE_SIZE, \"none\\n\");\n"
        "\t\telse\n"
        "\t\t\tret = strlen(page);\n"
        "\t}\n"
        "#endif\n"
    )
    new_body = body[: rm.start()] + strip_code + body[rm.start() :]
    src = src[: m.start(2)] + new_body + src[m.end(2) :]
    src = ensure_include(src, "linux/susfs_def.h")
    path.write_text(src, encoding="utf-8")
    print(f"[+] Patched {path}: stripped adb/ffs.adb from USB gadget configuration for user apps")


def patch_proc_tracerpid(root: pathlib.Path) -> None:
    # 10. fs/proc/array.c: always report TracerPid: 0 to user apps
    path = root / "fs" / "proc" / "array.c"
    if not path.is_file():
        return
    src = path.read_text(encoding="utf-8")
    target = '\tseq_put_decimal_ull(m, "\\nTracerPid:\\t", tpid);\n'
    if target not in src or "susfs_is_current_app_uid() ? 0 : tpid" in src:
        return
    repl = (
        "#ifdef CONFIG_KSU_SUSFS\n"
        '\tseq_put_decimal_ull(m, "\\nTracerPid:\\t", susfs_is_current_app_uid() ? 0 : tpid);\n'
        "#else\n"
        + target
        + "#endif\n"
    )
    src = src.replace(target, repl, 1)
    src = ensure_include(src, "linux/susfs_def.h")
    path.write_text(src, encoding="utf-8")
    print(f"[+] Patched {path}: spoofed TracerPid: 0 in /proc/<pid>/status for user apps")


def main() -> int:
    root = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(".")
    patch_proc_version_and_sysctl(root)
    patch_susfs_and_printk(root)
    patch_vfs_namei_and_readdir(root)
    patch_af_unix(root)
    patch_tcp_file(
        root / "net" / "ipv4" / "tcp_ipv4.c",
        ["static void get_tcp4_sock(", "static void get_timewait4_sock("],
    )
    patch_tcp_file(
        root / "net" / "ipv6" / "tcp_ipv6.c",
        ["static void get_tcp6_sock(", "static void get_timewait6_sock("],
    )
    patch_usb_configfs(root)
    patch_proc_tracerpid(root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
