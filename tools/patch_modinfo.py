#!/usr/bin/env python3
"""本地修补 .ko，让它在 CONFIG_MODVERSIONS=y 的 Android 内核上能加载。

要修两件事（缺一不可）：
  1. .modinfo 里的 vermagic 必须带 "modversions"
     —— 内核同名字符串里就有，same_magic() 是字面比较
  2. 必须存在 __versions 段，但段内不能有条目
     —— 段不存在 → check_version() 走 try_to_force_load() → -ENOEXEC
     —— 段里有条目 → CRC 对不上 → -ENOEXEC
     —— 段存在且为空 → 循环 0 次 → return 1 → 放行

用法：
  python patch_modinfo.py <modinfo.bin>          # 原地改 vermagic
"""
import sys

OLD = b" SMP preempt mod_unload aarch64\x00"
NEW = b" SMP preempt mod_unload modversions aarch64\x00"


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: patch_modinfo.py <modinfo.bin>")
        return 2

    path = sys.argv[1]
    data = open(path, "rb").read()

    if b"modversions" in data:
        print("already has modversions, nothing to do")
        return 0

    if OLD not in data:
        print("!! 没找到预期的 vermagic 结尾，dump 一下看看：")
        for chunk in data.split(b"\x00"):
            if chunk.startswith(b"vermagic="):
                print("   ", chunk.decode(errors="replace"))
        return 1

    data = data.replace(OLD, NEW)
    open(path, "wb").write(data)
    print("patched vermagic ->", [c for c in data.split(b"\x00") if c.startswith(b"vermagic=")][0].decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
