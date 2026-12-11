#!/usr/bin/env python3
"""对齐 .ko 的 vermagic 字符串。

为什么需要：内核的 vermagic 是编译期由 KERNELRELEASE + CONFIG_LOCALVERSION +
CONFIG_SMP/PREEMPT/MODULE_UNLOAD 拼出来的。只要源码版本号或 config 差一点，
insmod 就会报 "version magic ... should be ..." 拒绝加载。

而 vermagic 只是 .modinfo 段里的一个以 \\0 结尾的字符串，长度对齐后可以直接改。

用法：
  python3 fix_vermagic.py --check   --expect "<target>" x.ko
  python3 fix_vermagic.py --enforce --expect "<target>" x.ko

--enforce 只在「新串长度 <= 原串长度」时生效（不足补 \\0），否则报错退出。
"""
import argparse
import sys

KEY = b"vermagic="


def find(data: bytes):
    """返回 (payload_offset, payload_bytes)。payload 是 'vermagic=' 之后到 \\0 之前。"""
    i = data.find(KEY)
    if i < 0:
        return None
    start = i + len(KEY)
    end = data.find(b"\x00", start)
    if end < 0:
        return None
    return start, data[start:end]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--expect", required=True)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true")
    g.add_argument("--enforce", action="store_true")
    args = ap.parse_args()

    target = args.expect.encode()
    ok_all = True

    for path in args.files:
        if not path.endswith(".ko"):
            continue
        try:
            data = bytearray(open(path, "rb").read())
        except OSError as e:
            print(f"!! {path}: {e}")
            ok_all = False
            continue

        hit = find(data)
        if not hit:
            print(f"!! {path}: no vermagic found")
            ok_all = False
            continue

        off, cur = hit
        match = cur == target

        if args.enforce and not match:
            if len(target) > len(cur):
                print(
                    f"!! {path}: cannot patch, target {len(target)}B > current {len(cur)}B"
                )
                ok_all = False
                continue
            # 原地替换，不足补 \0（不能破坏 .modinfo 的字符串边界）
            data[off : off + len(cur)] = target + b"\x00" * (len(cur) - len(target))
            open(path, "wb").write(bytes(data))
            print(f"   {path}: patched -> {target.decode()}")
            continue

        flag = "OK  " if match else "DIFF"
        print(f"{flag} {path}")
        print(f"     current: {cur.decode(errors='replace')}")
        if not match:
            print(f"     expect : {args.expect}")
            ok_all = False

    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
