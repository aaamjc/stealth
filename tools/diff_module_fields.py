#!/usr/bin/env python3
"""对比：真机 BTF 的 struct module 字段  vs  编译用源码里的字段。

用来定位「为什么我们编出来的 struct module 比真机小 64 字节」。
模式：真机有、源码里没有的字段 → 说明源码版本比真机旧。
"""
import re
import subprocess
import sys

sys.path.insert(0, r"D:\xm\ghost\tools")
from btf_struct import load, parse  # noqa: E402


def btf_fields(btf_path, name="module"):
    types, strs = load(btf_path)
    tmap = parse(types, strs)
    hits = [r for r in tmap.values() if r["kind"] in (4, 5) and r["name"] == name]
    if not hits:
        raise SystemExit(f"no struct {name} in BTF")
    r = max(hits, key=lambda x: len(x["members"]))
    return r["size"], [(m["byte_offset"], m["name"]) for m in r["members"]]


def src_fields(h_path):
    txt = open(h_path, encoding="utf-8", errors="replace").read()
    start = txt.index("struct module {")
    depth = 0
    j = start
    while j < len(txt):
        if txt[j] == "{":
            depth += 1
        elif txt[j] == "}":
            depth -= 1
            if depth == 0:
                break
        j += 1
    body = txt[start:j]

    out = []
    stack = []
    for raw in body.split("\n"):
        line = re.sub(r"//.*", "", raw)
        line = re.sub(r"/\*.*?\*/", "", line).strip()
        if not line:
            continue
        m = re.match(r"#\s*(ifdef|ifndef|if|elif|else|endif)\b\s*(.*)", line)
        if m:
            kind, cond = m.group(1), m.group(2).strip()
            if kind in ("ifdef", "ifndef", "if"):
                stack.append(f"{kind} {cond}")
            elif kind == "endif":
                if stack:
                    stack.pop()
            continue
        # 成员声明：以 ; 结尾，取最后一个标识符
        if line.endswith(";"):
            mm = re.match(r".*?([A-Za-z_]\w*)\s*(\[[^\]]*\])?\s*;$", line)
            if mm:
                out.append((mm.group(1), " && ".join(stack)))
    return out


def main():
    btf_path = r"D:\xm\ghost\out\vmlinux.btf"
    h_path = r"D:\xm\ghost\docs\src-module.h"

    size, btf = btf_fields(btf_path)
    src = src_fields(h_path)

    src_names = {n for n, _ in src}
    btf_names = {n for _, n in btf}

    print(f"真机 struct module: size={size}, {len(btf)} 个字段")
    print(f"源码 struct module: {len(src)} 个字段（含条件编译分支）")
    print()

    print("=== 真机有、源码里没有的字段（源码版本旧）===")
    missing = [(o, n) for o, n in btf if n not in src_names]
    for o, n in missing:
        print(f"  offset {o:>5}  {n}")
    if not missing:
        print("  (无)")

    print()
    print("=== 源码有、真机里没有的字段 ===")
    extra = [n for n in src_names if n not in btf_names]
    print("  " + (", ".join(extra) if extra else "(无)"))

    print()
    print("=== 源码里条件编译的字段（真机有，但我们可能没编进去）===")
    for n, cond in src:
        if cond and n in btf_names:
            print(f"  {n:32s}  << {cond}")


if __name__ == "__main__":
    main()
