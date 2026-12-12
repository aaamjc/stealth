#!/usr/bin/env python3
"""按真机 BTF 的偏移重建 .gnu.linkonce.this_module 段。

背景：
  外部模块的 .gnu.linkonce.this_module 段是编译期按 struct module 布局生成的。
  真机内核按自己的布局去读写它。两者差一个字段，偏移就整体错位，
  加载时内核会读到垃圾指针 -> mod_sysfs_setup 里 blr 跳进机器码 -> panic。

  真机：sizeof(struct module) = 1088，exit @ 984
  我们的编译产物：1024，exit @ 968

  所以不能只靠 config 对齐，直接把段按真机偏移重建：
    1. 从 BTF 读出真机 size 和 name/init/exit/arch 的偏移
    2. 从原段按「编译期偏移」取值
    3. 按「真机偏移」写进新段（其余补零）
    4. 原地修正 .rela 里的 r_offset（RELA 段不能走 objcopy --update-section）
    5. objcopy 写回 this_module 段

用法：
  python rebuild_this_module.py <in.ko> <out.ko> [vmlinux.btf]
"""
import os
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from btf_struct import load, parse  # noqa: E402


def _tool(name):
    """优先用 PATH 里的（CI/Ubuntu），否则回退到本地 NDK"""
    found = shutil.which(name)
    if found:
        return found
    ndk = r"D:\Android\sdk\ndk\28.2.13676358\toolchains\llvm\prebuilt\windows-x86_64\bin"
    win = os.path.join(ndk, name + ".exe")
    if os.path.exists(win):
        return win
    raise SystemExit("找不到 %s" % name)


OBJCOPY = _tool("llvm-objcopy")
READELF = _tool("llvm-readelf")

# 编译期偏移（来自 CI 的 ghost_lp_* 布局指纹）
BUILD_OFF = {"name": 0x18, "init": 0x170, "exit": 0x3c8, "arch": 0x220}
BUILD_SIZE = 0x400
NAME_LEN = 56
ARCH_SIZE = 120

SEC = ".gnu.linkonce.this_module"
Rela = ".rela.gnu.linkonce.this_module"


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise SystemExit("cmd failed: %s\n%s\n%s" % (" ".join(cmd), p.stdout, p.stderr))
    return p.stdout


def btf_offsets(btf_path):
    types, strs = load(btf_path)
    tmap = parse(types, strs)
    hits = [r for r in tmap.values() if r["kind"] == 4 and r["name"] == "module"]
    if not hits:
        raise SystemExit("BTF 里找不到 struct module")
    r = max(hits, key=lambda x: len(x["members"]))
    return r["size"], {m["name"]: m["byte_offset"] for m in r["members"]}


def find_section_offset(ko, name):
    """从 readelf -S 输出里解析段在文件中的 offset / size"""
    out = run([READELF, "-S", ko])
    for line in out.split("\n"):
        if name not in line:
            continue
        parts = line.split()
        hexes = [p for p in parts
                 if len(p) == 6 and all(c in "0123456789abcdef" for c in p.lower())]
        if len(hexes) >= 2:
            return int(hexes[0], 16), int(hexes[1], 16)
    return None, None


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    ko_in, ko_out = sys.argv[1], sys.argv[2]
    btf_path = sys.argv[3] if len(sys.argv) > 3 else os.path.join(
        os.path.dirname(ko_in), "vmlinux.btf")
    if not os.path.exists(btf_path):
        btf_path = r"D:\xm\ghost\out\vmlinux.btf"

    work = ko_out + ".work"
    real_size, real_off = btf_offsets(btf_path)
    print("真机 struct module: size=%d  name=%d init=%d exit=%s arch=%d" % (
        real_size, real_off["name"], real_off["init"],
        real_off.get("exit"), real_off["arch"]))

    # ---- 1) 导出原段 ----
    run([OBJCOPY, "--dump-section=%s=%s.old" % (SEC, work), ko_in])
    old = open("%s.old" % work, "rb").read()
    print("原段 = %d 字节（编译期布局 %d）" % (len(old), BUILD_SIZE))

    # ---- 2) 按真机偏移重建 ----
    new = bytearray(real_size)

    o = real_off["name"]
    new[o:o + NAME_LEN] = old[BUILD_OFF["name"]:BUILD_OFF["name"] + NAME_LEN]

    o = real_off["arch"]
    n = min(ARCH_SIZE, real_size - o)
    new[o:o + n] = old[BUILD_OFF["arch"]:BUILD_OFF["arch"] + n]

    for key in ("init", "exit"):
        if key not in real_off:
            print("  跳过 %s（真机 BTF 无此字段）" % key)
            continue
        new[real_off[key]:real_off[key] + 8] = old[BUILD_OFF[key]:BUILD_OFF[key] + 8]

    open("%s.new" % work, "wb").write(bytes(new))
    print("新段 = %d 字节" % len(new))

    # ---- 3) objcopy 替换 this_module 段 ----
    step = ko_out + ".step"
    run([OBJCOPY, "--update-section=%s=%s.new" % (SEC, work), ko_in, step])

    # ---- 4) 原地修正 .rela 的 r_offset ----
    off, size = find_section_offset(step, Rela)
    data = bytearray(open(step, "rb").read())
    if off:
        n_rel = size // 24
        for i in range(n_rel):
            base = off + i * 24
            r_off, r_info, r_add = struct.unpack_from("<QQq", data, base)
            for key in ("init", "exit"):
                if key in real_off and r_off == BUILD_OFF[key]:
                    new_off = real_off[key]
                    if new_off != r_off:
                        struct.pack_into("<QQq", data, base, new_off, r_info, r_add)
                        print("  reloc[%d] %s: 0x%x -> 0x%x" % (i, key, r_off, new_off))
                    else:
                        print("  reloc[%d] %s: 0x%x（不变）" % (i, key, r_off))
                    break
    else:
        print("  警告：找不到 %s" % Rela)

    open(ko_out, "wb").write(bytes(data))
    for f in ("%s.old" % work, "%s.new" % work, step):
        try:
            os.remove(f)
        except OSError:
            pass

    # ---- 5) 验证 ----
    out = run([READELF, "-S", ko_out])
    for line in out.split("\n"):
        if "this_module" in line and "rela" not in line:
            print("  段: " + line.strip())
    print("生成 %s" % ko_out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
