import subprocess, struct, sys
OBJCOPY = r"D:\Android\sdk\ndk\28.2.13676358\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-objcopy.exe"
READELF = r"D:\Android\sdk\ndk\28.2.13676358\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-readelf.exe"
src = r"out\kmod2\ghost_min.ko"
work = r"out\tm"
step1 = work + "_step1.ko"
final = r"out\ghost_min_btf.ko"

# --- 1) objcopy 先把 this_module 段换成 1088 字节版 ---
subprocess.run([OBJCOPY, f"--update-section=.gnu.linkonce.this_module={work}_new.bin", src, step1], check=True)

# --- 2) 找到 rela 段在文件里的 offset，原地改第 2 条 r_offset ---
out = subprocess.run([READELF, "-S", step1], capture_output=True, text=True).stdout
off = size = None
for line in out.split("\n"):
    if ".rela.gnu.linkonce.this_module" in line:
        # 形如: [ 33] .rela.gnu.linkonce.this_module RELA  0000.. 01f0e8 000030 ...
        parts = line.split()
        # 找形如 6 位十六进制的两个字段（offset, size）
        hexes = [p for p in parts if len(p) == 6 and all(c in "0123456789abcdef" for c in p.lower())]
        if len(hexes) >= 2:
            off, size = int(hexes[0], 16), int(hexes[1], 16)
            break
print(f"rela 段: offset=0x{off:x} size=0x{size:x}" if off else "rela 段未找到")
if off is None:
    sys.exit(1)

data = bytearray(open(step1, "rb").read())
n = size // 24
for i in range(n):
    base = off + i * 24
    r_off, r_info, r_add = struct.unpack_from("<QQq", data, base)
    if r_off == 0x3c8:          # 编译期 exit 偏移
        struct.pack_into("<QQq", data, base, 0x3d8, r_info, r_add)   # 真机 984
        print(f"  [{i}] r_offset 0x{r_off:x} -> 0x3d8 (exit)")
    else:
        print(f"  [{i}] r_offset 0x{r_off:x} (保持)")

open(final, "wb").write(bytes(data))
print(f"生成 {final}")

# --- 3) 验证 ---
o = subprocess.run([READELF, "-r", final], capture_output=True, text=True).stdout
show = False
for line in o.split("\n"):
    if "rela.gnu.linkonce.this_module" in line:
        show = True; print("  " + line.strip()); continue
    if show:
        if line.strip().startswith("0") or line.strip() == "":
            print("  " + line.strip())
        if line.strip() == "":
            show = False
o = subprocess.run([READELF, "-S", final], capture_output=True, text=True).stdout
for line in o.split("\n"):
    if "this_module" in line:
        print("  " + line.strip())
