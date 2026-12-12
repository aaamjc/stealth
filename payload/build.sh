#!/system/bin/sh
# 把 payload.c 编译成"裸 blob"：
#   payload.bin  —— 代码+数据连续排布，无 ELF 头，无重定位
#   payload.map  —— 符号地址（相对 blob 起点），内核用它找 ghost_entry / g_env
#
# 用 NDK 的 clang 交叉编译 arm64。
set -e

NDK=${NDK:-$1}
SRC_DIR=$(dirname "$0")
OUT_DIR=$SRC_DIR/out
mkdir -p "$OUT_DIR"

if [ -z "$NDK" ]; then
  echo "usage: build.sh <ndk-path>"
  exit 1
fi

CC="$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android24-clang"
OBJCOPY="$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-objcopy"
NM="$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-nm"
OBJDUMP="$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-objdump"

# -nostdlib      不要 libc
# -fPIC          位置无关
# -fno-stack-protector  不要 __stack_chk_fail（那是个外部符号）
# -fno-asynchronous-unwind-tables  不要 .eh_frame
# -Oz            压到最小
"$CC" -c "$SRC_DIR/payload.c" -o "$OUT_DIR/payload.o" \
  -target aarch64-linux-android24 \
  -nostdlib -fPIC -Oz \
  -fno-stack-protector \
  -fno-asynchronous-unwind-tables \
  -fno-unwind-tables \
  -ffreestanding

# 提取 .text 和 .data 为二进制，然后拼成一个连续 blob。
# 顺序很重要：代码在前，数据在后，中间不能有洞。
"$OBJCOPY" -O binary --only-section=.text "$OUT_DIR/payload.o" "$OUT_DIR/text.bin"
"$OBJCOPY" -O binary --only-section=.data "$OUT_DIR/payload.o" "$OUT_DIR/data.bin" 2>/dev/null || true
[ -f "$OUT_DIR/data.bin" ] || : > "$OUT_DIR/data.bin"

cat "$OUT_DIR/text.bin" "$OUT_DIR/data.bin" > "$OUT_DIR/payload.bin"

echo "=== 符号（相对段起点的偏移）==="
"$NM" -n "$OUT_DIR/payload.o" > "$OUT_DIR/payload.map"

echo "=== section 布局 ==="
"$OBJCOPY" -O binary --only-section=.text "$OUT_DIR/payload.o" "$OUT_DIR/_.bin"
TEXT_SIZE=$(stat -c %s "$OUT_DIR/text.bin" 2>/dev/null || wc -c < "$OUT_DIR/text.bin")
DATA_SIZE=$(wc -c < "$OUT_DIR/data.bin")
echo "text = $TEXT_SIZE"
echo "data = $DATA_SIZE"
echo "total = $((TEXT_SIZE + DATA_SIZE))"

echo "=== 反汇编（确认入口）==="
"$OBJDUMP" -d "$OUT_DIR/payload.o" | head -60
