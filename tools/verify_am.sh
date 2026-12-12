#!/system/bin/sh
# 验证 app 报告的 ArtMethod 地址处，dex_method_index 是否真的在 +0x08
# 用法: verify_am.sh <pid> <artmethod_addr_hex>

PID=$1
AM=$2
KO=/data/local/tmp/gp9.ko

if [ -z "$PID" ] || [ -z "$AM" ]; then
  echo "usage: verify_am.sh <pid> <addr>"
  exit 1
fi

rmmod ghost_p9 2>/dev/null
dmesg -C
insmod $KO target_pid=$PID scan_addr=$AM scan_size=0x40 needle=123 align=32 2>/dev/null
sleep 0.3

echo "=== 在 $AM 处读 64 字节 ==="
dmesg | grep "前 64 字节" | sed 's/^\[[^]]*\] ghost_p9: /  /'
echo "=== 找 needle=123 ==="
dmesg | grep -E "hit @|共 .* 次" | sed 's/^\[[^]]*\] ghost_p9: /  /'

rmmod ghost_p9 2>/dev/null
