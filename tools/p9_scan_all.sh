#!/system/bin/sh
# 在所有 LinearAlloc 页里找 needle，报告偏移分布
PID=$1
NEEDLE=${2:-123}
KO=/data/local/tmp/gp9.ko

for addr in 0x75b8608000 0x75b8680000 0x75c2fce000 0x75c37e6000; do
  rmmod ghost_p9 2>/dev/null
  dmesg -C
  insmod $KO target_pid=$PID scan_addr=$addr scan_size=0x20000 \
      needle=$NEEDLE align=32 2>/dev/null
  n=$(dmesg | grep "共 .* 次命中" | tail -1 | sed 's/.*共 //;s/ 次命中//')
  echo "--- $addr : hits=${n:-0}"
  dmesg | grep "ghost_p9: +0x" | sed 's/^/      /'
  dmesg | grep "ghost_p9:   +0x" | sed 's/^/      /'
done

rmmod ghost_p9 2>/dev/null
echo "=== done ==="
