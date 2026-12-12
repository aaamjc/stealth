#!/system/bin/sh
# 检查每个 LinearAlloc 页是否有活数据，并找 needle
PID=$1
NEEDLE=${2:-1}
KO=/data/local/tmp/gp9.ko

for addr in 0x75b8608000 0x75b8680000 0x75c2fce000 0x75c37e6000; do
  rmmod ghost_p9 2>/dev/null
  dmesg -C
  insmod $KO target_pid=$PID scan_addr=$addr scan_size=0x20000 \
      needle=$NEEDLE align=32 2>/dev/null
  sleep 0.2

  echo "--- $addr"
  dmesg | grep "ghost_p9" | grep -v "====\|目标\|needle=\|该区间" | sed 's/^\[[^]]*\] ghost_p9: /      /'
done

rmmod ghost_p9 2>/dev/null
echo "=== done ==="
