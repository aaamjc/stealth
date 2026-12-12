#!/system/bin/sh
# 在指定页里找若干个小整数，报告偏移分布
PID=$1
ADDR=$2
KO=/data/local/tmp/gp9.ko

for needle in 123 127 1 2 3; do
  rmmod ghost_p9 2>/dev/null
  dmesg -C
  insmod $KO target_pid=$PID scan_addr=$ADDR scan_size=0x20000 \
      needle=$needle align=32 2>/dev/null
  sleep 0.2

  echo "--- $ADDR needle=$needle"
  dmesg | grep -E "共 .* 次命中|^.*ghost_p9:   \+0x" | sed 's/^\[[^]]*\] ghost_p9: /      /'
done

rmmod ghost_p9 2>/dev/null
echo "=== done ==="
