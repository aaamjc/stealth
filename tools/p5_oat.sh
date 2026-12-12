#!/system/bin/sh
# 找 entry_point 落在 boot.oat 区间的 ArtMethod（即 AOT 编译的系统方法）
PID=$1
KO=/data/local/tmp/gp5.ko

# boot.oat 的执行区间（从 maps 读到）
EP_BASE=0xaa304000
EP_SIZE=0x2e7000

for addr in 0x75b8608000 0x75b8680000; do
  rmmod ghost_p5 2>/dev/null
  dmesg -C
  insmod $KO target_pid=$PID scan_addr=$addr scan_size=0x20000 \
      ep1_base=$EP_BASE ep1_size=$EP_SIZE 2>/dev/null
  sleep 0.3

  echo "--- $addr"
  dmesg | grep "ghost_p5" | grep -E "候选|\] @" | sed 's/^\[[^]]*\] ghost_p5: /      /'
done

rmmod ghost_p5 2>/dev/null
echo "=== done ==="
