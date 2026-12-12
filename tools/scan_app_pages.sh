#!/system/bin/sh
# 扫 app 的全部 LinearAlloc 页，找 ArtMethod 候选
PID=$1
KO=/data/local/tmp/gp5.ko

# app 的 libart 和 boot.oat 可执行区间（从 maps 里读到的）
EP1_BASE=0x74fd04f000
EP1_SIZE=0x9933000
EP2_BASE=0xaa304000
EP2_SIZE=0x2e7000

for addr in 0x75b8608000 0x75b8680000 0x75c2fce000 0x75c37e6000; do
  rmmod ghost_p5 2>/dev/null
  dmesg -C
  insmod $KO target_pid=$PID scan_addr=$addr scan_size=0x20000 \
      ep1_base=$EP1_BASE ep1_size=$EP1_SIZE \
      ep2_base=$EP2_BASE ep2_size=$EP2_SIZE 2>/dev/null

  hits=$(dmesg | grep -c "ghost_p5: \[")
  total=$(dmesg | grep "共 .* 个候选" | tail -1)

  echo "--- $addr : hits=$hits"
  echo "    $total"

  if [ "$hits" -gt 0 ]; then
    dmesg | grep "ghost_p5: \[" | head -4 | sed 's/^/      /'
  fi
done

rmmod ghost_p5 2>/dev/null
echo "=== done ==="
