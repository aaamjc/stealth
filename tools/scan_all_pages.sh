#!/system/bin/sh
# 遍历目标进程所有 LinearAlloc 页，逐页扫 ArtMethod，报告每页候选数
PID=$1
KO=/data/local/tmp/gp5.ko
MAPS=/data/local/tmp/ghost_maps.txt

if [ -z "$PID" ]; then
  echo "usage: scan_all.sh <pid>"
  exit 1
fi

# 每次都重新 dump，保证地址是最新的
cat /proc/$PID/maps > $MAPS 2>/dev/null || {
  echo "cannot read /proc/$PID/maps"
  exit 1
}

total_pages=0
hit_pages=0

grep "dalvik-LinearAlloc" $MAPS | while read -r line; do
  range=$(echo "$line" | awk '{print $1}')
  start=$(echo "$range" | cut -d- -f1)

  rmmod ghost_p5 2>/dev/null
  sleep 0.05
  dmesg -C
  insmod $KO target_pid=$PID scan_addr=0x$start scan_size=0x200000 \
      ep1_base=0x7a509a9000 ep1_size=0x993000 2>/dev/null

  n=$(dmesg | grep -c "ghost_p5: \[")

  if [ "$n" -gt 0 ]; then
    echo "HIT  0x$start -> $n candidates"
    dmesg | grep "ghost_p5: \[" | head -3 | sed 's/^/       /'
  else
    echo "miss 0x$start"
  fi
done

rmmod ghost_p5 2>/dev/null
echo "=== done ==="
