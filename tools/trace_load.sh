#!/system/bin/sh
T=/sys/kernel/tracing
KO=${1:-/data/local/tmp/g2.ko}

cd $T || exit 1
echo 0 > tracing_on 2>/dev/null

# 必须先关掉所有已存在的事件，否则 kprobe_events 不能写（Device or resource busy）
for d in events/kprobes/*/; do
  [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null
done
echo > kprobe_events 2>/dev/null
sleep 0.2
echo > kprobe_events 2>/dev/null   # 再试一次

echo > trace

echo "r:cv check_version \$retval"        >> kprobe_events
echo "r:tfl try_to_force_load \$retval"  >> kprobe_events
echo "r:lm load_module \$retval"         >> kprobe_events

for d in events/kprobes/*/; do
  [ -d "$d" ] && echo 1 > "$d/enable" 2>/dev/null
done

echo 1 > tracing_on
insmod $KO
echo 0 > tracing_on

echo "=== trace ==="
cat trace | grep -E 'check_version|try_to_force_load|load_module'

echo "=== 清理 ==="
for d in events/kprobes/*/; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
echo > kprobe_events 2>/dev/null
