#!/system/bin/sh
# 追踪 mod_sysfs_setup 内部各步骤，把 trace 实时写到文件。
# 关键：用 trace_pipe 写文件，即使随后 panic，已落盘的内容还在。
KO=${1:-/data/local/tmp/gmin.ko}
OUT=/data/local/tmp/ghost_trace.txt
T=/sys/kernel/tracing

cd $T || exit 1
echo 0 > tracing_on 2>/dev/null
for d in events/kprobes/*/; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
echo > kprobe_events 2>/dev/null
sleep 0.2
echo > kprobe_events 2>/dev/null
echo > trace
: > $OUT

for f in kobject_init_and_add module_param_sysfs_setup add_sect_attrs \
         add_notes_attrs mod_sysfs_setup kobject_add_internal create_dir; do
  echo "r:g_$f $f \$retval" >> kprobe_events 2>/dev/null \
    || echo "!! miss $f"
done

echo "=== 已注册 ==="
cat kprobe_events

for d in events/kprobes/*/; do [ -d "$d" ] && echo 1 > "$d/enable" 2>/dev/null; done
echo 1 > tracing_on

# 后台实时落盘：panic 也能保住已写内容
cat trace_pipe >> $OUT 2>/dev/null &
PIPEPID=$!

sleep 1
insmod $KO
RC=$?
sleep 1

kill $PIPEPID 2>/dev/null
echo 0 > tracing_on

echo "=== insmod rc=$RC ==="
echo "=== 落盘的 trace（最后 40 行）==="
tail -40 $OUT

for d in events/kprobes/*/; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
echo > kprobe_events 2>/dev/null
