#!/system/bin/sh
T=/sys/kernel/tracing
KO=${1:-/data/local/tmp/g2.ko}

cd $T || exit 1
echo 0 > tracing_on 2>/dev/null
for d in events/kprobes/*/; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
echo > kprobe_events 2>/dev/null
sleep 0.2
echo > kprobe_events 2>/dev/null
echo > trace

for f in layout_and_allocate find_module_sections simplify_symbols \
         apply_relocations complete_formation add_unformed_module \
         do_init_module verify_exported_symbols post_relocation \
         move_module check_modinfo setup_load_info; do
  echo "r:gh_$f $f \$retval" >> kprobe_events 2>/dev/null || echo "!! miss $f"
done

for d in events/kprobes/*/; do [ -d "$d" ] && echo 1 > "$d/enable" 2>/dev/null; done

echo 1 > tracing_on
insmod $KO
echo 0 > tracing_on

echo "=== trace ==="
cat trace | grep 'gh_' | sed 's/^ *//'

for d in events/kprobes/*/; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
echo > kprobe_events 2>/dev/null
