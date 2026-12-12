#!/system/bin/sh
# P3：内核 syscall 代理由需要的符号
echo "=== syscall 表 ==="
for s in sys_call_table sys_call_table_end sys_ni_syscall ksys_openat \
         __arm64_sys_read __arm64_sys_openat el0_svc do_el0_svc; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then echo "OK   $s"; else echo "MISS $s"; fi
done

echo
echo "=== 异常/单步/内存权限（做内核代理要用）==="
for s in force_sig do_exit send_sig notify_die register_die_notifier \
         register_kprobe unregister_kprobe kprobe_ftrace_handler \
         set_memory_rw set_memory_ro set_memory_x set_memory_nx \
         vm_map_ram vmap vunmap; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then echo "OK   $s"; else echo "MISS $s"; fi
done

echo
echo "=== 已知 avc 审计里 execmem 相关（确认限制存在）==="
getenforce
