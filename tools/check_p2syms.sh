#!/system/bin/sh
# 检查 P2a 需要的跨进程内存访问符号
for s in find_get_pid find_vpid get_pid_task pid_task get_task_mm mmput \
         put_task_struct put_pid access_process_vm follow_page \
         get_user_pages_remote pin_user_pages_remote task_mm; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then
    echo "OK   $s"
  else
    echo "MISS $s"
  fi
done
