#!/system/bin/sh
# P2b 需要「在内核线程上下文里操作目标 mm」的符号
for s in schedule_work schedule_work_on queue_work_on flush_work cancel_work_sync \
         system_wq kthread_create_on_node kthread_create_on_cpu wake_up_process \
         create_worker alloc_workqueue kthread_use_mm kthread_unuse_mm \
         init_work; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then echo "OK   $s"; else echo "MISS $s"; fi
done
