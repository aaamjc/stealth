#!/system/bin/sh
# P2b 需要的写入类符号
for s in vm_mmap vm_munmap kthread_use_mm kthread_unuse_mm do_mmap \
         access_process_vm access_remote_vm mmget mmput set_fs; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then echo "OK   $s"; else echo "MISS $s"; fi
done
