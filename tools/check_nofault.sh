#!/system/bin/sh
# 找「不触发缺页处理」的用户内存读取函数
for s in copy_from_user_nofault __copy_from_user_nofault \
         copy_from_kernel_nofault probe_kernel_read \
         strncpy_from_user_nofault strncpy_from_kernel_nofault \
         copy_from_user probe_kernel_write __arch_copy_from_user; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then echo "OK   $s"; else echo "MISS $s"; fi
done
