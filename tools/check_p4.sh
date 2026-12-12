#!/system/bin/sh
# 读文件 + 遍历 VMA 的候选符号
echo "=== 读文件 ==="
for s in filp_open kernel_read kernel_write vfs_read kern_path \
         vfs_getattr path_openat do_filp_open; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then echo "OK   $s"; else echo "MISS $s"; fi
done
echo
echo "=== VMA 遍历（6.1 是 maple tree）==="
for s in find_vma find_vma_prev mas_find mas_next mt_find \
         get_vma_policy vma_start_read; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then echo "OK   $s"; else echo "MISS $s"; fi
done
