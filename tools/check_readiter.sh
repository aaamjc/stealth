#!/system/bin/sh
echo "=== 内核态读文件（read_iter 路线）==="
for s in kernel_read_iter vfs_read_iter iov_iter_kernel \
         init_sync_kiocb generic_file_read_iter \
         __kernel_read kernel_read_file; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then echo "OK   $s"; else echo "MISS $s"; fi
done

echo
echo "=== procfs 的实现 ==="
for s in seq_read proc_reg_read single_open; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then echo "OK   $s"; else echo "MISS $s"; fi
done
