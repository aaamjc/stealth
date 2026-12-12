#!/system/bin/sh
# 检查候选 hook 符号是否存在（kptr_restrict=2，地址看不到，但名字可见）
for s in vfs_read ksys_read seq_read proc_reg_read __arm64_sys_read \
         generic_file_read_iter copy_page_to_iter proc_pid_read_maps \
         proc_single_show seq_lseek do_iter_readv_writev; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then
    line=$(grep -m1 " $s\$" /proc/kallsyms)
    echo "OK   $s  ($n)  ->$line"
  else
    echo "MISS $s"
  fi
done
