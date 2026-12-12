#!/system/bin/sh
for s in __arm64_sys_finit_module __arm64_sys_init_module \
         __arm64_sys_delete_module ksys_finit_module do_init_module; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then echo "OK   $s"; else echo "MISS $s"; fi
done
