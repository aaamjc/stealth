#!/system/bin/sh
# ghost recon —— 环境事实清单
# 跑法：su -c "sh /data/local/tmp/recon.sh"

echo "########## 1 内核 ##########"
echo "-- uname -r"; uname -r
echo "-- uname -m"; uname -m
echo "-- /proc/version"; cat /proc/version
echo "-- page size"; getconf PAGE_SIZE 2>/dev/null

echo
echo "########## 2 内核配置 ##########"
if [ -r /proc/config.gz ]; then
  zcat /proc/config.gz | grep -E "CONFIG_(MODVERSIONS|MODULE_SIG|MODULE_SIG_FORCE|MODULES|KPROBES|KPROBE_EVENTS|KALLSYMS|KALLSYMS_ALL|DEBUG_INFO_BTF|BPF_SYSCALL|BPF_EVENTS|STRICT_KERNEL_RWX|STRICT_MODULE_RWX|ARM64_PTR_AUTH|ARM64_BTI|MODULE_UNLOAD)"
else
  echo "NO_CONFIG_GZ"
fi

echo
echo "########## 3 模块加载能力 ##########"
echo "-- /proc/sys/kernel/tainted"; cat /proc/sys/kernel/tainted
echo "-- /proc/modules (ksu)"; grep -i ksu /proc/modules
echo "-- /sys/module 数量"; ls /sys/module | wc -l
echo "-- kernelsu sysfs"; ls /sys/module/kernelsu 2>/dev/null || echo NO_KSU_SYSFS
echo "-- kernelsu vermagic 候选"; for f in /sys/module/kernelsu/version /sys/module/kernelsu/vermagic /sys/module/kernelsu/srcversion; do [ -r "$f" ] && echo "$f = $(cat $f)"; done
echo "-- 现有模块 vermagic(从 /sys/module 抽样)"; for m in kernelsu; do if [ -d /sys/module/$m ]; then echo "$m: $(cat /sys/module/$m/refcnt 2>/dev/null)"; fi; done
echo "-- insmod 路径"; which insmod; ls -l $(which insmod) 2>/dev/null
echo "-- modprobe"; which modprobe

echo
echo "########## 4 自省设施 ##########"
echo "-- btf"; ls -l /sys/kernel/btf/vmlinux 2>/dev/null || echo NO_BTF
echo "-- kallsyms 行数"; wc -l < /proc/kallsyms
echo "-- kallsyms 名字可见性"; grep -c "kallsyms_lookup_name" /proc/kallsyms
echo "-- kptr_restrict"; cat /proc/sys/kernel/kptr_restrict
echo "-- tracing 挂载"; mount | grep -E "tracefs|debugfs"
echo "-- kprobe_events"; ls -l /sys/kernel/tracing/kprobe_events /sys/kernel/debug/tracing/kprobe_events 2>/dev/null
echo "-- kprobe_events 可写?"; (echo > /sys/kernel/tracing/kprobe_events 2>/dev/null && echo WRITABLE) || echo NOT_WRITABLE

echo
echo "########## 5 kallsyms 关键符号 ##########"
for s in __arm64_sys_setresuid __arm64_sys_setresgid task_pt_regs kthread_use_mm vm_mmap access_process_vm register_kprobe unregister_kprobe kallsyms_lookup_name seq_read vfs_read do_exit ksys_read; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  echo "$s = $n"
done

echo
echo "########## 6 设备编译能力 ##########"
echo "-- clang"; which clang
echo "-- gcc"; which gcc
echo "-- make"; which make
echo "-- python"; which python3
echo "-- /data/adb/ksu"; ls /data/adb/ksu 2>/dev/null
echo "-- ksu bin"; ls /data/adb/ksu/bin 2>/dev/null

echo
echo "########## 7 SELinux / 分区 ##########"
echo "-- getenforce"; getenforce
echo "-- cmdline"; cat /proc/cmdline
echo "-- A/B?"; ls /dev/block/by-name 2>/dev/null | grep -E "boot" | head

echo
echo "########## DONE ##########"
