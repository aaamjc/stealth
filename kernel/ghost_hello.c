// ghost/kernel/ghost_hello.c
//
// P0 探针模块。一次 insmod 验证四件事：
//   1. vermagic / CRC 对得上（模块能加载本身）
//   2. kprobe 能注册（FORK-GATE 的前提）
//   3. kallsyms_lookup_name 能取到地址（5.7+ 不 EXPORT，必须用 kprobe 技巧）
//   4. 关键注入符号是否可见
//
// 验收：`dmesg | grep ghost_hello` 出现 4 行，且符号地址都不是 0000000000000000。
//
// 关于 vermagic：linux/vermagic.h 里有
//     #ifndef MODULE
//     #error "This header can be included from kernel/module.c or *.mod.c only"
// 外部模块的 .c 里 MODULE 没定义，所以拿不到 VERMAGIC_STRING。
// 完整 vermagic 由 CI 的 `strings | grep vermagic` 从 .modinfo 段读出；
// 模块内部只打印编译期 UTS_RELEASE，用来和真机 `uname -r` 对照。

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/version.h>
#include <linux/stddef.h>
#include <generated/utsrelease.h>	// UTS_RELEASE

/*
 * 布局指纹。
 *
 * sizeof/offsetof 是编译期常量，塞进数组长度后符号表里就能读出来：
 *     llvm-nm -S ghost_hello.ko | grep ghost_lp_
 *
 * 用途：在 insmod 之前就确认编译用的 struct module 和真机是否一致。
 * 之前踩过的坑：disable CONFIG_MODULE_SIG 会让 sig_ok 字段消失，
 * 它后面所有字段偏移集体前移 8 字节，加载时内核读到垃圾指针 → Oops。
 */
__used char ghost_lp_sizeof_module[sizeof(struct module)];
__used char ghost_lp_off_name[offsetof(struct module, name)];
__used char ghost_lp_off_mkobj[offsetof(struct module, mkobj)];
__used char ghost_lp_off_kp[offsetof(struct module, kp)];
__used char ghost_lp_off_init[offsetof(struct module, init)];
__used char ghost_lp_off_sect_attrs[offsetof(struct module, sect_attrs)];
__used char ghost_lp_off_notes_attrs[offsetof(struct module, notes_attrs)];
__used char ghost_lp_off_core_layout[offsetof(struct module, core_layout)];
__used char ghost_lp_off_arch[offsetof(struct module, arch)];
#ifdef CONFIG_MODULE_UNLOAD
__used char ghost_lp_off_exit[offsetof(struct module, exit)];
#endif
#ifdef CONFIG_MODULE_SIG
__used char ghost_lp_off_sig_ok[offsetof(struct module, sig_ok)];
#endif

// 5.7+ kallsyms_lookup_name 不再 EXPORT_SYMBOL。
// 标准取址技巧：注册一个 kprobe，注册成功后 kp.addr 就是目标符号地址。
static unsigned long lookup_sym(const char *name)
{
	struct kprobe kp = {
		.symbol_name = name,
	};
	unsigned long addr = 0;

	if (register_kprobe(&kp) == 0) {
		addr = (unsigned long)kp.addr;
		unregister_kprobe(&kp);
	}
	return addr;
}

static const char *const probe_syms[] = {
	"kallsyms_lookup_name",
	"register_kprobe",
	"__arm64_sys_setresuid",
	"__arm64_sys_setresgid",
	"kthread_use_mm",
	"vm_mmap",
	"access_process_vm",
	"vfs_read",
	"seq_read",
};

static int __init ghost_hello_init(void)
{
	int i;

	pr_info("ghost_hello: ==== loaded ====\n");
	pr_info("ghost_hello: built-for = %s\n", UTS_RELEASE);
	pr_info("ghost_hello: kernel    = %d.%d.%d\n",
		(LINUX_VERSION_CODE >> 16) & 0xff,
		(LINUX_VERSION_CODE >> 8) & 0xff,
		LINUX_VERSION_CODE & 0xff);

	for (i = 0; i < ARRAY_SIZE(probe_syms); i++) {
		unsigned long a = lookup_sym(probe_syms[i]);

		pr_info("ghost_hello: sym %-28s = %px %s\n",
			probe_syms[i], (void *)a, a ? "OK" : "MISS");
	}

	pr_info("ghost_hello: ==== done ====\n");
	return 0;
}

static void __exit ghost_hello_exit(void)
{
	pr_info("ghost_hello: unloaded\n");
}

module_init(ghost_hello_init);
module_exit(ghost_hello_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P0 probe: verify vermagic + kprobe + symbol lookup");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.0.1");
