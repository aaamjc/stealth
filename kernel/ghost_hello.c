// ghost/kernel/hello.c
//
// P0 探针模块。一次 insmod 验证四件事：
//   1. vermagic / CRC 对得上（模块能加载本身）
//   2. kprobe 能注册（FORK-GATE 的前提）
//   3. kallsyms_lookup_name 能取到地址（5.7+ 不 EXPORT，必须用 kprobe 技巧）
//   4. 关键注入符号是否可见
//
// 验收：`dmesg | grep ghost_hello` 出现 4 行，且符号地址都不是 0000000000000000。

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/version.h>
#include <linux/vermagic.h>	// VERMAGIC_STRING（module.h 不会自动带入）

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
#ifdef VERMAGIC_STRING
	pr_info("ghost_hello: vermagic = %s\n", VERMAGIC_STRING);
#else
	pr_info("ghost_hello: vermagic = %s\n", UTS_RELEASE);
#endif
	pr_info("ghost_hello: kernel   = %d.%d.%d\n",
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
