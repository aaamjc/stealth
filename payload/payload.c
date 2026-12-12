// payload/payload.c —— 注入载荷
//
// 这个文件会被编译成**裸机器码**（不是 .so），由内核模块直接映射进目标进程
// 的可执行页并调用。所以它必须满足三条硬约束：
//
//   1. 零外部符号
//      不能用 memcpy / __android_log_print / 任何 libc 函数。
//      一旦引用，链接时就需要 .dynsym 和重定位表，而内核侧没有 ELF 加载器
//      去解析它们。所有外部能力都必须通过 gh_env 里的函数指针传进来。
//
//   2. 位置无关且自包含
//      编译成 -fPIC + 单一段。代码和数据必须处在同一个连续区域里，
//      因为内核只会映射一块内存，PC 相对寻址才能对上。
//
//   3. 不依赖栈保护 / 异常 / 构造析构
//      -fno-stack-protector -nostdlib，没有 .init_array。
//
// 阶段 1（当前）：不做任何 Java 调用，只验证「内核注入的代码真的被执行了」。
//   入口函数返回一个固定 magic，内核侧读返回值即可确认。

#include <stdint.h>

#define GHOST_MAGIC 0x47484F5354UL   // "GHOST"

// 环境槽：内核加载后会把真实地址写进来。
// 现在还没用到，先占位，保证阶段 2 不需要改布局。
struct ghost_env {
    uint64_t jni_get_created_vms;   // void (*)(JavaVM**, jsize, jsize*)
    uint64_t vm_get_env;            // jint (*)(JavaVM*, void**, jint)
    uint64_t android_log;           // int (*)(int, const char*, const char*, ...)
    uint64_t reserved[5];
};

// 数据段：位于连续 blob 内，PIC 通过 PC 相对访问，不需要重定位。
//
// ★ 必须落在 .data 而**不是** .bss：
//   全零初始化会被编译器丢进 .bss，而 .bss 不占文件空间 —— 内核把 blob
//   映射进去之后那块区域根本不存在，往里写函数指针就写到了别处。
//   所以给一个非零哨兵值，强制它进 .data，并在 blob 里真实存在。
#define GHOST_ENV_SENTINEL 0x47484F5354454E56ULL   // "GHOSTENV"

__attribute__((section(".data"), used, visibility("default")))
struct ghost_env g_env = {
    .jni_get_created_vms = GHOST_ENV_SENTINEL,
    .vm_get_env = GHOST_ENV_SENTINEL,
    .android_log = GHOST_ENV_SENTINEL,
    .reserved = {0, 0, 0, 0, 0},
};

// 入口函数。
//
// 签名故意做成"接两个指针、返回一个值"，这样内核可以直接调用它验证；
// 阶段 3 会把它改造成与某个 Java 方法 ABI 兼容的形态。
//
// 注意：这里绝不能调用 g_env 里的任何指针 —— 阶段 1 它们都是 0。
__attribute__((visibility("default"), noinline))
uint64_t ghost_entry(void* a0, void* a1)
{
    // 制造一点可观测的运算，防止编译器把整个函数优化成一条 return 常量，
    // 那样就没法确认"真的执行了注入的指令"而不是读了别的东西。
    uint64_t k = (uint64_t)(uintptr_t)a0;
    k ^= ((uint64_t)(uintptr_t)a1) << 7;
    k &= 0xFFFFFFFFULL;

    return GHOST_MAGIC ^ (k & 0xF);
}

// 让链接器不要把这个符号优化掉
__attribute__((visibility("default"), used))
uint64_t ghost_payload_version(void)
{
    return 1;
}
