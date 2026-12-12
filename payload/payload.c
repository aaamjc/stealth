// payload/payload.c —— 注入载荷 v2：加上 JNI 调用
//
// 阶段 1（已验证）：返回 0，让 checkHookStatus 返回 null，证明代码被接管。
// 阶段 2（本版）：通过 JNI 构造一个真实的 Java String 返回。
//                 如果弹窗显示 "JNI OK"，就证明注入的代码能调用 ART 的 Java API，
//                 而不只是返回一个常量。
//
// 三条硬约束仍然成立：
//   1. 零外部符号 —— 所有能力都通过 g_env 里的函数指针传进来
//   2. 位置无关且自包含 —— 代码+数据在同一个连续 blob 里，PC 相对寻址
//   3. 不依赖栈保护 / 异常 / 构造析构
//
// JNI 函数表索引（jni.h 规范固定值，不随版本变）：
//   JNIInvokeInterface:  6 = GetEnv, 4 = AttachCurrentThread
//   JNINativeInterface: 167 = NewStringUTF
// 这两个索引是 JNI 规范的一部分，任何 ART 版本都一样。

#include <stdint.h>

// ---- 环境槽：内核加载后写真实地址进来 ----
struct ghost_env {
    uint64_t jni_get_created_vms;   // jint (*)(JavaVM**, jsize, jsize*)
    uint64_t vm_get_env;            // 未用（走函数表）
    uint64_t android_log;           // 未用
    uint64_t reserved[5];
};

#define GHOST_ENV_SENTINEL 0x47484F5354454E56ULL   // "GHOSTENV"

__attribute__((section(".data"), used, visibility("default")))
struct ghost_env g_env = {
    .jni_get_created_vms = GHOST_ENV_SENTINEL,
    .vm_get_env = GHOST_ENV_SENTINEL,
    .android_log = GHOST_ENV_SENTINEL,
    .reserved = {0, 0, 0, 0, 0},
};

// 结果槽：payload 执行时把中间结果写这里，方便内核读回来诊断。
// 放在 .data 里，紧跟 g_env，保证在同一个映射页内。
__attribute__((section(".data"), used, visibility("default")))
volatile uint64_t g_result[8] = {0, 0, 0, 0, 0, 0, 0, 0};

// JNI 类型：全部用不透明指针，避免依赖 jni.h
typedef void* JavaVM_t;
typedef void* JNIEnv_t;
typedef void* jobject_t;

// JNI 常量
#define JNI_VERSION_1_6 0x00010006
#define JNI_OK          0

// JNINativeInterface 里 NewStringUTF 的索引
#define IDX_NewStringUTF 167
// JNIInvokeInterface 里 GetEnv 的索引
#define IDX_GetEnv 6

/**
 * 从 JNIEnv* 里按索引取函数指针。
 *
 * JNIEnv* 指向一个 JNINativeInterface 结构，其第一个成员就是函数指针数组；
 * 所以 (*env)[index] 就是第 index 个 JNI 函数。
 */
static void* jni_fn(JNIEnv_t env, int idx)
{
    void** table = *(void***)env;
    return table[idx];
}

/**
 * 从 JavaVM* 里按索引取函数指针（同一个套路）。
 */
static void* vm_fn(JavaVM_t vm, int idx)
{
    void** table = *(void***)vm;
    return table[idx];
}

typedef int (*fn_get_created_vms)(JavaVM_t* pvm, int32_t buf_len, int32_t* n_vms);
typedef int (*fn_attached_env)(JavaVM_t vm, JNIEnv_t* penv, int32_t version);
typedef jobject_t (*fn_new_string_utf)(JNIEnv_t env, const char* utf);

__attribute__((visibility("default"), noinline))
uint64_t ghost_entry(void* a0, void* a1)
{
    (void)a1;

    g_result[0] = 0x1000;   // 标记：进入 payload

    fn_get_created_vms get_vms =
            (fn_get_created_vms)(uintptr_t)g_env.jni_get_created_vms;
    if (get_vms == 0 || (uint64_t)(uintptr_t)get_vms == GHOST_ENV_SENTINEL) {
        g_result[1] = 0xE001;   // 环境槽没被填
        return 0;
    }

    JavaVM_t vm = 0;
    int32_t n = 0;
    int rc = get_vms(&vm, 1, &n);
    g_result[2] = (uint64_t)(uintptr_t)vm;
    g_result[3] = (uint64_t)(uint32_t)rc;
    if (rc != JNI_OK || vm == 0) {
        g_result[1] = 0xE002;
        return 0;
    }

    fn_attached_env get_env = (fn_attached_env)(uintptr_t)vm_fn(vm, IDX_GetEnv);
    if (get_env == 0) {
        g_result[1] = 0xE003;
        return 0;
    }

    JNIEnv_t env = 0;
    rc = get_env(vm, &env, JNI_VERSION_1_6);
    g_result[4] = (uint64_t)(uintptr_t)env;
    g_result[5] = (uint64_t)(uint32_t)rc;
    if (rc != JNI_OK || env == 0) {
        g_result[1] = 0xE004;
        return 0;
    }

    fn_new_string_utf new_str =
            (fn_new_string_utf)(uintptr_t)jni_fn(env, IDX_NewStringUTF);
    if (new_str == 0) {
        g_result[1] = 0xE005;
        return 0;
    }

    jobject_t s = new_str(env, "JNI OK");
    g_result[6] = (uint64_t)(uintptr_t)s;
    if (s == 0) {
        g_result[1] = 0xE006;
        return 0;
    }

    g_result[1] = 0x0000;   // 全部成功
    return (uint64_t)(uintptr_t)s;
}

__attribute__((visibility("default"), used))
uint64_t ghost_payload_version(void)
{
    return 2;
}
