// BoringSSLCertFix: backport of the CVE-2026-114015 leaf certificate
// validation fix to older iOS versions.
//
// libboringssl.dylib 在 boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs
// 里把对端的 STACK_OF(CRYPTO_BUFFER) 转成 SecCertificateRef 数组。旧版本在
// SecCertificateCreateWithBytes 解析失败时只记日志并继续，畸形叶证书会被
// 悄悄丢掉，后面那张真正可信的证书就顶到叶证书位置，而 TLS 握手用的仍是
// 畸形证书里的公钥，于是形成中间人（CVE-2026-114015）。
//
// 这里的做法：先记下原证书栈里的元素个数，调用原函数后比对 CFArray 里的个数，
// 对不上就丢弃结果并返回 NULL。调用方把 NULL 当作证书校验失败处理。
// 不再直接读 CRYPTO_BUFFER 的内容，也不需要假设 STACK 的内存布局。

#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <os/log.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#if defined(__arm64e__)
#include <ptrauth.h>
#endif

extern void MSHookFunction(void *symbol, void *replace, void **result);

typedef struct __SecCertificate *SecCertificateRef;
extern SecCertificateRef SecCertificateCreateWithBytes(CFAllocatorRef allocator,
                                                       const uint8_t *bytes,
                                                       CFIndex length);

typedef CFArrayRef (*copy_certs_fn)(void *ctx, const void *certs);
typedef size_t (*sk_num_fn)(const void *stack);
typedef const uint8_t *(*buffer_data_fn)(const void *buffer);
typedef size_t (*buffer_len_fn)(const void *buffer);

// BoringSSL stack_st 的前两个字段；只在系统没有导出 sk_num 时（iOS 18+）作为回退使用。
typedef struct {
    size_t num;
    void **data;
} StackHeader;

static const char kBoringsslPath[] = "/usr/lib/libboringssl.dylib";
static const char kTargetSymbol[] = "boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs";
static const char kLegacyTargetSymbol[] = "boringssl_context_extract_certificates_from_CRYPTO_BUFFERs";

static pthread_mutex_t g_install_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_bool g_hooked = false;
static os_log_t g_log = NULL;

static _Atomic(copy_certs_fn) g_orig_copy_certs = NULL;
static _Atomic(sk_num_fn) g_sk_num = NULL;
static _Atomic(buffer_data_fn) g_buffer_data = NULL;
static _Atomic(buffer_len_fn) g_buffer_len = NULL;

// arm64e 上的间接调用会走 blraaz，要求函数指针已用 key IA、地址多样性 0 签名。
// dlsym 和 MSHookFunction 返回的指针在部分环境里是未签名的，这里统一处理一遍：
// 先去掉已有签名，再按编译器期望的方式签回去，对已签名的指针是幂等的。
static void *make_callable(void *ptr) {
    if (!ptr) {
        return NULL;
    }
#if defined(__arm64e__) && __has_feature(ptrauth_calls)
    return ptrauth_sign_unauthenticated(
        ptrauth_strip(ptr, ptrauth_key_function_pointer),
        ptrauth_key_function_pointer, 0);
#else
    return ptr;
#endif
}

static CFArrayRef hooked_copy_certs(void *ctx, const void *certs) {
    copy_certs_fn orig = atomic_load_explicit(&g_orig_copy_certs, memory_order_acquire);
    if (!orig) {
        // MSHookFunction 装完钩子之后才把原始跳板写回来，这里短暂等它一下。
        for (int i = 0; i < 10000 && !orig; i++) {
            sched_yield();
            orig = atomic_load_explicit(&g_orig_copy_certs, memory_order_acquire);
        }
        if (!orig) {
            return NULL;
        }
    }

    sk_num_fn sk_num = atomic_load_explicit(&g_sk_num, memory_order_relaxed);
    if (certs && sk_num) {
        const size_t expected = sk_num(certs);
        CFArrayRef result = orig(ctx, certs);
        if (!result) {
            return NULL;
        }
        const CFIndex parsed = CFArrayGetCount(result);
        if (expected == 0 || parsed < 0 || (uint64_t)parsed != (uint64_t)expected) {
            os_log_error(g_log,
                         "rejected certificate chain: stack=%lu parsed=%ld",
                         (unsigned long)expected, (long)parsed);
            CFRelease(result);
            return NULL;
        }
        return result;
    }

    // iOS 18/26 去掉了 sk_num 导出，只能按 stack_st 的布局取出第 0 张证书，
    // 在调用原函数前先用 SecCertificateCreateWithBytes 检查它能否解析。
    if (certs) {
        buffer_data_fn buffer_data = atomic_load_explicit(&g_buffer_data, memory_order_relaxed);
        buffer_len_fn buffer_len = atomic_load_explicit(&g_buffer_len, memory_order_relaxed);
        const StackHeader *stack = (const StackHeader *)certs;
        if (buffer_data && buffer_len && stack->num > 0 && stack->data) {
            const void *leaf = stack->data[0];
            if (leaf) {
                SecCertificateRef cert = SecCertificateCreateWithBytes(
                    kCFAllocatorDefault, buffer_data(leaf), (CFIndex)buffer_len(leaf));
                if (!cert) {
                    os_log_error(g_log, "rejected certificate chain: leaf did not parse");
                    return NULL;
                }
                CFRelease(cert);
            }
        }
    }
    return orig(ctx, certs);
}

static bool is_boringssl_path(const char *path) {
    return path && strcmp(path, kBoringsslPath) == 0;
}

// 按 LC_ID_DYLIB 里的安装名认镜像，不按路径子串匹配。
static bool image_is_boringssl(const struct mach_header *mh) {
    if (!mh || mh->magic != MH_MAGIC_64) {
        return false;
    }
    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
    const uint8_t *cur = (const uint8_t *)(mh64 + 1);
    const uint8_t *end = cur + mh64->sizeofcmds;

    for (uint32_t i = 0; i < mh64->ncmds; i++) {
        if (cur + sizeof(struct load_command) > end) {
            return false;
        }
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmdsize < sizeof(struct load_command) || cur + lc->cmdsize > end) {
            return false;
        }
        if (lc->cmd == LC_ID_DYLIB && lc->cmdsize >= sizeof(struct dylib_command)) {
            const struct dylib_command *dc = (const struct dylib_command *)lc;
            const uint32_t name_off = dc->dylib.name.offset;
            if (name_off < lc->cmdsize) {
                const char *name = (const char *)lc + name_off;
                if (memchr(name, '\0', (size_t)(lc->cmdsize - name_off)) != NULL) {
                    return is_boringssl_path(name);
                }
            }
            return false;
        }
        cur += lc->cmdsize;
    }
    return false;
}

static void try_install_hook(void) {
    if (atomic_load_explicit(&g_hooked, memory_order_acquire)) {
        return;
    }

    pthread_mutex_lock(&g_install_lock);
    if (atomic_load_explicit(&g_hooked, memory_order_relaxed)) {
        pthread_mutex_unlock(&g_install_lock);
        return;
    }

    void *handle = dlopen(kBoringsslPath, RTLD_NOLOAD | RTLD_LAZY);
    if (!handle) {
        pthread_mutex_unlock(&g_install_lock);
        return;
    }

    void *target = dlsym(handle, kTargetSymbol);
    if (!target) {
        target = dlsym(handle, kLegacyTargetSymbol);
    }
    void *sk_num = dlsym(handle, "sk_num");
    void *buffer_data = dlsym(handle, "CRYPTO_BUFFER_data");
    void *buffer_len = dlsym(handle, "CRYPTO_BUFFER_len");

    if (!target || (!sk_num && (!buffer_data || !buffer_len))) {
        os_log_error(g_log,
                     "libboringssl symbols unavailable: target=%d sk_num=%d data=%d len=%d",
                     target != NULL, sk_num != NULL, buffer_data != NULL, buffer_len != NULL);
        dlclose(handle);
        pthread_mutex_unlock(&g_install_lock);
        return;
    }

    atomic_store_explicit(&g_sk_num, (sk_num_fn)make_callable(sk_num), memory_order_relaxed);
    atomic_store_explicit(&g_buffer_data, (buffer_data_fn)make_callable(buffer_data), memory_order_relaxed);
    atomic_store_explicit(&g_buffer_len, (buffer_len_fn)make_callable(buffer_len), memory_order_relaxed);

    void *raw_orig = NULL;
    MSHookFunction(target, (void *)hooked_copy_certs, &raw_orig);
    if (!raw_orig) {
        os_log_error(g_log, "MSHookFunction returned no original trampoline");
        dlclose(handle);
        pthread_mutex_unlock(&g_install_lock);
        return;
    }
    atomic_store_explicit(&g_orig_copy_certs, (copy_certs_fn)make_callable(raw_orig),
                          memory_order_release);
    atomic_store_explicit(&g_hooked, true, memory_order_release);
    os_log(g_log, "hook installed: %s (sk_num=%d)",
           target == dlsym(handle, kTargetSymbol) ? kTargetSymbol : kLegacyTargetSymbol,
           sk_num != NULL);

    dlclose(handle);
    pthread_mutex_unlock(&g_install_lock);
}

static void on_image_added(const struct mach_header *mh, intptr_t slide) {
    (void)slide;
    if (atomic_load_explicit(&g_hooked, memory_order_acquire)) {
        return;
    }
    if (image_is_boringssl(mh)) {
        try_install_hook();
    }
}

__attribute__((constructor)) static void init(void) {
    g_log = os_log_create("page.0x01.boringsslcertfix", "hook");
    try_install_hook();
    if (!atomic_load_explicit(&g_hooked, memory_order_acquire)) {
        _dyld_register_func_for_add_image(on_image_added);
    }
}
