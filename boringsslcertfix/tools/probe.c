#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <string.h>

extern void *SecCertificateCreateWithBytes(void *, const unsigned char *, long);

int main(void) {
    void *sec = dlsym(RTLD_DEFAULT, "SecCertificateCreateWithBytes");
    CFBundleRef b = CFBundleGetBundleWithIdentifier(CFSTR("com.apple.Security"));
    printf("security_bundle=%p sec_sym=%p\n", (void *)b, sec);
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && (strstr(name, "BoringSSL") || strstr(name, "boringssl") || strstr(name, "TweakInject") || strstr(name, "ellekit") || strstr(name, "libhooker")))
            printf("image[%u]=%s\n", i, name);
    }
    return 0;
}
