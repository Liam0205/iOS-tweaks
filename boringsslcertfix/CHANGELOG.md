# BoringSSLCertFix 更新日志

## 0.0.1

- 首个版本。把 CVE-2026-114015 的 BoringSSL 叶证书校验修复回移植到 rootless 越狱的老版本 iOS，在 iPhone 14 Pro Max / iOS 16.3.1 验证可用。
- 钩住 `libboringssl.dylib` 的 `boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs`：调用原函数后比较证书栈元素个数与返回 CFArray 的元素个数，对不上就丢弃结果并返回 `NULL`，让调用方按证书校验失败处理。没有 `sk_num` 导出的 iOS 18+ 回退为调用前检查第 0 张证书能否解析。
- 针对 arm64e 统一对间接调用的函数指针做 `ptrauth` 签名（`ptrauth_strip` + `ptrauth_sign_unauthenticated`），避免 `dlsym` / `MSHookFunction` 返回的未签名指针在 `blraaz` 上校验失败。
- Filter 为 `com.apple.Security`，所有加载 Security.framework 的进程都会注入；按 `LC_ID_DYLIB` 的安装名识别镜像，用 `os_log`（subsystem `page.0x01.boringsslcertfix`）记录安装与拒绝事件。
