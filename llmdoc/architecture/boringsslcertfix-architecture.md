# boringsslcertfix 架构

`page.0x01.boringsslcertfix`（0.0.1）把 Apple 对 CVE-2026-114015 的修复回移植到没有系统更新的老版本 iOS（15、16 已验证构建，目标 iOS 15.0+，rootless）。

## 漏洞与系统修复

- `libboringssl.dylib` 的 `boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs(ctx, certs)` 把对端的 `STACK_OF(CRYPTO_BUFFER)` 转成 `SecCertificateRef` 数组。旧版本在 `SecCertificateCreateWithBytes` 解析失败时只记日志并跳过这张证书，于是畸形叶证书（#0）被悄悄丢掉，证书 #1 顶到叶证书位置。TLS 握手用的是 #0 的公钥，身份校验看的是 #1，两者没有绑定，构成 TLS 中间人。
- 官方修复（iOS/iPadOS 27.3.1、18.7.13、17.7.12）是在不可解析的叶证书出现时让整个转换失败。
- 调用方 `boringssl_session_set_peer_verification_state_from_session`、`boringssl_helper_copy_certificates_from_session`、`boringssl_session_copy_authenticator_trust` 都把返回 `NULL` 当作证书校验失败。

## 与上游实现的关系

- 上游是 iCrazeiOS/BoringSSLCertFix（包名 `com.icraze.boringsslcertfix`，1.2，Maintainer iCraze，支持 iOS 12+，默认 rootful，Makefile 留了 rootless 分支）。在 Liam0205/BoringSSLCertFix（fork，当时最新提交 `954d63e`）上读代码，并把调查记录提成 issue #1；issue #4 是上游在 iOS 14 arm64e 上的崩溃报告。
- 上游做法：`MSGetImageByName` + `MSFindSymbol` + `MSHookFunction`；`_dyld_register_func_for_add_image` + `dladdr` 路径子串匹配镜像；钩子里对证书栈第 0 张 `CRYPTO_BUFFER` 调 `SecCertificateCreateWithBytes`，失败返回 `NULL`；Filter 为 `com.apple.Security`。
- 本实现是独立重写的源码（不是 fork 上的增量修改），沿用的部分：hook 目标函数与 iOS 12 回退符号、Filter、返回 `NULL` 的语义、拦截畸形叶证书的方向。包名和作者不同，通过 `Conflicts` 声明不能与上游包共存。
- 相对上游的改动，逐条对应 issue #1 的问题与 issue #4：
  1. 主路径改成 `sk_num(certs)` 与 `CFArrayGetCount(result)` 个数比对，不读栈布局；只有没有 `sk_num` 导出的 iOS 18+ 才回退到读 `{num, data}` 检查第 0 张。个数比对思路参考了另一个已发布的替代实现 Officeyutong/cve-2026-114015-fix（包名 `com.officeyutong.cve2026114015fix`，在 iPhone 13 / iOS 17.2.1 roothide 上做过端到端测试），它同样列入了 `Conflicts`。
  2. 所有间接调用的函数指针先做 ptrauth 归一化（`make_callable`），修掉 issue #4 的 `blraaz` 崩溃。
  3. 用 `dlopen(RTLD_NOLOAD)` + `dlsym` 替代 `MSFindSymbol`；用 `LC_ID_DYLIB` 精确匹配替代 `dladdr` 路径子串。
  4. 增加 `os_log` 诊断；上游失败时完全静默。
  5. rootless 打包（`THEOS_PACKAGE_SCHEME=rootless`，`Architecture: iphoneos-arm64`），目标版本 iOS 15.0+。
  6. 日志 subsystem 为 `page.0x01.boringsslcertfix`。
- 2027-01-02 已在上游 issue #4 与 #2 回帖说明 ptrauth 原因与修复写法（指向本仓库的 `boringsslcertfix/`）；Liam0205/BoringSSLCertFix fork（与上游零差异，只剩 issue #1）已归档，issue #1 已回复结论并关闭。

## 实现

单文件 `boringsslcertfix/Tweak.c`，纯 C，无 Logos。

### 注入范围

`BoringSSLCertFix.plist` 的 `Filter.Bundles = ("com.apple.Security")`。`com.apple.Security` 是 Security.framework 的 bundle id，不是 App 标识。ElleKit 的 `Filter.Bundles` 用 `CFBundleGetBundleWithIdentifier` 判断（`injector/injector.c`），因此凡是加载了 Security.framework 的进程都会注入：Safari/WebKit、sharingd（AirDrop）、各 App 的网络栈都在内。不需要写具体 App 名，也不需要 `INSTALL_TARGET_PROCESSES`。上游 issue #4 的崩溃日志里出现 WebKit.Networking、maild、syncdefaultsd、ind、MailCompositionService 等进程，可以佐证这一点。

### 安装 hook

- 构造函数先 `dlopen("/usr/lib/libboringssl.dylib", RTLD_NOLOAD | RTLD_LAZY)` 再 `dlsym`。系统库在 dyld 共享缓存里，磁盘上没有对应文件路径，`RTLD_NOLOAD` 只在该进程已加载它时成功。
- 进程里还没加载 libboringssl 时，注册 `_dyld_register_func_for_add_image`，在新镜像加入时解析 `LC_ID_DYLIB`，只认安装名精确等于 `/usr/lib/libboringssl.dylib` 的镜像，不做路径子串匹配。
- 目标符号优先 `boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs`，找不到时回退 `boringssl_context_extract_certificates_from_CRYPTO_BUFFERs`（老版本，iOS 12 及更早）。
- 安装有全局互斥锁加原子标志，重复调用只装一次。

### 判定

有 `sk_num` 导出时（iOS 15.6 / 16.5 SDK 的 `libboringssl.tbd` 均有 `_sk_num`、`_sk_value`）：

1. 调用原函数前 `expected = sk_num(certs)`。
2. 调用原函数得到 `CFArrayRef result`。
3. `parsed = CFArrayGetCount(result)`；`expected == 0`、`parsed < 0` 或 `(uint64_t)parsed != (uint64_t)expected` 时 `CFRelease(result)` 并返回 `NULL`。

只比个数，不读 `CRYPTO_BUFFER` 的内容，也不需要知道 `stack_st` 的内存布局；所有证书都解析成功时行为与原函数完全一致，不会额外拒绝合法连接。

iOS 18/26 的 `libboringssl` 去掉了 `sk_num` 导出（26.5 SDK 只余 `_sk_pop_free`）。回退路径在调用原函数前，按 `stack_st` 前两个字段 `{num, data}` 取第 0 张 `CRYPTO_BUFFER`，用 `CRYPTO_BUFFER_data/len` 和 `SecCertificateCreateWithBytes` 检查它能否解析，解析失败直接返回 `NULL`。BoringSSL 的 `stack_st` 布局自 2020 年以来未变，但这条路径只检查叶证书一张。

### arm64e 指针签名

dlsym 和 MSHookFunction 返回的函数指针在部分环境里是未签名的，而 arm64e 上编译器生成的间接调用是 `blraaz`，要求指针带 key IA（函数指针）、地址多样性 0 的签名。上游在 iOS 14 arm64e 上崩在 `hooked_copy_certs+0x58` 的 `blraaz x8`，异常地址 `0x2000000000000000 | 目标地址` 就是签名校验失败（issue #4）。

`make_callable()` 统一做 `ptrauth_strip(ptr, ptrauth_key_function_pointer)` 再 `ptrauth_sign_unauthenticated(..., ptrauth_key_function_pointer, 0)`；对已经签过名的指针是幂等的。`g_orig_copy_certs`、`g_sk_num`、`g_buffer_data`、`g_buffer_len` 存的全是归一化后的指针，hook 内的每次间接调用都走它们。只用在 `__arm64e__ && __has_feature(ptrauth_calls)` 下，arm64 切片是空操作。

### 并发与失败语义

- 钩子装上后，`MSHookFunction` 返回前其他线程可能已经进入 hook 函数。此时 `g_orig_copy_certs` 还是空，hook 用 `sched_yield` 自旋等待最多 10000 次（原子 acquire 读取），仍拿不到就返回 `NULL`，按校验失败处理，不放行。
- `MSHookFunction` 没有返回原始跳板、目标符号和回退用的缓冲区符号都缺失时，只写一条错误日志，不装钩子，进程保持原样。
- 卸载钩子的能力没有实现；版本更新靠重新注入。

### 日志

`os_log` subsystem 为 `page.0x01.boringsslcertfix`，category 为 `hook`。安装成功记实际命中的符号名和是否用到 `sk_num`；拒绝证书链记栈里元素个数和解析出的个数；符号缺失记各个符号的是否存在。发布版也不关闭日志。

### 打包

- `control`：`Package: page.0x01.boringsslcertfix`，`Architecture: iphoneos-arm64`，`Depends: mobilesubstrate (>= 0.9.5000)`，`Conflicts: com.icraze.boringsslcertfix, com.officeyutong.cve2026114015fix`（上游包与另一个已发布的替代实现）。
- `Makefile`：`ARCHS = arm64 arm64e`，`TARGET := iphone:clang:latest:15.0`，`THEOS_PACKAGE_SCHEME = rootless`。

## 构建说明

macOS 上 `make package FINALPACKAGE=1` 与 CI 的自动发现构建均可用。Linux 交叉编译沿用 `llmdoc/guides/build-deploy.md` 的做法，但本机 Theos 的 `ld` 包装脚本把 arm64e 切片的 cpusubtype 写成 0，`lipo` 会报 `same architectures (arm64)`；要像 simtouch 那样改用 `ld.orig`（见 `llmdoc/reference/simtouch-technical-decisions.md` §20）：

```bash
env -u PERL5LIB THEOS=/home/safe/theos \
  LD_LIBRARY_PATH="/var/tmp/ldshim:/home/linuxbrew/.linuxbrew/lib" \
  make package FINALPACKAGE=1 ARCHS="arm64 arm64e" \
  BoringSSLCertFix_LDFLAGS='-B$(THEOS)/toolchain/linux/iphone/bin -fuse-ld=$(THEOS)/toolchain/linux/iphone/bin/ld.orig'
```

产物为 `packages/page.0x01.boringsslcertfix_0.0.1_iphoneos-arm64.deb`，dylib 是 arm64 + arm64e 的 fat 二进制。

## 上游 issue #1 的问题与结论

- **过滤范围**：`com.apple.Security` 覆盖所有加载 Security.framework 的进程（见上文「注入范围」），不是只覆盖 SpringBoard。
- **符号与安装失败静默**：现在 dlsym 定位，安装成功、符号缺失、拒绝证书链都有 os_log。
- **STACK 布局硬编码**：主路径改成 `sk_num` 计数比对，不依赖布局；只有没有 `sk_num` 的 iOS 18+ 才走读布局的回退路径。
- **返回 NULL 的语义**：调用方都按校验失败处理；计数一致时不改变原行为。
- **rootless**：已用 rootless 方案打包，依赖 `mobilesubstrate`（ElleKit 提供兼容层）。
- **路径子串匹配**：改为解析 `LC_ID_DYLIB` 精确匹配 `/usr/lib/libboringssl.dylib`。

## 验证状态

- 0.0.1 已安装到 iPhone 14 Pro Max / iOS 16.3.1（rootless Dopamine + ElleKit，端口 22216）。
- iOS 15.6 / 16.5 SDK 的 `libboringssl.tbd` 确认导出 `_boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs`、`_sk_num`、`_CRYPTO_BUFFER_data`、`_CRYPTO_BUFFER_len`，iOS 16.3.1 走 `sk_num` 主路径。
- 2027-01-02 端到端验证（同一台设备、同一套自制的畸形叶证书 CONNECT 代理，代理把真实站点证书链前面拼一张只保留 TBSCertificate 的畸形叶证书）：
  - 通过 ssh 启动、链接 Security.framework 的测试进程会被注入 `BoringSSLCertFix.dylib`（进程内镜像列表可见），说明 Filter 对该类进程生效，且懒加载 `libboringssl` 时通过 `_dyld_register_func_for_add_image` 装上钩子。
  - 卸载 tweak 后再测：`https://www.apple.com/`、`https://www.baidu.com/`、`https://www.icloud.com/` 全部握手成功并返回代理伪造的 200 响应，复现了原漏洞（畸形叶证书被跳过、真实证书链被接受）。
  - 装回 tweak 后再测：同样三个站点全部返回 `NSURLErrorDomain -1202`「certificate is invalid」，代理侧记录 `tls: unknown certificate`；arm64 与 arm64e 两个客户端都如此，arm64e 切片在真机上正常拦截，没有 PAC 崩溃。
- 注入时机：ElleKit 在进程启动时按 Filter 决定是否加载 tweak，已运行的进程不会补注入。安装后新启动的 App 自动生效；安装前就在运行的进程（如开机后一直未重启的 sharingd、SpringBoard）需要重启对应进程、userspace reboot 或完整重启才会加载。

### 端到端验证工具

测试工具已提交在 `boringsslcertfix/tools/`（使用说明见 `boringsslcertfix/tools/README.md`）：

- `mitm/`：小型 CONNECT 代理，Go 源码。必须是 `GOOS=ios GOARCH=arm64 CGO_ENABLED=1` 加 `cc-ios.sh` 交叉编译；纯 Go 的 `GOOS=darwin` 二进制在 iOS 上会被 dyld 以平台标记不符和 CoreFoundation 路径（`Versions/A`）拒绝。
- `client.m`：NSURLSession + `connectionProxyDictionary` 的测试客户端，链接 Foundation 以满足 Filter 条件；arm64 与 arm64e 都能编。
- `probe.c`：打印进程内镜像列表里是否出现 `BoringSSLCertFix` / `TweakInject` / `ellekit` 及 Security bundle 状态。
- 设备上测试二进制放 `/var/jb/tmp/t/`（从 `/tmp` 启动会被系统 SIGKILL），测完清理；控制组验证靠 `sudo dpkg -r page.0x01.boringsslcertfix` 卸载后重跑，再 `dpkg -i` 装回。
