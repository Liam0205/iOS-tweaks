# siriactionsdfix 架构

`page.0x01.siriactionsdfix`（0.0.1）修复 hotd0g 沙盒逃逸中 `siriactionsd` 缺失的访问检查（本仓库 issue #2）。

## 漏洞

- hotd0g（lostfnm）影响 iOS 15.0～27.3 RC。`siriactionsd` 以 `mobile` 身份运行，通过 mach service `com.apple.siri.VoiceShortcuts.xpc` 暴露私有协议 `VCVoiceShortcutManagerXPCInterface`（约 70 个方法）。
- `-[VCVoiceShortcutManagerAccessWrapper resolveBookmarkData:completion:]` 直接解析调用方给的 bookmark data：`[NSURL URLByResolvingBookmarkData:options:0 relativeToURL:nil bookmarkDataIsStale:&stale error:&error]` → `startAccessingSecurityScopedResource` → `NSFileCoordinator` 的 `coordinateReadingItemAtURL:options:error:byAccessor:` → `[url wf_fileIsWritable]` → `+[FPSandboxingURLWrapper wrapperWithURL:readonly:error:]`，然后把带 sandbox extension scope token 的 wrapper 回给调用方。全程不看 `accessSpecifier`。
- 同类的 `resolveFilePath:workflowID:completion:` 只解析 `WFDatabase` 里已有的 bookmark，并且新系统上先检查 `[self.accessSpecifier allowFileBookmarksAccess]`，不满足就回 `1011 Access was denied`。
- 攻击者把 bookmark 的 FileProvider 标识换成 `PhotosFileProvider` 的路径穿越项或 `LocalStorage` 的 `fid=<inode>`，再让 `siriactionsd` 解析并签发 scope token，就能读写 `/private/var/mobile/{Containers,Media,Library}` 下 `mobile` 所属的内容（不含 Keychain、TCC 和实时 Health 数据）。

## iOS 16.3.1 静态分析

分析对象：iPhone 14 Pro Max（`iPhone15,3`），iOS 16.3.1（20D67），rootless Dopamine + ElleKit。

### 方法与回调签名

- `-[VCVoiceShortcutManagerAccessWrapper resolveBookmarkData:completion:]` 的类型编码是 `v32@0:8@16@?24`。反汇编确认 completion 实际传 3 个参数 `(FPSandboxingURLWrapper *wrapper, NSData *bookmark, NSError *error)`：
  - 解析失败：`x1 = 0`、`x2 = 0`、`x3 = error`；
  - 解析成功：`x1 = wrapper`、`x2 = bookmark`（原 bookmark 已 stale 时用 `bookmarkDataWithOptions:...` 重新生成，否则为 `nil`）、`x3 = error`。
- 协议方法编码里 block 参数只写 `@?`，看不出参数个数；hotd0g 早期 README 写的 2 参数回调与 16.3.1 实际代码不符，PoC shim 已改成 3 参数。
- `resolveFilePath:workflowID:completion:` 的类型编码是 `v40@0:8@16@24@?32`，completion 是 2 参数 `(wrapper, error)`。16.3.1 上这个方法也没有 `allowFileBookmarksAccess` 检查。

### XPC 连接门禁

- `-[VCXPCServer listener:shouldAcceptNewConnection:]` 用 `+[VCAccessSpecifier accessSpecifierForXPCConnection:]` 取调用方的权限对象；`[self isTesting]` 为真时改用 `+[VCAccessSpecifier accessSpecifierUnrestricted]`。随后只检查 `-[VCAccessSpecifier allowConnection]`，通过后把该 spec 和 connection 的 audit token 一起传进 `VCVoiceShortcutManagerAccessWrapper` 的初始化方法。
- `VCAccessSpecifier` 位于 `VoiceShortcutClient.framework`：
  - `+accessSpecifierForTask:sandboxCapabilities:` 用 `SecTaskCopyValuesForEntitlements` 读 12 个 entitlement key，逐位或成掩码：bit0（1）`com.apple.siri.VoiceShortcuts.xpc`；bit2（4）`com.apple.shortcuts.library-read-access`；bit3（8）`com.apple.shortcuts.home-resident`；bit4（0x10）`com.apple.intents.extension.discovery`；bit5（0x20）`com.apple.shortcuts.health-access`；bit6（0x40）`com.apple.shortcuts.background-running`；bit7（0x80）`com.apple.shortcuts.contextual-actions-client`；bit8（0x100）`com.apple.shortcuts.import-shortcuts`；bit9（0x200）`com.apple.rootless.storage.shortcuts`；bit10（0x400）`com.apple.shortcuts.on-screen-content-service`；bit11（0x800）`com.apple.shortcuts.background-runner`；bit12（0x1000）`com.apple.shortcuts.test-harness-runner`。bit1 未被设置。
  - `allowConnection` = `entitlements != 0 || associatedAppBundleIdentifier.length != 0`。
  - `allowUnrestrictedAccess` = `hasEntitlements:1`，等价于持有 bit0（`com.apple.siri.VoiceShortcuts.xpc`）。
  - 16.3.1 的 `VCAccessSpecifier` 没有 `allowFileBookmarksAccess` 方法（iOS 18/26 的 VoiceShortcutClient 才有）。

### 不同 entitlement 的实测结果

用自建 `NSXPCConnection` 客户端连接 `com.apple.siri.VoiceShortcuts.xpc`，再调用 `resolveBookmarkData:completion:`（设备上用 `ldid -Sent.plist` 给测试二进制签名）：

| 客户端 entitlement | 连接 | resolveBookmarkData |
| --- | --- | --- |
| 无 | 拒绝（`NSCocoaErrorDomain 4097`、`INTERRUPTED`） | — |
| `com.apple.developer.siri` | 拒绝（同上） | — |
| `com.apple.intents.extension.discovery` | 接受 | 成功，返回带 scope token 的 `FPSandboxingURLWrapper` |
| `com.apple.siri.VoiceShortcuts.xpc` | 接受 | 成功 |
| `com.apple.developer.siri` + `com.apple.intents.extension.discovery` | 接受 | 成功 |

只带 `com.apple.developer.siri` 的非 App bundle 二进制进不了门；真实 App bundle 是否靠 `associatedAppBundleIdentifier` 放行没有验证，但不影响修复。

合法系统客户端的 entitlement 检查（16.3.1）：

- 持有 `com.apple.siri.VoiceShortcuts.xpc`：Shortcuts.app、Spotlight、Preferences、Siri、ShortcutsUI、PeopleViewService。
- 只有 `com.apple.intents.extension.discovery`：DDActionsService。没有验证它是否真的调用 `resolveBookmarkData:completion:`。

## 修复实现

单文件 `siriactionsdfix/Tweak.xm`，Logos hook。

### 注入范围

`SiriactionsdFix.plist` 的 `Filter.Executables = ("siriactionsd")`。`siriactionsd` 是 `VoiceShortcuts.framework/Support/siriactionsd`，launchd job 为 `com.apple.siriactionsd`。已用最小探针 tweak 确认 ElleKit 支持 `Filter.Executables`，`launchctl kickstart -k user/501/com.apple.siriactionsd` 后会重新加载 tweak。服务本身不停用，快捷指令和自动化照常工作。

### 判定

hook `-[VCVoiceShortcutManagerAccessWrapper resolveBookmarkData:completion:]`，进入时取 `-[VCVoiceShortcutManagerAccessWrapper accessSpecifier]`：

1. 如果 `VCAccessSpecifier` 有 `allowFileBookmarksAccess`（新系统），直接用它，和 Apple 对 `resolveFilePath` 的检查保持一致；
2. 否则（iOS 15/16）用 `allowUnrestrictedAccess`（bit0，`com.apple.siri.VoiceShortcuts.xpc`）；
3. 再退一步读 `entitlements` 掩码的 bit0；
4. spec 为空或都不满足就拒绝。

拒绝时不调用原实现，直接回 `completion(nil, nil, error)`。error 用系统已有的 `+[NSError vc_voiceShortcutErrorWithCode:1011 reason:@"Access was denied"]`，在 16.3.1 上得到 `VCVoiceShortcutsErrorDomain` code 1011，和 Apple 自己的拒绝错误一致；该 helper 不在时退回 `errorWithDomain:@"VCVoiceShortcutsErrorDomain" code:1011`。

满足条件时走 `%orig`，原行为不变。日志用 `os_log`，subsystem 为 `page.0x01.siriactionsdfix`，拒绝时记录一条错误日志。

只 hook `resolveBookmarkData:completion:` 这一个接收攻击者数据的入口；`resolveFilePath:workflowID:completion:` 在 16.3.1 虽然也没有检查，但它只解析 `WFDatabase` 里按 `workflowID` 存好的 bookmark，不接收调用方的 bookmark data。

### 端到端验证工具

测试工具在 `siriactionsdfix/tools/`（使用说明见 `siriactionsdfix/tools/README.md`）：`xpcprobe.m` 连上 `com.apple.siri.VoiceShortcuts.xpc` 后先调 `getVoiceShortcutsWithCompletion:`，再给临时文件建 bookmark 调 `resolveBookmarkData:completion:`，打印 wrapper、URL、scope token 长度和错误；`ent_*.plist` 用来给同一份二进制签不同的 entitlement（`siri`、`ied`、`siri_ied`、`xpc`，以及不签 plist 的对照组）。带 entitlements 的签名要用设备上的 `/var/jb/usr/bin/ldid`（`-Sent.plist` 连写），主机上的 `ldid` 会断言失败。

## 验证状态

- 0.0.1 在 Linux 交叉编译通过，dylib 为 arm64 + arm64e fat 二进制；`dpkg -i` 安装到 iPhone 14 Pro Max / iOS 16.3.1（rootless Dopamine + ElleKit，端口 22316），`sudo -n launchctl kickstart -k user/501/com.apple.siriactionsd` 重启守护进程后生效（PID 19727 → 21737）。
- 安装前后用同一组设备端测试二进制（`/var/jb/tmp/xpcprobe_*`，用 `ldid -Sent.plist` 签不同 entitlement）对照，结果：

| 客户端 entitlement | 连接 | `resolveBookmarkData:completion:`（修复前 → 修复后） |
| --- | --- | --- |
| 无 | 拒绝 4097 / INTERRUPTED | — |
| `com.apple.developer.siri` | 拒绝 4097 / INTERRUPTED | — |
| `com.apple.intents.extension.discovery` | 接受 | 返回 wrapper + 341 字节 scope → `wrapper=nil`、`VCVoiceShortcutsErrorDomain 1011 Access was denied` |
| `com.apple.developer.siri` + `com.apple.intents.extension.discovery` | 接受 | 返回 wrapper + scope → 同样被拒 1011 |
| `com.apple.siri.VoiceShortcuts.xpc` | 接受 | 返回 wrapper + 341 字节 scope → 不变，仍成功 |

- 只带 `com.apple.developer.siri` + `com.apple.intents.extension.discovery` 的客户端就是 hotd0g 描述的侧载攻击者配置，现在会在连接后被 `resolveBookmarkData` 拒绝；持有 `com.apple.siri.VoiceShortcuts.xpc` 的系统客户端不受影响。
- 所有已连接客户端上 `getVoiceShortcuts` 仍返回 4101，这是测试客户端本地声明的 protocol 与真实 `VCVoiceShortcutManagerXPCInterface` 返回类不匹配，修复前后一致，与漏洞无关。
- 尚未在 iOS 15.4.1 设备上验证。

## 构建

```bash
cd siriactionsdfix
env -u PERL5LIB THEOS=/home/safe/theos \
  LD_LIBRARY_PATH="/var/tmp/ldshim:/home/linuxbrew/.linuxbrew/lib" \
  make package FINALPACKAGE=1 ARCHS="arm64 arm64e" \
  SiriactionsdFix_LDFLAGS='-B$(THEOS)/toolchain/linux/iphone/bin -fuse-ld=$(THEOS)/toolchain/linux/iphone/bin/ld.orig'
```

产物为 `packages/page.0x01.siriactionsdfix_0.0.1_iphoneos-arm64.deb`，dylib 安装在 `/var/jb/Library/MobileSubstrate/DynamicLibraries/SiriactionsdFix.dylib`（同名 plist 为 `Filter.Executables`）。
