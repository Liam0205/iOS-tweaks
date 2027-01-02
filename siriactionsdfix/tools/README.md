# siriactionsdfix 验证工具

用来在设备上验证 `SiriactionsdFix` 是否挡住了 hotd0g 的 `resolveBookmarkData:completion:` 入口。设备上抓不到 `os_log`，所以采用行为对照：同一份 `xpcprobe.m` 编译成多个二进制，用设备上的 `ldid` 分别签上不同的 entitlement，观察 XPC 连接和 `resolveBookmarkData:completion:` 是否被放行。

- `xpcprobe.m`：动态创建 `NSXPCConnection` 连接 `com.apple.siri.VoiceShortcuts.xpc`，声明本地协议 `HDVoiceShortcuts`（3 参数 completion），先调 `getVoiceShortcutsWithCompletion:`，再给 `/var/jb/tmp/xpcprobe_target.txt` 创建 bookmark 并调用 `resolveBookmarkData:completion:`，打印返回的 wrapper、URL、scope token 长度和错误。
- `ent_*.plist`：签给测试二进制用的 entitlement：
  - 不签 plist（只用 `ldid -S`）：无 entitlement 对照组。
  - `ent_siri.plist`：只带 `com.apple.developer.siri`。
  - `ent_ied.plist`：只带 `com.apple.intents.extension.discovery`；在 16.3.1 上就能通过连接门禁（热修复前可拿到 scope token）。
  - `ent_siri_ied.plist`：`com.apple.developer.siri` + `com.apple.intents.extension.discovery`，对应 hotd0g 描述的侧载攻击者配置。
  - `ent_xpc.plist`：只带 `com.apple.siri.VoiceShortcuts.xpc`，对应合法系统客户端（Shortcuts、Siri、ShortcutsUI 等）的权限位。

## 构建

以下命令都在仓库根目录执行，先 `export THEOS=/home/safe/theos`。

```bash
env LD_LIBRARY_PATH="/var/tmp/ldshim:/home/linuxbrew/.linuxbrew/lib" \
  $THEOS/toolchain/linux/iphone/bin/clang -target arm64e-apple-ios15.0 \
  -isysroot $THEOS/sdks/iPhoneOS16.5.sdk \
  -B$THEOS/toolchain/linux/iphone/bin \
  -fuse-ld=$THEOS/toolchain/linux/iphone/bin/ld.orig \
  -fobjc-arc -framework Foundation siriactionsdfix/tools/xpcprobe.m -o xpcprobe

cp xpcprobe xpcprobe_base
for n in siri ied siri_ied xpc; do cp xpcprobe xpcprobe_$n; done
```

主机上的 `ldid` 给带 entitlements 的二进制签名会报 `ldid.cpp(852): _assert(): false`，需要在设备上用 `/var/jb/usr/bin/ldid` 签名，参数必须连写（`-Sent.plist`，中间没有空格）：

```bash
scp -P <port> xpcprobe_base xpcprobe_siri xpcprobe_ied xpcprobe_siri_ied xpcprobe_xpc \
  siriactionsdfix/tools/ent_*.plist mobile@localhost:/var/jb/tmp/
ssh -p <port> mobile@localhost 'bash -s' <<'EOF'
cd /var/jb/tmp
/var/jb/usr/bin/ldid -S xpcprobe_base
/var/jb/usr/bin/ldid -Sent_siri.plist xpcprobe_siri
/var/jb/usr/bin/ldid -Sent_ied.plist xpcprobe_ied
/var/jb/usr/bin/ldid -Sent_siri_ied.plist xpcprobe_siri_ied
/var/jb/usr/bin/ldid -Sent_xpc.plist xpcprobe_xpc
EOF
```

## 运行与预期结果

被测设备的 `siriactionsd` 需要处于已加载 tweak 的状态（安装 deb 后 `sudo -n launchctl kickstart -k user/501/com.apple.siriactionsd`）。每个探针分别运行：

| 二进制 | 连接 | 装 tweak 前 | 装 tweak 后 |
| --- | --- | --- | --- |
| `xpcprobe_base` | 拒绝 | `NSCocoaErrorDomain 4097`、`INTERRUPTED` | 同左 |
| `xpcprobe_siri` | 拒绝 | `NSCocoaErrorDomain 4097`、`INTERRUPTED` | 同左 |
| `xpcprobe_ied` | 接受 | `resolveBookmarkData` 返回 wrapper + 341 字节 scope | `wrapper=0x0 bookmark=0 error=VCVoiceShortcutsErrorDomain code=1011`，`NSLocalizedFailureReason = "Access was denied"` |
| `xpcprobe_siri_ied` | 接受 | 返回 wrapper + scope | 同上，被拒 1011 |
| `xpcprobe_xpc` | 接受 | 返回 wrapper + scope | 不变，仍返回 wrapper + scope |

所有能连上的客户端上 `getVoiceShortcuts` 都会报 `NSCocoaErrorDomain 4101`，原因是本地声明的 `HDVoiceShortcuts` 协议没有放行真实协议的返回类，和漏洞无关。

测试完清理 `/var/jb/tmp/xpcprobe*`、`/var/jb/tmp/ent_*.plist` 和 `/var/jb/tmp/xpcprobe_target.txt`。
