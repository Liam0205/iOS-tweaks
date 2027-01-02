# SiriactionsdFix 更新日志

## 0.0.1

- 首个版本。修复 hotd0g 沙盒逃逸在 siriactionsd 一侧的缺失访问检查，在 iPhone 14 Pro Max / iOS 16.3.1 验证可用。
- 注入条件是可执行文件名 `siriactionsd`，不清空、不停用服务，快捷指令与自动化保持可用。
- 钩住 `-[VCVoiceShortcutManagerAccessWrapper resolveBookmarkData:completion:]`：取连接对应的 `VCAccessSpecifier`，有 `allowFileBookmarksAccess` 时用系统自己的检查，老系统没有这个方法时退回 `allowUnrestrictedAccess`（`com.apple.siri.VoiceShortcuts.xpc` 权限位），不满足就调用 `completion(nil, nil, error)` 返回 `VCVoiceShortcutsErrorDomain 1011 Access was denied`，不进入原实现。
