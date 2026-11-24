# 支付宝刷脸核身（open-certify）链路

目标：`com.alipay.iphoneclient`（支付宝 12.12.56.6000）。
诊断插件：`alipaydiag`（只读，不改返回值、不改请求）。

## 入口与失败点

北京实名的刷脸走开放平台核身（open-certify），页面是 `render.alipay.com` 上的 H5，
请求由 **App 主进程自己的网络栈**发出（响应缓存在
`Library/Caches/com.alipay.iphoneclient/Cache.db`，不是 WebKit 的 NetworkCache）。

顺序：

1. `GET custweb.alipay.com/certify/open/personal/dispatch/`、`…/entrance?certifyId=…&sign=…`
2. `POST custweb.alipay.com/certify/open/module/query`
   → `{"success":false,"errorCode":"OPEN_CERTIFY_NEED_AUTHORIZE",…,"action_names":["FA_PHOTO","FA"]}`
3. 用户同意协议后 `POST custweb.alipay.com/certify/open/module/auth`
   → `{"success":false,"errorCode":"DEVICE_NOT_SUPPORT",…}`

`DEVICE_NOT_SUPPORT` 的文案来自下载的 i18n 表（`fengdie_custweb_i18n_error_openCertify/zh_CN.json`），
「因兼容性问题，当前手机暂不能使用刷脸功能。请更换手机后重试；或确保当前手机使用手机厂商
原生系统，且不要开启应用分身功能，并只安装厂商官方应用市场下载的支付宝App后重试」。

## auth 请求体（完整字段）

```json
{
  "clientInfo": {
    "clientAppName": "ALIPAY", "clientType": "mobile",
    "clientAppVersion": "12.12.56.6000",
    "noBioAuth": false, "isiOS": true,
    "bioInfo": {
      "zimVer": "3.0.0", "appVersion": "12.12.56.6000",
      "bioMetaInfo": "4.12.0:<ts>,32774,<uid>",
      "appName": "com.alipay.iphoneclient", "deviceType": "ios",
      "osVersion": "iOS 16.3.1", "apdidToken": "<40 字节 base64>",
      "deviceModel": "iPhone15,3"
    },
    "apdidToken": "<同上>", "umidToken": "", "deviceType": "ios"
  },
  "params": { "certifyId": "<id>", "sign": "<RSA 签名>" }
}
```

请求头只有 Nebula 的常规项：`Origin: https://render.alipay.com`、
`X-Biz-Scope: NebulaMD`、`X-Alipay-Client-Session: check`、`X-CDN-Safeguard: afts` 和 UA
（`… AliApp(AP/12.12.56.6000) Nebula WK RVKType(0) AlipayDefined(nt:WIFI,…) …`）。

`clientInfo` 不是 JS 现拼的：页面用 pre-request 机制（`window.__promo_pre_request__`）
提前算好，`bioInfo` 就是 `-[ZimJSApiHandler getMetaInfo]` 返回的 `actionResult`
原样透传；`noBioAuth` 取决于 UA 里有没有 `nobioauth`。

## 已确认的排除项

- 请求体与请求头里没有明文的越狱 / root / 调试标记。UA 也不是通道：`RVKType(%d)` 的值
  取自 Nebula `expandParams` 的 `kPSDSessionPSDType`（会话参数），`AlipayDefined(nt:…,ws:…)`
  只有网络类型与窗口宽高/缩放。
- 空 `umidToken` 不是环境异常：`-[AccountAuthFrameworkServiceImp getUmidToken]` 返回正常
  token，`getMetaInfo` 本来就不含该键。
- 这条链路上零调用的本地入口：SecurityGuard（Manager/RootDetect/SimulatorDetect）、
  `DTCTUInfo setJailbreaked:`、`TeclaDeviceInfoAbilityImpl isJailbroken`、
  `SSAuthServiceImpl isJailbroken`、`RVPBridgeExtension4Jailbroken isJailbroken`。
- ZOLOZ / Toyger 从未启动（`ZolozIdentityManager`、`ZolozBiometricCPServiceImpl`、
  `BioAuthFacade`、`APBToygerFacade` 全部零调用），所以改任何本地刷脸布尔值都影响不到这一步。
- 核身的四条请求（dispatch / entrance / query / auth）都没有 Cookie 头。
- `module/query` 与 `module/auth` 的 `clientInfo` 逐字段相同，前者被正常处理
  （业务错误 `OPEN_CERTIFY_NEED_AUTHORIZE`），后者被拒绝。判定不是这几个字段的纯函数。

## 客户端确实有越狱标记通道，但本次会话没有走

方法表里存在一整族 `isPrisonBreak` / `prisonBreak`：

| 类 | 类型 | 备注 |
|---|---|---|
| `aluDeviceInfoManager` | BOOL | 同时提供 `apdidToken`、`apdidTokenByMode:`、`setApdidTokenCookie:`、`umid`、`utdid`、`tid` |
| `MOBILEAPPGwCommonReq`（MTOP 网关公共请求） | NSNumber | 同族还有 `apdId`、`utdid`、`tid`、`ttid`、`umidToken`、`IMEI`/`IMSI`、`userAgent`、`mobileBrand`/`mobileModel` |
| `ANXRuntimeConfig` | NSNumber | 另有 `isTrojan` |
| `aluSDK`、`AUGUnifyLoginReq`、`ANXBusVerifyServiceModel`、`AntUserDefaultDelegate`、`MOBILEAPPCOMMONClientUpgradeReq`、`UnifyRegisterAllReqPb` | 混合 | 登录/风控/升级通道 |

`isPrisonBreak` / `prisonBreak` 也作为字符串存在于主二进制，说明是会被序列化的字段名。
但在「已登录、直接走核身」的会话里，上述 getter/setter 全部零调用；`NSURLSession` 可见的
出站流量里只有一条 `mobilegw.alipay.com/mgw.htm`，body 中没有任何设备字段标记。
`setApdidTokenCookie:` 被调 7 次（同一个 APDID token），但那四条核身请求上没有 Cookie。

覆盖面限制：支付宝原生 RPC 大部分不经过 `NSURLSession`，对原生传输层的结论仍然开口。
后续已在原生侧找到实际通道：APDID 静态信息上报带明文 `IE2` 越狱码（见下文「APDID 静态上报」）。

## 越狱标记有两条独立实现（2026-11-24 静态分析）

之前把 `isPrisonBreak` 当成一个开关是错的。静态追下来至少有两条互不相干的链路：

### MA / AuthBaseEnvironment（弱检查）

`-[AuthBaseEnvironment getEnvironment]`（0x100539a08）里的值来自
`[_APSecurityUtilImpl shared]` 的第 `+0x20` 个函数指针。`_APSecurityUtilImpl` 不是普通
单例：`+shared`（0x10192b130）`malloc(0x98)` 出一张 19 项函数指针表，其余槽位分别做
进程信息、`dladdr`、类方法解析、方法实现解析等。

`+0x20`（0x10192b504）的越狱判定只有三条：

1. `fopen("/bin/ssh", "r")` 成功；
2. 环境变量里有字符串含 `MobileSubstrate`；
3. `dyld_image_count` / `dyld_get_image_name` 枚举出的镜像名里含 `Substrate`。

rootless 越狱（ElleKit）三条都不命中，这条链会报 `"false"`。结果缓存在静态 bool 里，
再以 `"true"`/`"false"` 写进环境字典。

### ALU 登录 / 聚安全（服务端能看到的那条）

`aluSDK isPrisonBreak`（0x1026adec8）→ `aluDeviceInfoManager isPrisonBreak`
（0x102728ca0）→ `TBSecretMgr isRoot`（0x108f64ecc）→
`SecurityGuardManager.getInstance.getRootDetectComp.isRoot`。

`setIsPrisonBreak:` 全二进制有 10 个调用点，全在 ALU 的登录/注册/推荐请求构造里：
`GenerateUnifyLoginReqPb`、`startLoginRouterRpc:accessCode:skipOverseaMobile:completion:`、
`makeCdpReqInfo:`、`createRegisterReq`、`startRecommend:`、`sendLoginRecommendRpc:…`、
`UnifyRegisterAllReqPb writeToCodedOutputStream:` / `serializedSize`、`clearRuntimeConfig`、
`reqContextWithScreenWidth:screenHigh:`。也就是说越狱状态跟着 ALU 的 protobuf 登录请求
上传，登录链路本次会话没有走，所以出站流量里看不到。

**但这个值是恒定的 0**：`-0x108542284 SecurityGuardRootDetect isRoot` 和
`-0x10853b1ac SecurityGuardSimulatorDetect isSimulator`（以及
`SecurityGuardOpenSimulatorDetect` 的同名方法）都是混淆外壳包着的桩。把外壳按地址逐条
算开（`adr x28,#4` + 字面量 `-389` + 存入的 `252` 三轮运算）后得到的跳转目标是函数内的
`mov w0,#0; ldp; add; ret`，没有读任何文件、镜像或全局变量。因此
`TBSecretMgr.isRoot` 恒为 0，ALU 请求里的 `isPrisonBreak` 在这版里永远是 false，
rootless 或非 rootless 设备都一样。

同一族里没有 `SecurityGuardOpenRootDetect`，只有 `SecurityGuardRootDetect`；聚安全在这一版
把根/模拟器检测收进了 SecurityBody 的原生数据（字符串里能看到
`ISecurityGuardSecurityBody`、`SecurityGuardSecurityBody`、`SecurityBodyPlugin`），
ObjC 这几个组件只作为兼容桩保留。


## MA hook 检测栈

- `pollingCheckHook`（0x10192e84c）：`parseConfig` → `[self checkPollingHookEnable:jbFileCount]`
  → 若开启，用 `CACurrentMediaTime` 夹住 `startHookDetect:`；耗时超过 `fuseInterval`
  就把真实 `fuseCost` 放进 `hookDetectionFusedLog` 上传（`MobileAspectServerLogger`），
  否则传 0。
- `checkPollingHookEnable:`（0x10192e924）的条件：`enable` 为真；或者 `jbFileCount != 0`
  且 `enableByRisk` 为真。再要求 `pollingInterval > fuseInterval`。`jbFileCount` 是下面
  那份越狱文件清单的命中数，命中一个就能在开关关闭时打开轮询。
- `startHookDetect:`（0x10192f9bc）要检查的方法清单来自服务器下发的
  `APBlackBoxMAConfig.maSecurityModel.hookedDetectionDict` 和 `systemHookedDetectionDict`，
  合并后交给 `introspectWithDict:`。判定方式是解析 IMP 的符号名，看是否以 base64 解出的
  `SwizzlingMethod_` / `MsgForward_` 开头；命中置 `haveHookTarget`，名字含 `Frida` 置
  `haveFrida`，最后组装 `method/class/hookType/bundleID/metricID/secMetricID` 字典，
  事件名默认 `hookDetectionLog`。
- 另外两个调 `startHookDetect:` 的入口：`MobileAspectUtil microPageHookDetect:`、
  混淆类 `soPbVFPGKFZVjtAT OhOXPBtZvSHnNXuD`（与 `/private/jailbreak.txt` 那条链相关）。
- `uploadHookMonitorLogWithPoint:andCode:andMsg:`（0x1019307f0）只在
  `enableHMonitor == 1` 时发，构造 `MonitorDimension`（D1 = point 字符串），监控点号 `1463`。
- 越狱文件清单（`_APSecurityUtilImpl +0x28`，0x10192b634，`NSFileManager fileExistsAtPath:`）：
  `/bin/ssh`、`/usr/sbin/frida-server`、`/bootstrap/inject_criticald`、
  `/Applications/Cydia.app`、`/var/binpack/loaderd_hook`、`/.installed_unc0ver`、
  `/.installed_yaluX`、`/var/lib/cydia`、`/usr/lib/libsubstitute.dylib`、
  `/.Fugu_installed`、`/etc/rc.d/substitute`。


## 唯一具备设备唯一性的字段是 apdidToken

40 字节：前 32 字节像摘要，其后 4 字节 `a2 01 00 00` + `00 00`。它由
`+[AccountAuthUtils getApdidToken]` 经 `aluSDK getAPDIDTokenSync`、
`aluDeviceInfoManager.apdidToken`、`+[ASSSecureSdk getTokenResult]` 取得，
对应 `-[ASSSecurityManager getTokenResult]` 响应里的 `vkeyidToken`。

### APDID 静态上报里有明文越狱码 IE2

`ASSSecurityManager getApdidToken:`（0x1016e4288）用 `ASSStaticInfoCollector` 收集
环境、设备、应用、自定义、动态、增量六组静态信息，`getCurrentStaticInfoHash`
（0x1016e8298）把整个字典排序后取 SHA1 作为静态哈希。`generateEnvironmentInfo`
（0x1016e8ab8）把 `checkJB` 的返回值写进键 `IE2`；`updateDynamicInfo` 写
`IE18 = getRootEnhance`、`IE21 = getDeviceRiskLabel`；`updateIncrementInfo` 写
`IA5 = checkProfile`、`IC6 = checkOtherToken`。所以静态哈希里包含越狱判定结果。

哈希与缓存相同、本地 token 非空且环境模式未变时，客户端直接返回缓存 token；否则走
`ASSNetworkCoordinator updateStaticInfo:withArgs:withModel:`（0x1016c77a4）→
`generateStaticRequest:withArgs:withModel:`（0x1016c78a0）构造
`ReportRequestPB` / `BizDataPB` / `DeviceDataPB`。`DeviceDataPB` 对 `IE2` 单独取值，
`intValue` 后显式 `setIE2:`（0x1016c7d14）。请求由
`ASSRPCUpdater sendStaticRequest:`（0x1016ee504）交给
`TSCENTERReportPBService4IosV7 -reportData:`，先
`DTRpcContext setRpcUsingRegionConf:@"CNT"`。这条链路走支付宝自己的 DT RPC，
**不经过 `NSURLSession`**，所以 0.0.8 的出站摘要看不到它。

触发路径：`getApdidToken:` 由 `ASSSecurityManager initializeSecuritySDKTask:` 调用，
后者被 `init:parameters:callback:`、`init:utdid:tid:callback:`、
`initToken:appKeyClient:callback:`、`firstLaunchOperationTask` 以尾跳转（`b`）调用。
SDK 初始化来自 ALU：`aluDeviceInfoManager sharedInstance` 的 `dispatch_once` 块在
`alloc_init` 后尾调 `initSecureSDKAndModel` → `doSecureSDKAndModel` →
`doInitSecureSDK` → `[ASSSecureSdk initToken:parameters:callback:]`；登录时
`ALUTrustLoginManager doLoginWith:password:...` 会再调一次 `doInitSecureSDK:`。
所以第一次取 APDID 时，`checkJB` 已经执行过。

第二条 TSCenter 通道：`tscenterdataBehaviorReportPbService upload:`（0x1016dbcf4）
把入参 JSON 解析成字典后调 `ASSSecurityManager getAllStaticRisk:`（0x1016e65cc，
同一份静态信息，含 IE2），再用 `alipay.security.edge.behavior.report.pb` 的 DT RPC
发出，与 APDID 申请相互独立。

`checkJB`（0x1016e96ec）经 `AliSecXSafeUtils sharedUtils` 的 C++ 函数表第 0 槽
（0x1016a62fc）求状态码：

- 模拟器 / x86_64 直接返回 0；
- `fopen(path,"r")` 命中 `/Applications/Cydia.app`、`/bin/bash`、`/usr/sbin/sshd`、
  `/etc/apt` 任一 → 置 2；
- `environ` 里任一字符串含 `MobileSubstrate` / `mobilesubstrate` → 置 4；
- 向 `Documents/asdtemp` 写入 `com.alipay`，再
  `mmap(NULL, 10, PROT_WRITE|PROT_EXEC, MAP_SHARED, fd, 0)` 成功 → 置 8，
  随后 `munmap` 并删除文件；
- 返回组合码；码落在 1..15 时还会 `reportJBError:` 拼 `@"%@%d,%@,%@"` 上报。

`getRootEnhance`（0x1016e90f0，开关 `edge_dyn_sec_root_enhance` 默认开）另有一套
C 层 `access()` 清单，字符串在 `__const` 里加密、启动时解到 `__bss`：
`/Applications/Cydia.app`、`/bin/bash`、`/usr/sbin/sshd`、`/etc/apt`、
`/Applications/Sileo.app`、`/usr/lib/libsubstrate.dylib`、`/usr/lib/TweakInject`、
`/usr/lib/TweakInject.dylib`、`/Library/TweakInject`、
`/Library/MobileSubstrate/DynamicLibraries`、
`/Library/MobileSubstrate/MobileSubstrate.dylib`。结果写 `IE18`（`"0"`/`"1"`）。

`APSecRDS getPortalData` / `getPortalDataPB` 也调用 `checkJB`，把状态码与传感器数据、
Wi-Fi BSSID/SSID 一起组进 RDS 请求，是第二条上报通道。

结论：`apdidToken` 不是一个干净的不透明 ID。它绑定一份包含 `IE2` 的静态哈希，
码一变就触发新的 APDID 申请；TSCenter 在申请请求里收到明文 `IE2`。在 rootless 设备上，
Cydia、sshd、`/etc/apt`、Sileo、Substrate、TweakInject 这些路径都不在，environ 里通常
也没有 `MobileSubstrate`；`/bin/bash` 要看系统卷是否自带（越狱的 bash 在
`/var/jb/usr/bin/bash`，不会被绝对路径命中）。因此可能命中的是 `/bin/bash`（码 2）和
可执行 mmap（码 8），取决于系统卷内容和越狱本体是否放开“可写文件映射为可执行”，
需要运行时才能确认。

`bioMetaInfo` 的第二个字段 `32774`（0x8006）已查明：它由
`+[APBAuthEngine getBioMetaInfo]`（0x103dc1db8）拼出 `@"%@:%llu,%i"`，三个值依次是
`bioAuthEngineVersion`（4.12.0）、引擎启动时间戳（毫秒）和一个 32 位能力位掩码；
掩码基础含 0x2，`needLanguageCode` 另或进去，Toyger metaInfo 含 `LocalTemp` 时或 0x400，
该路径再恒或 0x8000，实测 `0x8006` 就是这么来的。之后按
`APBDeviceInfo.getInstance.uid` 与 `grayModelPathName` 追加 `,uid` 和灰度模型路径。
整条链只读引擎版本、算法列表与设备 uid，**不含越狱、调试或完整性标记**。
入口链路：`+[AccountAuthUtils getBioMetaInfo]` → `VIEngine bioDataWithParams:` →
`VIModuleManager getPrerequisitesByParams:` →
`+[VIFaceModule prerequisitesWithPrerequisites:params:]` → 按 `useNewBioMetaInfo` 走
`ZolozIdentityManager getCachedMetaInfo` 或 `BioAuthFacade getBioMetaInfo` →
`+[APBAuthEngine getBioMetaInfo]`。

### 另外三个越狱取值点

- `AIXHardwareRootFeature`（端上风控特征）：类方法 `isJailbreak` 检查
  `/private/var/lib/apt/` 与 `/Applications/Cydia.app`，特征名 `mf_hardware_isroot`；
  被 `AIXHardwareRootFeature` / `AIXHardwareStatusFeature` 的 `rawDataOutput:` 和
  ZOLOZ 的 `VISZClientDataManager fillData` 消费，后者把 `"root" = "1"/"0"` 写进
  `VISimModule` 的 envData。AIX 特征按服务端下发的场景注册，采样上传是否包含它无法静态证明。
- `APSecRDS checkJB`：RDS 页面数据（zip + 加密 + 签名）里含 checkJB 结果，由
  `onPageEndWithView:user:` → `onPageEndZipDataWithView:user:` →
  `encryptAndZipAndSignRds` 生成，交给 H5 页面；页面是否把它带进请求由页面脚本决定。
- `AliSecXDeviceInfo isJailBreak`：只转发到 `internal_DeviceInfo isJailBreak`，
  后者只被 `AliSecXSafeUtils descriptor` 调用，全二进制没有别的消费者，等于死代码。

MA 的 `MADetectJailbroken` / `MADetectJailbrokenV2` 分别指向 `_APSecurityUtilImpl`
函数表的 `+0x20` / `+0x28`，就是上文那两条弱检查，没有新逻辑，也没有 ObjC 调用点。

在 rootless 设备上，这几处文件表都是经典路径（`/Applications/Cydia.app`、
`/private/var/lib/apt/`、`/usr/lib/*substrate*` 等），不含 `/var/jb` 前缀，通常都不命中。

与网商银行的差别：支付宝没有 `ma_jbcheck_use_new`、`kerXbsLCpwutSJRB`、
`_MASecurityUtilImpl` 这一套路径 + unlink 检查；两家同属 SecurityGuard + ZOLOZ 体系，
但集成方式不同。

## 现状

2026-11-24：诊断插件已卸载，设备上的日志与安装包已删除；结论停在「服务端判定、certify 请求本会话未上报明文标记、判定不是 clientInfo 的纯函数」。12.12.56 里生物识别、生物支付、实名认证、安全中心等备选入口都唤不起人脸认证，入口已收敛到 open-certify 这一条链路。

补正：客户端并非没有上报通道。APDID 的静态信息上报（`TSCENTERReportPBService4IosV7
reportData:`，DT RPC）明文携带越狱判定码 `IE2`，并且 `apdidToken` 的静态哈希包含它；
只是 certify 的 POST 和 `NSURLSession` 都不经过这条链路，所以运行时摘要里看不到。

同日的静态分析把越狱标记的来源追清楚了（见上文两节）：MA 那条是弱检查，ALU 那条的
聚安全 `SecurityGuardRootDetect` 是恒返回 0 的桩。也就是说两条客户端越狱标记都报 false，
服务端若知道设备越狱，证据只能来自别处——APDID token、SecurityBody 的原生数据，或者
服务端已有的设备画像。

APDID 的生成链路已完整打通：`+[AccountAuthUtils getApdidToken]`（0x1025b7624，
类方法挂在元类上）→ `[aluSDK getAPDIDTokenSync]` → `aluDeviceInfoManager.apdidToken`
→ `+[ASSSecureSdk getTokenResult]`（0x1016dada0）→
`-[ASSSecurityManager getTokenResult]` → `getApdidToken:` →
`ASSStaticInfoCollector` → `ASSNetworkCoordinator` → `ASSRPCUpdater sendStaticRequest:`
→ `TSCENTERReportPBService4IosV7 reportData:`。另有
`tscenterdataBehaviorReportPbService upload:` 用 `alipay.security.edge.behavior.report.pb`
上报同一份静态信息。`ASSSecureSdk` 的 `getTokenResult` 等类方法挂在元类上，
`cls_methods.py` 能读到；再往下是 DT RPC 框架和 RPC stub，没有更多 ObjC 层可读逻辑。
`bioMetaInfo` 里 `32774` 的来源也已查明（见上）。

`__LINKEDIT` 里还有一条死路，记下来避免重走：文件 0x16dc5a60 一带有 `jailbreak_time`、
`jb_port`、`emulator`、`vpn_state`、`innerstatus`、`risk_result_*`、`apply_patch_json`、
`create_context` 这类像风险字段的名字，位置落在 `LC_DYLD_INFO_ONLY` 声明的导出表范围内。
按 dyld 导出表格式完整走一遍（1672 个导出、2515 个节点，只占前 73KB）不触达这些名字；
`LC_SYMTAB` 的 7234 条名字、代码里的 `adrp+add`/`adrp+ldr`、32/64 位指针值也都没有指向它们。
它是链接器留在 `__LINKEDIT` 里的无引用字符串池，dyld 和 App 代码都不读，不是上报通道。

静态分析工具在仓库外（`/var/tmp/alipay/`，未进 git）：`dis.py` 做带注释反汇编并还原
ObjC 选择器 / CFString / 类名，`find_calls.py` 按选择器找全部调用点并映射到方法，
`dumpdata.py` 读指针表与字符串，`imps.txt` 是全量实例方法地址表。Ghidra 12.2
在这个二进制上全量分析会 900 秒超时，ObjC 消息分析跑不完，查方法调用者要靠上面两个脚本。
注意 `find_calls.py` 原先有两个盲区，现都已处理：属主映射只覆盖实例方法，真实属主是类方法时
会报到前一个实例方法（仍未改，归属名只作提示）；调用点扫描原来只统计 `bl`，漏掉尾调用 `b`
到跳板（`initializeSecuritySDKTask:`、`initSecureSDKAndModel` 都因此一度被误判成 0 调用点），
已补上尾调用统计并复查。关键结论仍要用 `dis.py` 确认。

## 详见

- `alipaydiag/analysis.md`：逐轮实验（假设 / 验证 / 观察 / 推论），第 9–11 节是这一轮静态分析
- `llmdoc/memory/doc-gaps.md`：服务端判定依据未定位这一条
