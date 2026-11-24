# AlipayDiag 实验记录

目标：`com.alipay.iphoneclient`（支付宝 12.12.56.6000）。
设备：iPhone 14 Pro Max（iPhone15,3）/ iOS 16.3.1 / rootless Dopamine + ElleKit。

原始症状：支付宝大部分功能正常，但进入北京实名的刷脸核身入口后，页面提示
「因兼容性问题，当前手机暂不能使用刷脸功能」。

本目录是**只读诊断插件**，不改任何返回值、不拦截请求，只把关键调用和请求内容写进
App 容器的 `Documents/alipaydiag.log`。

## 0. 静态：检测栈身份

主二进制里的相关组件（全部静态链入，无独立 framework 镜像）：

| 组件 | 关键方法 | 备注 |
|------|----------|------|
| SecurityGuardManager / RootDetect / SimulatorDetect | `getRootDetectComp`、`isRoot`、`isSimulator` | 与网商银行同族的 SecurityGuard |
| DTCTUInfo | `setJailbreaked:`、`isJailbreaked` | UT 设备信息里的越狱标记 |
| TBSDKSecurity | `getMiddleTierWua:`、`getAvmpWua:`、`factorSign:…` | x-sign / WUA |
| ZolozIdentityManager / ZolozBiometricCPServiceImpl | `verifyWith:extParams:onCompletion:`、`getBioMetaInfo` | ZOLOZ 刷脸 |
| BioAuthFacade、APBToygerFacade | `authWithRequest:withCallback:`、`initWithRequest:` | Toyger 刷脸 UI |
| AlipayVIAdapter、TeclaZimIdentityAbilityImpl、ZimJSApiHandler | `getBioInfo`、`getMetaInfo` | H5 核身链路的信息出口 |
| APSecurityUtilityServiceImpl、SSAuthServiceImpl、TeclaDeviceInfoAbilityImpl、RVPBridgeExtension4Jailbroken | `MADetectJailbroken`、`isJailbroken`、`isSystemRoot:…` | App 自带的越狱判定入口 |

与网商银行（`mybankbypass`）的共同点：同为 SecurityGuard + ZOLOZ 体系。
不同点：支付宝这边没有网商银行 4.7.48 起那套「路径 + unlink」检查
（`ma_jbcheck_use_new` / `kerXbsLCpwutSJRB` / `_MASecurityUtilImpl` 在支付宝里不存在）。

## 1. 0.0.1：复现时本地组件在做什么

- **假设**：刷脸失败是本地某个检测布尔（SecurityGuard 越狱/模拟器、DTCTUInfo、ZOLOZ）取值异常导致的。
- **验证**：装 0.0.1（只 hook 上述组件的入口并记日志），重启 App，重走刷脸入口。
- **观察**：日志里只有 `%ctor` 打的 class 地址，**没有任何一次方法调用命中**。
  同一时段，App 容器 `Library/Caches/com.alipay.iphoneclient/Cache.db` 新增两条记录：
  `POST custweb.alipay.com/certify/open/module/query` 返回
  `{"success":false,"errorCode":"OPEN_CERTIFY_NEED_AUTHORIZE",…,"action_names":["FA_PHOTO","FA"]}`；
  随后 `POST …/module/auth` 返回 `{"success":false,"errorCode":"DEVICE_NOT_SUPPORT",…}`。
- **推论**：失败来自服务端对 `module/auth` 的响应，不是本地组件给出的结论。ZOLOZ 从未启动，
  改任何一个本地布尔都不可能影响这条链路。
- **副作用记录**：0.0.1 首版还 hook 了 `TBSDKSecurity` 的 `getMiddleTierWua:` / `factorSign:…`，
  导致启动阶段 SIGABRT（故障线程在 `mtop.common.getTimestamp` 队列）。移除这两组 hook
  后启动稳定。这是自己造成的崩溃，不是目标检测。

## 2. 静态：页面脚本里的请求构造

从设备 WebKit NetworkCache 里取出 open-certify 页面的 pre-request 脚本（21881 字节，
内联在 HTML 里）和页面主 bundle（572660 字节）。关键代码（去混淆后）：

```js
function R() {                       // ClientInfo
  return new Promise(function (t) {
    f("zimIdentity", { action: "getBioInfo" }).then(function (n) {
      var e = n.actionResult || {};
      e.appVersion ? t({
        clientAppName: "ALIPAY", clientType: "mobile",
        clientAppVersion: e.appVersion, noBioAuth: B() || false,
        isiOS: e.deviceType === "ios" || false,
        bioInfo: e,                       // 整个 actionResult 原样带走
        apdidToken: e.apdidToken || "", umidToken: e.umidToken || "",
        deviceType: e.deviceType
      }) : t({});
    });
  });
}
// auth：POST /certify/open/module/auth，body = {clientInfo, params:{certifyId, sign}}
```

`ClientInfo` 由容器的 pre-request 机制（`window.__promo_pre_request__`）提前算好；
`noBioAuth` 直接看 UA 里有没有 `nobioauth`。

## 3. Frida 抓包尝试（失败，记录避免重蹈）

- **假设**：请求由 WebKit 网络进程发出，可以在那里抓请求体。
- **验证**：附着 `com.apple.WebKit.Networking`，hook `NSURLSession` 的发请求方法。
- **观察**：该 XPC 进程按需拉起、空闲即退出，轮询 attach 连续得到
  `the connection is closed`；改用 spawn gating 后，`Spawn` 对象没有 `name` 属性，
  脚本在放行环节抛异常，所有新进程都没被 resume，**表现为页面一直转圈**。
- **推论**：这条路既不稳定又会改变设备状态（暂停进程），放弃。改在 App 进程内 hook。
  教训：观测手段不能改变被测对象的状态；spawn gating 属于高风险工具，没有可靠放行
  逻辑不要开。

## 4. 0.0.3：在 App 进程内抓请求体

- **假设**：如果请求由 App 主进程发出，`NSURLSession` hook 就能拿到完整 body。
- **验证**：hook `-[NSURLSession dataTaskWithRequest:]` 等入口，按 URL 关键字过滤。
- **观察**：命中。`module/query` 与 `module/auth` 都带完整 JSON body，请求头里有
  `X-Biz-Scope: NebulaMD`、`X-Alipay-Client-Session: check` 和 Nebula 的 UA。
  body 原文（token 已截断）：

```json
{
  "clientInfo": {
    "clientAppName": "ALIPAY", "clientType": "mobile",
    "clientAppVersion": "12.12.56.6000", "noBioAuth": false, "isiOS": true,
    "bioInfo": {
      "zimVer": "3.0.0", "appVersion": "12.12.56.6000",
      "bioMetaInfo": "4.12.0:1628342034496,32774,<uid>",
      "appName": "com.alipay.iphoneclient", "deviceType": "ios",
      "osVersion": "iOS 16.3.1", "apdidToken": "JLI/VU4a…AAA==",
      "deviceModel": "iPhone15,3"
    },
    "apdidToken": "JLI/VU4a…AAA==", "umidToken": "", "deviceType": "ios"
  },
  "params": { "certifyId": "<id>", "sign": "<sign>" }
}
```

- **推论**：客户端交给服务端的设备信息就这些——一个设备级 token（`apdidToken`，
  40 字节，前 32 字节像摘要）、机型、系统版本、App 版本、ZOLOZ 元信息、UA。
  **没有明文的越狱/root 标记**。请求落在 `com.alipay.iphoneclient/Cache.db`，
  说明是 App 主进程自己的网络栈发的，不是 WebKit 网络进程。

## 5. 0.0.4：本地越狱判定入口是否被调用

- **假设**：客户端会在这条链路上做本地越狱判定，并把结果编码进上面那些字段。
- **验证**：hook `ZimJSApiHandler getMetaInfo`、`TeclaDeviceInfoAbilityImpl isJailbroken`、
  `SSAuthServiceImpl isJailbroken`、`RVPBridgeExtension4Jailbroken isJailbroken`、
  `DTCTUInfo setJailbreaked:`；同时对每个请求体做 `jailbreak` / `isroot` 关键字扫描。
- **观察**：`ZimJSApi.getMetaInfo` 命中，返回值与请求体里的 `bioInfo` 逐字段一致；
  其余越狱判定入口**零调用**；关键字扫描零命中。
- **推论**：至少在这条链路上，客户端不查询本机越狱状态，也不上报明文标记。
  `bioInfo` 就是 `getMetaInfo` 的全部输出，没有隐藏字段。

## 6. 0.0.5：UMID 假设

- **假设**：请求里 `umidToken` 为空，可能是越狱环境导致 UMID 生成失败，服务端据此拒绝。
- **验证**：hook `AccountAuthFrameworkServiceImp getUmidToken` / `getApdidToken`、
  `NativeUmidTokenProvider getUmidToken`。
- **观察**：`getUmidToken` 返回了正常长度的 token（`AwUHAfKezFKAMgpCsBvesMcJNgDvQetq`）；
  但 `getMetaInfo` 的返回里根本没有 `umidToken` 键，页面按 `e.umidToken || ""` 补空。
- **推论**：空 UMID 是这个接口的固定构造，不是环境异常。假设排除。

## 7. 0.0.6 / 0.0.7：越狱标记的取值与落点

第 6 节的结论被推翻了一半：certify 的 POST 确实不带越狱标记，但**客户端另有通道**。
静态方法表里可以看到：

| 类 | 相关方法 |
|---|---|
| `aluDeviceInfoManager` | `isPrisonBreak`、`setIsPrisonBreak:`、`apdidToken`、`apdidTokenByMode:`、`setApdidTokenCookie:`、`umid`、`utdid`、`tid`、`imei`/`imsi`、`idfa` |
| `MOBILEAPPGwCommonReq`（MTOP 网关公共请求） | `apdId`、`utdid`、`tid`、`ttid`、`umidToken`、`IMEI`/`IMSI`、`userAgent`、`mobileBrand`/`mobileModel`、`isPrisonBreak` |
| `ANXRuntimeConfig` | `isPrisonBreak`、`isTrojan` |
| `ANXBusVerifyServiceModel`、`aluSDK`、`AUGUnifyLoginReq`、`AntUserDefaultDelegate`、`MOBILEAPPCOMMONClientUpgradeReq`、`UnifyRegisterAllReqPb` | 各自的 `isPrisonBreak` / `prisonBreak` |

`isPrisonBreak` / `prisonBreak` 也作为字符串出现在主二进制里，说明它是会被序列化的字段名，
不是纯内部状态。也就是说：设备是否越狱，客户端会算，并且会随 MTOP 网关请求上传；
certify 的 POST 只是没带它，服务端仍然可以在同一账号、同一 UDID/APDID 的画像里读到。

另外，`setApdidTokenCookie:` 说明 APDID 也会以 Cookie 形式写入 cookie 存储。0.0.6 时的
猜测是它会随着 `fetch(credentials:"include")` 一起发出；0.0.8 实测否定了这条：见第 8 节。

- **假设**：`aluDeviceInfoManager isPrisonBreak` 在本机返回 YES，并经
  `MOBILEAPPGwCommonReq setIsPrisonBreak:` 进入发往服务端的请求；certify 那一步只是
  没重复携带，服务端早已从别的请求里知道这台设备越狱。
- **验证**：0.0.6 先按类型编码校验再挂钩（`c@:`/`B@:` 才挂 getter，`v@:c`/`v@:B` 才挂
  setter，其余只打印编码不挂），记录 `aluDeviceInfoManager`、`MOBILEAPPGwCommonReq`、
  `ANXRuntimeConfig` 等类的取值与赋值时机，并记录 `setApdidTokenCookie:` 的参数。
- **观察（0.0.6，只看类型编码）**：实际编码带偏移，不是字面的 `B@:`：
  `aluDeviceInfoManager isPrisonBreak` = `B16@0:8`（BOOL），`setIsPrisonBreak:` = `v20@0:8B16`；
  `MOBILEAPPGwCommonReq isPrisonBreak` = `@16@0:8`（**NSNumber 对象**），`setIsPrisonBreak:` = `v24@0:8@16`；
  `ANXRuntimeConfig isPrisonBreak`/`isTrojan` 同样是 `@`；`aluSDK`、`AntUserDefaultDelegate`
  的是 `B`；`ANXBusVerifyServiceModel`、`AUGUnifyLoginReq` 的是 `@`。
  0.0.6 的比较写成了字面量，全部没挂上，只有编码打印——这一轮等于没测到值。
- **0.0.7**：改用 `method_copyReturnType` / `method_copyArgumentType` 判断，`B`/`c` 与 `@`
  两种形态分别挂钩，重新测取值与时机。
- **观察（0.0.7）**：`setApdidTokenCookie:` 命中 9 次，参数始终是同一个 APDID token
  （`JLI/VU4a…AAA==`），说明 APDID 会以 Cookie 形式随请求发出。但
  `aluDeviceInfoManager.isPrisonBreak` / `setIsPrisonBreak:`、
  `MOBILEAPPGwCommonReq.isPrisonBreak` / `setIsPrisonBreak:`、`ANXRuntimeConfig` 的
  `isPrisonBreak`/`isTrojan`，以及 `ANXBusVerifyServiceModel`、`aluSDK`、`AUGUnifyLoginReq`、
  `AntUserDefaultDelegate` 的 `isPrisonBreak`，**全部零调用**。
- **推论**：在「已登录、直接走核身」这段稳态里，客户端没有读取或写入 `isPrisonBreak`。
  携带该字段的类集中在登录与风控通道（`aluSDK loginAsync:`、`AUGUnifyLoginReq`、
  `ANXRuntimeConfig`），这些路径本次没有走。MTOP 网关请求模型上的 getter 零调用还不足以
  证明字段没被发送（protobuf 序列化可能直接读成员），但 setter 也没被调用，说明本次会话
  里这个字段根本没有被赋值。
- **另一个关键观察**：`module/query` 与 `module/auth` 的请求体里 `clientInfo` **逐字段相同**
  （同一个 apdidToken、同一份 bioInfo）。query 被服务端正常处理（返回业务错误
  `OPEN_CERTIFY_NEED_AUTHORIZE`），auth 才返回 `DEVICE_NOT_SUPPORT`。所以这个判定不是
  这几个客户端字段的纯函数，order 状态或账号/设备的历史状态参与了判断。

## 8. 0.0.8：出站摘要（mtop / cookie）

- **假设**：本次会话里，客户端会从 MTOP/openapi 等通道把设备字段（含 `isPrisonBreak`）
  发给服务端；certify 请求也可能带 APDID Cookie。
- **验证**：在 `NSURLSession` 入口记录发往 `mobilegw`/`mgw`/`openapi`/`mdap`/`anx` 的
  请求摘要（命中哪些字段名、`isPrisonBreak` 后面的值），以及 `custweb`/`certify` 请求的
  头和体。摘要模式下：query 一律 redacted；头里的 `Cookie`、含 `token`/`session`/`sign`/
  `auth` 的键一律 redacted；不记 body 原文之外的任何内容；每个进程最多 80 条。
- **观察**：
  - 整个会话经 `NSURLSession` 的 MTOP 请求只有一条：`POST https://mobilegw.alipay.com/mgw.htm`，
    body 里没有任何设备字段标记（`keys=[]`）。
  - 四条 `custweb` 请求（dispatch / entrance / query / auth）**都没有 Cookie 头**。
    `setApdidTokenCookie:` 被调 7 次（同一个 token），但没有出现在这几条请求上。
  - `module/query` 与 `module/auth` 的 `clientInfo` 仍然逐字段相同。
- **推论**：至少对 `NSURLSession` 可见的流量，这次会话里客户端没有发送明文越狱标记，
  也没有把 APDID 放进核身请求的 Cookie。覆盖面限制：支付宝原生 RPC 大部分不走
  `NSURLSession`，这条结论对原生传输层仍然开口。
- **下一步**：换一个刷脸入口做对照——若别处原生刷脸能用，说明设备的刷脸能力没问题，
  失败是 open-certify 这条服务端策略；若同样报不支持，才指向设备/账号级。
- **对照结果（2026-11-24）**：12.12.56 里备选入口都不存在——「设置 → 账号与安全 → 生物识别」、
  「设置 → 支付设置 → 生物支付」、「头像 → 实名认证」、「安全中心」都唤不起人脸认证。
  刷脸入口已经收敛到 open-certify 这一条 H5 链路，因此「换商户/换入口」的对照做不了。
  剩余能验证的问题收窄成一个：这台设备上，客户端有没有在**登录链路**里把
  `isPrisonBreak` 报给服务端。

## 9. 静态：越狱标记的两条链与 hook 检测栈（2026-11-24）

- **假设**：0.0.7/0.0.8 的运行时观测「越狱标记零调用」只覆盖了当时挂上的入口；二进制里
  应该还有别的上报路径，先静态把「谁产生标记、谁消费标记」理顺。
- **方法**：Ghidra 12.2 全量分析（12G 堆、`-analysisTimeoutPerFile 900`）在 900 秒超时，
  数据库保存成功，但 ObjC 消息分析没跑完，方法调用者查不到。改用自写工具：
  - `dis.py`：按 VM 地址反汇编 arm64，把 `bl` 顺着 `__objc_stubs` 选择器桩和 `__text`
    的 `b` 跳板还原成选择器名，把 `adrp + ldr/add` 还原成 CFString / 类名 / selref；
  - `find_calls.py`：给定选择器，扫全段找出所有调用点，再用 `imps.txt` 映射到所属方法。
    用 `checkPollingHookEnable:` 的两个已知调用点验证过。
- **观察一：MA 的 `isPrisonBreak` 是一条弱检查**。`AuthBaseEnvironment getEnvironment`
  里的值来自 `[_APSecurityUtilImpl shared]` 的第 `+0x20` 个函数指针。`_APSecurityUtilImpl`
  不是普通单例：`+shared`（0x10192b130）`malloc(0x98)` 出一张 19 项函数指针表，`+0x20`
  （0x10192b504）的判定只有三条：`fopen("/bin/ssh")` 成功、环境变量里有字符串含
  `MobileSubstrate`、dyld 镜像名里含 `Substrate`。rootless 越狱三条都不命中，客户端会报
  `"false"`。这张表同族还有 `+0x28`（0x10192b634）的越狱文件清单扫描，和 `+0x90`
  （0x10192c1d8）的「方法实现符号名」解析。
- **观察二：ALU 登录链路的 `isPrisonBreak` 走聚安全，但值是恒定的 0**。链路是
  `aluSDK isPrisonBreak`（0x1026adec8）→ `aluDeviceInfoManager isPrisonBreak`
  （0x102728ca0）→ `TBSecretMgr isRoot`（0x108f64ecc）→
  `SecurityGuardManager.getInstance.getRootDetectComp.isRoot`。
  `setIsPrisonBreak:` 全二进制有 10 个调用点，都在 ALU 的登录/注册/推荐请求构造里：
  `GenerateUnifyLoginReqPb`、`startLoginRouterRpc:accessCode:skipOverseaMobile:completion:`、
  `makeCdpReqInfo:`、`createRegisterReq`、`startRecommend:`、`sendLoginRecommendRpc:…`、
  `UnifyRegisterAllReqPb writeToCodedOutputStream:` / `serializedSize`、`clearRuntimeConfig`、
  `reqContextWithScreenWidth:screenHigh:`。**越狱状态跟着 ALU 的 protobuf 登录请求上传**，
  但终点是桩：`SecurityGuardRootDetect -isRoot`（0x108542284）、
  `SecurityGuardSimulatorDetect -isSimulator`（0x10853b1ac）、
  `SecurityGuardOpenSimulatorDetect -isSimulator`（0x10854ec70）三个方法的外壳都是
  `adr` + 字面量 `-389` + 存入的 `252` 三轮运算算出跳转地址，目标一律是函数末尾的
  `mov w0,#0; ldp; add; ret`，不读文件、不枚举镜像。所以 `TBSecretMgr.isRoot` 恒为 0，
  ALU 请求里的 `isPrisonBreak` 在这版里永远是 false。聚安全的根/模拟器检测已经收进
  SecurityBody 的原生数据（`ISecurityGuardSecurityBody`、`SecurityBodyPlugin`），
  ObjC 这几个组件只是兼容桩。
- **观察三：MA hook 轮询的两级开关**。`pollingCheckHook` 先
  `[self checkPollingHookEnable:jbFileCount]`；0x10192e924 的条件是 `enable` 为真，
  或者 `jbFileCount != 0` 且 `enableByRisk` 为真，再要求 `pollingInterval > fuseInterval`。
  开启后用 `CACurrentMediaTime` 夹住 `startHookDetect:`，耗时超过 `fuseInterval` 才把真实
  `fuseCost` 放进 `hookDetectionFusedLog` 上传，否则传 0。
- **观察四：要检查的方法清单由服务器下发**。`startHookDetect:`（0x10192f9bc）取
  `APBlackBoxMAConfig.maSecurityModel.hookedDetectionDict` 和 `systemHookedDetectionDict`，
  合并后交给 `introspectWithDict:`；判定方式是解析 IMP 的符号名，看是否以 base64 解出的
  `SwizzlingMethod_` / `MsgForward_` 开头，命中置 `haveHookTarget`，名字含 `Frida` 置
  `haveFrida`，最后组装 `method/class/hookType/bundleID/metricID/secMetricID` 字典，事件名
  默认 `hookDetectionLog`。另有 `MobileAspectUtil microPageHookDetect:` 和混淆类
  `soPbVFPGKFZVjtAT OhOXPBtZvSHnNXuD` 两个入口也调 `startHookDetect:`。
- **观察五：越狱文件清单**（`_APSecurityUtilImpl +0x28`，`NSFileManager fileExistsAtPath:`）：
  `/bin/ssh`、`/usr/sbin/frida-server`、`/bootstrap/inject_criticald`、`/Applications/Cydia.app`、
  `/var/binpack/loaderd_hook`、`/.installed_unc0ver`、`/.installed_yaluX`、`/var/lib/cydia`、
  `/usr/lib/libsubstitute.dylib`、`/.Fugu_installed`、`/etc/rc.d/substitute`。
- **推论**：之前把 `isPrisonBreak` 当成一个开关是错的，它至少有两条独立实现；而这两条在
  这版里都报 false（MA 只看 `/bin/ssh` 和 Substrate；聚安全的 ObjC 组件是桩）。
  服务端如果知道设备越狱，证据不在客户端这两个布尔里，只能在 APDID token、
  SecurityBody 的原生上报，或服务端已有的设备画像里。
- **观察六：APDID 的生成链路**。`+[AccountAuthUtils getApdidToken]`（0x1025b7624，类方法挂在
  元类上，普通脚本只读实例方法表会漏掉）→ `[aluSDK getAPDIDTokenSync]` →
  `aluDeviceInfoManager.apdidToken`（0x102728190）→
  `[ASSSecureSdk getTokenResult].vkeyidToken`；同族的 `apdid` 走 `getTokenResult` 的
  `vkeyid`。`ASSSecureSdk` 自己的类方法表是空的（可能是 Swift 类），再往下没有 ObjC 层可读。
- **观察七：`bioMetaInfo` 是能力描述，不是风险标记**。链路是
  `+[AccountAuthUtils getBioMetaInfo]`（0x1025b769c）→ `VIVerifyCoreCPService` 的
  `envInfoForLogin` → `+[VIEngine bioDataWithParams:]` → `VIModuleManager
  getPrerequisitesByParams:` → `+[VIFaceModule prerequisitesWithPrerequisites:params:]`，
  再按 `useNewBioMetaInfo` 走 `ZolozIdentityManager getCachedMetaInfo` 或
  `BioAuthFacade getBioMetaInfo`，最后落到 `+[APBAuthEngine getBioMetaInfo]`
  （0x103dc1db8）。这个函数（0x103dc23f4 起）用 `@"%@:%llu,%i"` 拼三样东西：
  1. `ZolozMutableSetting.getInstance.bioAuthEngineVersion`（本机是 `4.12.0`）；
  2. 引擎启动时间戳（毫秒，`NSDate date` 与缓存日期的 `timeIntervalSinceDate:` × 1000）；
  3. 一个 32 位能力位掩码：基础必然带 `0x2`，`needLanguageCode` 另或进去，
     Toyger `metaInfo` 里有 `LocalTemp` 时或 `0x400`，本路径再恒或 `0x8000`。
  之后若 `APBDeviceInfo.getInstance.uid` 非空就追加 `,uid`；若 `grayModelPathName`
  非空再追加一个字段（灰度模型路径名）。静态观察到的 `4.12.0:<ts>,32774,<uid>` 正好对上：
  `32774 = 0x8006`，是「引擎能力 + 语言/本地临时模型 + 恒置位」的组合，**不含任何越狱、
  调试或完整性标记**。同一个函数另有一条早就存在的 `@"%@:%llu"` 分支，把
  `{fmt, sdkVersion}` 两键（值分别是整型格式号和同一时间戳）并进要返回的字典，
  另一路用 64 位算法位（`Dark` 0x10000、`Pano` 0x8000、`Dragonfly` 0x2000、
  `GrayNano` 0x200000000、`PhotoCollect` 0x800000000、`Desensit` 0x1000000000、
  `Actions` 0x2000000000、`StateSec` 0x4000000000、`Palm` 0x10000000000，
  以及 `ZDocFacade getMetaInfo` 命中时的 0x40000）拼 `%@:%llu`。
  注意整条链只读本机版本号与算法列表，不读任何越狱痕迹。
- **下一步**：`ASSSecureSdk getTokenResult` 再往下没有 ObjC 可读；先确认它是不是 Swift 类
  （有无 `__swift5_*` 元数据），再决定 SecurityBody 原生上报还能不能静态看到。

## 10. 静态：APDID 的静态信息里带着越狱判定码（2026-11-24）

- **目标**：`apdidToken` 是这条链路上唯一具备设备唯一性的字段（第 4 节）。确认它是否编码了
  越狱状态，以及客户端是否另有一条服务端可见的上报通道。
- **方法**：从 `ASSSecureSdk` 往下拆，顺着静态信息收集器和 RPC 层走完整条链。
- **观察一：APDID 的生成与缓存判断**。
  `+[AccountAuthUtils getApdidToken]` → `aluSDK getAPDIDTokenSync` →
  `aluDeviceInfoManager.apdidToken` → `+[ASSSecureSdk getTokenResult]`（0x1016dada0）→
  `-[ASSSecurityManager getTokenResult]`（0x1016e1e6c）→ `getTokenResultFromCache` →
  `getApdidToken:`（0x1016e4288）。`getApdidToken:` 先用 `ASSStaticInfoCollector`
  （与 `getAllStaticRisk:` 0x1016e65cc 同一套）收集静态信息：
  `generateStaticInfo:`、`updateIC4:`、`updateUserID:`、`updateAppInfo:`、
  `updateDynamicInfo`、`updateBootTime`、`updateIncrementInfo`，再用
  `getCurrentStaticInfoHash`（0x1016e8298）算 `stringFromSortedDictionary:` →
  `sha1FromString:` 的哈希。哈希与 `modelCache.staticInfoHash` 相同、本地 token 非空、
  环境模式未变时直接返回缓存 token；否则进入
  `ASSNetworkCoordinator updateStaticInfo:withArgs:withModel:`（0x1016c77a4）。
- **观察二：静态信息字段里的越狱码**。`generateEnvironmentInfo`（0x1016e8ab8）把
  `checkJB`（0x1016e96ec）的返回值写到键 `IE2`；`updateDynamicInfo` 写
  `IE18 = getRootEnhance`、`IE21 = getDeviceRiskLabel`；`updateIncrementInfo` 写
  `IA5 = checkProfile`、`IC6 = checkOtherToken`。也就是说 IE2 参与静态哈希，
  静态哈希一变化就触发新的 APDID 申请。
- **观察三：请求里明文带着 IE2**。`generateStaticRequest:withArgs:withModel:`
  （0x1016c78a0）构造 `ReportRequestPB` / `BizDataPB` / `DeviceDataPB`，并把静态信息字典
  按 PB 属性名逐项拷贝；其中对 `IE2` 单独取值、`intValue` 后显式 `setIE2:`
  （0x1016c7d14），`IE3` 按 `isEqualToString:@"1"` 转成 BOOL 后 `setIE3:`。
  之后 `ASSRPCUpdater sendStaticRequest:`（0x1016ee504）调用
  `TSCENTERReportPBService4IosV7 -reportData:`，并先
  `DTRpcContext setRpcUsingRegionConf:@"CNT"`。这条上报走支付宝自己的 DT RPC，
  **不经过 NSURLSession**——这解释了 0.0.8 为什么在出站摘要里看不到它。
  响应由 `verifyNetworkResult:` 解析，token 经
  `ASSStorageModel storageModelWithResponse:andHash:` 落盘，其中的 `vkeyidToken`
  就是核身请求里的 `apdidToken`。
- **观察三补充：APDID 静态上报确实会跑**。`getApdidToken:` 的调用者是
  `initializeSecuritySDKTask:`；后者又被 `ASSSecurityManager init:parameters:callback:`、
  `init:utdid:tid:callback:`、`initToken:appKeyClient:callback:`、
  `firstLaunchOperationTask` 以尾跳转（`b`，不是 `bl`）调用。SDK 初始化入口在 ALU：
  `aluDeviceInfoManager sharedInstance` 的 `dispatch_once` 块在 `alloc_init` 之后
  尾调 `initSecureSDKAndModel` → `doSecureSDKAndModel` → `doInitSecureSDK` →
  `[ASSSecureSdk initToken:parameters:callback:]`；登录时
  `ALUTrustLoginManager doLoginWith:password:...` 也会再调一次 `doInitSecureSDK:`。
  也就是说，本机在第一次取 APDID（核身请求里就带着它）之前，`checkJB` 已经跑过。
  先前用 `find_calls.py` 查 `initializeSecuritySDKTask:` 得到 0 个调用点是假阴性：
  该脚本只统计 `bl`，漏了尾调用 `b`；把尾跳转一起统计就能看到上面四个调用点。
  该脚本已修正，复查后四个调用点与 `getApdidToken:`、`getAllStaticRisk:` 的归属都与
  反汇编一致。
- **观察三之二：行为上报是第二条 TSCenter 通道**。
  `tscenterdataBehaviorReportPbService upload:`（0x1016dbcf4）先把入参 JSON 解析成
  字典，再调 `ASSSecurityManager getAllStaticRisk:`（0x1016e65cc，同一套静态信息，
  含 IE2），然后用 `alipay.security.edge.behavior.report.pb` 的 DT RPC 发出
  （返回类型 `tscenterdataBehaviorPbResultPB`）。这条路径与 APDID 申请相互独立。
- **观察四：`checkJB` 判什么**。`checkJB` 通过 `AliSecXSafeUtils sharedUtils`
  （0x1016a6288，`malloc(0x10)` 出两槽 C++ 函数表）的第 0 槽（0x1016a62fc）求状态码：
  1. 先用 `internal_DeviceInfo` 的机型判定，x86_64 / 模拟器直接返回 0；
  2. 依次 `fopen(path,"r")`：`/Applications/Cydia.app`、`/bin/bash`、
     `/usr/sbin/sshd`、`/etc/apt`，任一命中置 `2`；
  3. 扫 `environ`，任一字符串含 `MobileSubstrate` / `mobilesubstrate` 置 `4`；
  4. 往 `Documents/asdtemp` 写入 `com.alipay`，再
     `mmap(NULL, 10, PROT_WRITE|PROT_EXEC, MAP_SHARED, fd, 0)`，成功置 `8`，
     随即 `munmap` 并删除该文件；
  5. 返回组合码（0/2/4/6/8/…），非零且落在 1..15 时还会走一遍 `reportJBError:`
     拼 `@"%@%d,%@,%@"`（前缀、码、两个设备信息字符串）。
  `internal_DeviceInfo isJailBreak`（0x1016a6d98）是另一个出口：模拟器返回 3，否则把
  状态码折算成 `(码&7)?1:0 | (码>>2)&6`；但它在本二进制里只被
  `AliSecXSafeUtils descriptor` 调用一次，没有别的消费者。
- **观察五：另一条更强的根检测 `getRootEnhance`**。
  `getRootEnhance`（0x1016e90f0）由 `APRiskConfigCenter` 的
  `edge_dyn_sec_root_enhance` 开关控制（默认 1），命中时调用 C 函数 0x101798b30。
  该函数在初始化时用一套自解密的字符串表（XOR 小变换，源串在 `__const`）在 `__bss`
  里拼出 11 条路径，然后逐条 `access(path, 0)`（syscall 33）：`/Applications/Cydia.app`、
  `/bin/bash`、`/usr/sbin/sshd`、`/etc/apt`、`/Applications/Sileo.app`、
  `/usr/lib/libsubstrate.dylib`、`/usr/lib/TweakInject`、
  `/usr/lib/TweakInject.dylib`、`/Library/TweakInject`、
  `/Library/MobileSubstrate/DynamicLibraries`、
  `/Library/MobileSubstrate/MobileSubstrate.dylib`。结果写成 `"0"`/`"1"` 存进 `IE18`。
- **观察六：第二条上报通道**。`APSecRDS getPortalData`（0x1016b1f2c）和
  `getPortalDataPB`（0x1016b37b4）也调用 `checkJB`，把它和传感器数据、Wi-Fi 的
  BSSID/SSID（以及“是否拿到 BSSID”的 true/false）一起组进 RDS 请求。
- **推论**：`clientInfo.apdidToken` 不是一个干净的不透明 ID。它绑定了一份包含 `IE2`
  的静态信息哈希；只要这台设备向 TSCenter 上报过一次 APDID 静态信息，服务端就拿到了
  明文越狱码。0.0.8 的“原生传输层看不到”这一块由此补上：越狱状态确实有客户端通道，
  只是不在 certify 的 POST 里，也不在 `NSURLSession` 里。
- **这版在本机可能取哪个值（静态不能定）**：`/Applications/Cydia.app`、`/usr/sbin/sshd`、
  `/etc/apt`、`/Applications/Sileo.app`、`/usr/lib/*substrate*`、`TweakInject`、
  `/Library/MobileSubstrate*` 在 rootless 越狱下都不存在；environ 里通常也没有
  `MobileSubstrate`。`/bin/bash` 要看系统卷是否自带——越狱安装的 bash 一般在
  `/var/jb/usr/bin/bash`，不会被这个绝对路径命中。因此可能命中的只剩两条：
  第 2 条的 `/bin/bash`（若系统卷有它）和第 4 条的可执行 mmap。第 4 条取决于内核层的
  代码签名执行限制是否被越狱放开，静态读不出来；需要在设备上打印一次 `checkJB` 的返回值
  （或观察 `Documents/asdtemp` 是否被写出再删除）。
- **下一步（静态）**：`TSCENTERReportPBService4IosV7 reportData:` 是 DT RPC 生成的
  stub，再往下一层是 RPC 框架本身；`ASSSecureSdk` / `ASSStaticInfoCollector` 这条线上
  剩下的可读点只有 `ASSCommon` 的 mode 与 `getAgentSwitch` 的域名切换，不影响结论。

## 11. 静态：其余越狱信号的消费方（2026-11-24）

第 10 节之外，全二进制里还能找到几处独立的越狱取值点。它们都只读本机文件或环境，
在本机的取值同样取决于文件是否存在。

- **MA 的两个公开入口没有新东西**。`APSecurityUtilityServiceImpl MADetectJailbroken`
  （0x10193d98c）直接调 `_APSecurityUtilImpl.shared` 函数表 `+0x20`，
  `MADetectJailbrokenV2`（0x10193d9b0）调 `+0x28`，就是第 9 节已经拆开的那两条弱检查
  （`fopen("/bin/ssh")`/Substrate 与越狱文件清单）。两者在全二进制里没有 ObjC 调用点，
  正常业务不直接使用。
- **AIX 风控特征 `AIXHardwareRootFeature`**。类方法 `isJailbreak`（0x1073c69d0）用
  `NSFileManager fileExistsAtPath:` 检查 `/private/var/lib/apt/` 和
  `/Applications/Cydia.app`；`name` 返回特征名 `mf_hardware_isroot`。
  它被三个地方消费：`AIXHardwareRootFeature rawDataOutput:`、
  `AIXHardwareStatusFeature rawDataOutput:`，以及 ZOLOZ 的
  `VISZClientDataManager fillData`（0x1092ef4a8）。后者把结果写成 `"root" = "1"/"0"`
  放进 `VISimModule` 的 envData。AIX 是端上风控/端智能引擎，特征按服务端下发的场景注册，
  采样上传（`AIXSampleManager` 的 `flushSampleToUploadZoneByInterval`、
  `needForwardUploadSample`）是否带这个特征取决于注册的场景，静态不能证明。
  在本机上这两条路径都不存在，特征值应为 `"0"`。
- **`AliSecXDeviceInfo isJailBreak` 是死代码**。它只转发到
  `internal_DeviceInfo isJailBreak`，而后者只被 `AliSecXSafeUtils descriptor` 调用；
  全二进制没有别的消费者。
- **UA 不是越狱通道**。核身请求的 UA 由 Nebula 的 UA 构造代码拼出（`RVKType(%d)`
  模板在 0x107a08080）：`RVKType` 的值取自 `expandParams` 的
  `kPSDSessionPSDType`（会话参数，`intValue`），`AlipayDefined(nt:%@,…)` 只有网络类型
  与窗口参数（宽|高|缩放）。UA 里没有设备风险或越狱字段。
- **工具修正**：`find_calls.py` 有两个盲区。一是“调用点归属”用 `imps.txt` 二分查找，
  而 `imps.txt` 只收了实例方法，漏掉元类上的类方法，所以当真实属主是类方法时会报到
  前一个实例方法（例如 `generateStaticRequest` 里的调用被误标成
  `NativeUmidTokenProvider asyncPersist:sample:`）。二是调用点扫描只统计 `bl`，
  漏掉尾调用 `b` 到跳板的情况——`initializeSecuritySDKTask:`、`initSecureSDKAndModel`
  都属于这一类，第一次扫描时都被误判成 0 调用点（脚本已补上尾调用统计）。查可达性时
  两种分支都要算，关键结论要用 `dis.py` 反汇编确认。
- **`__LINKEDIT` 里有一批像风险字段的名字，但没有任何引用**。`jailbreak_time`、
  `jb_port`、`emulator`、`vpn_state`、`innerstatus`、`risk_result_*`、`utsname_version`、
  `apply_patch_json`、`create_context`、`post_useraction`、`update_crypt_resource`
  这些字符串在整个文件里各只出现一次，位置在 `__LINKEDIT`（文件偏移 0x16dc5a60 一带），
  落在 `LC_DYLD_INFO_ONLY` 声明的导出表范围（0x16861a80 起 0x56cbe8 字节）里。
  一度以为它们是导出符号名，按 dyld 导出表的格式完整走了一遍：1672 个导出、2515 个节点，
  实际只占前 73KB；这些名字不在任何一条可达的导出路径上。`LC_SYMTAB` 的 7234 条符号名
  里也没有；全二进制没有一条 `adrp+add`/`adrp+ldr` 指向它们的虚拟地址（0x117435a50 一带），
  也没有任何 32/64 位指针值等于这些地址。同一区域还混着 `DefaultProvider`、
  `TRUSTED_CRYPTO_MODE_BS_AES_128` 之类的符号碎片。结论是链接器留在 `__LINKEDIT` 里的
  无引用字符串池（声明的导出表大小远大于实际 trie，余下的空间被这些内容占着），
  dyld 不会读，App 代码也没有引用，不是一条上报通道。
- **小结**：从客户端角度，越狱状态能到达服务端的通道至少有五条——APDID 静态信息
  `IE2`（DT RPC，第 10 节）、TSCenter 行为上报 `alipay.security.edge.behavior.report.pb`
  （同一份静态信息，第 10 节观察三之二）、RDS 页面数据（`APSecRDS checkJB`）、
  AIX 特征/采样（`mf_hardware_isroot`）、VI 的 `VISimModule` envData（`"root"`）。
  这些在本机都取决于文件存在性或可执行 mmap，前几条的文件表都不含 rootless 的 `/var/jb` 前缀。
- **静态分析的边界**：到这里，客户端二进制里与「越狱→服务端」有关的入口、取值条件、
  序列化字段和上报 RPC 都已展开；再往下的两个问题无法靠静态回答——`checkJB` 在本机的
  实际返回值（要读设备），以及服务端是否拿 `IE2` 或设备画像来判定
  `DEVICE_NOT_SUPPORT`（在服务端策略里）。另外 SecurityBody 的原生数据与
  `ASSSecureSdk` 以外的一些 native 组件没有 ObjC 层可读，本方法覆盖不到。

## 结论与仍未解决的问题

已确认：

1. 刷脸失败发生在 `POST /certify/open/module/auth` 这一步，服务端返回 `DEVICE_NOT_SUPPORT`；
   `module/query` 是成功的，订单和商户信息都正常。
2. 客户端在 `module/auth` 这一条请求里交给服务端的设备信息是完整可枚举的（见第 4 节），
   其中没有任何越狱标记。客户端确实存在 `isPrisonBreak` 这类字段（见第 7 节），但本次会话
   里既没有赋值也没有读取；`NSURLSession` 可见的出站流量里也没有出现（见第 8 节）。
   **但另有通道**：APDID 的静态信息上报里有明文越狱判定码 `IE2`，经 DT RPC 发往
   TSCenter（见第 10 节）。UA 本身也已排除：`RVKType` 取自会话参数
   `kPSDSessionPSDType`，不是设备风险值（见第 11 节）。
3. 这条链路上，本地 SecurityGuard / DTCTUInfo / ZOLOZ / Toyger / Tecla 越狱判定入口
   都没有被调用；ZOLOZ 从未启动。
4. `module/query` 与 `module/auth` 携带的 `clientInfo` 逐字段相同，前者被正常处理、
   后者被拒绝，说明 auth 的判定不是这几个客户端字段的纯函数。
5. 越狱标记有两条独立实现（见第 9 节）：MA 那条只看 `/bin/ssh` 和 Substrate；
   ALU 登录链路那条走聚安全，但 `SecurityGuardRootDetect -isRoot` 等三个入口都是恒返回 0
   的桩。这版里两条客户端标记都报 false。
6. 另有一条独立的越狱判定（见第 10 节）：`ASSStaticInfoCollector checkJB` 返回状态码，
   写进 APDID 静态信息的 `IE2`，并参与 `apdidToken` 的静态哈希；码非零时客户端会重新申请
   token，届时 TSCenter 收到明文 `IE2`。所以 `apdidToken` 不是不透明的设备 ID，
   它可以携带设备是否越狱的结论。

未知：

- 服务端依据哪一项判定「设备不支持」。`apdidToken` 是唯一具备设备唯一性的字段，
  而它绑定了一份包含 `IE2` 的静态哈希（见第 10 节）；服务端完全可以拿它查自己的设备画像
  或直接读上报里的 `IE2`。其余字段（机型、系统版本、App 版本、`bioMetaInfo`）更像能力矩阵
  的输入。
- `checkJB` 在这台 rootless 设备上实际返回什么（`/bin/bash` 与可执行 mmap 两条都可能命中，
  组合是 0/2/8/10 之一），静态不能判定；这决定 TSCenter 收到的 `IE2` 是否非零。
- `bioMetaInfo` 的第二个字段 `32774`（0x8006）已查明是引擎能力位掩码（见第 9 节观察七），
  不含越狱或调试标记；但它作为能力声明仍可能参与服务端的能力矩阵判断。
- `SecurityGuardRootDetect -isRoot` 等入口已确认是恒返回 0 的桩（见第 9 节），聚安全那条
  客户端标记不可用；服务端若能知道越狱，证据只能在 APDID 静态上报（第 10 节）、
  SecurityBody 的原生数据或已有画像里。
- 待做的对照：换一个刷脸入口（设备级 vs 订单级）；同一账号在未越狱设备上走同一入口。

## 复现方式

```bash
make package                                  # 需要 THEOS；Linux 下先 env -u PERL5LIB
scp -P <port> packages/<deb> mobile@localhost:/var/jb/tmp/
ssh -p <port> mobile@localhost "sudo dpkg -i /var/jb/tmp/<deb>"
# 重启支付宝，走一次北京实名的刷脸入口
ssh -p <port> mobile@localhost "cat /var/mobile/Containers/Data/Application/<UUID>/Documents/alipaydiag.log"
```

注意：新装的 dylib 需要 Choicy 的按 App 允许列表放行才能注入（本项目设备上
支付宝的允许列表在 bootstrap 侧
`/var/jb/var/mobile/Library/Preferences/com.opa334.choicyprefs.plist`）。

静态分析用到的两个脚本在 `tools/`：`findstr.py` 按 Mach-O section 定位 UTF-8 /
UTF-16LE 字符串，`parse_objc.py` 解析 `__objc_classlist` → `class_ro_t` → 相对方法表，
输出「类名 + 方法名」清单。

## 收尾

2026-11-24：插件已从设备卸载（`dpkg -r page.0x01.alipaydiag`），`/var/jb/tmp` 下的安装包
和 App 容器里的 `alipaydiag.log` 都已删除。已卸载的 dylib 在下一次启动支付宝时不再注入。
插件保留在仓库里作为可复用的只读诊断工具，版本停在 0.0.8。
