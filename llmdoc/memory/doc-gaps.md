# 文档缺口

这份文档收拢仓库里已知但没有解决、也没有被任何一次收尾明确否掉的问题。它和 `memory/reflections/` 的分工是：反思记录「哪一轮踩了什么坑、学到什么」，这里只记「现在还缺什么」——现象、当前状态、试过什么、下一步可以怎么做。

每条的结构固定：

- **现象**：从外部或代码里能观察到的事实。
- **现状**：目前知道到哪一步，哪一段是空白。
- **可能的补法（未实施）**：想得到的下一步，以及它为什么还没做。
- **详见**：证据所在的文档与章节。

一条缺口解决之后，从这里删掉，把结论写进对应的 `reference/` 或 `architecture/`。不要留「已解决」的条目在这里。

---

## 汇丰香港：判定发生在我们被注入之前，没有可用版本

**现象**：`hsbchkbypass` 没有任何可用版本。不加载 tweak 时 App 在约 570ms 退出（Round 27 测），Round 28 用 `procwatch` 在完全空进程里测到约 1.2 秒；挂上全部补丁是 640–670ms，净效果只有 60–100ms。这两个基线数字对不上，测量口径不同（起点是 `uiopen` 还是抓到的 pid），没有统一。

**现状**：判定引擎是 Promon SHIELD 的 libshield（`hsbchkmobilebankingx`），`__text` 的 xxHash64 自检已经被绕开（比较点 `+0x43ccdc` 换成 `subs xzr, x21, x21`），但绕过自检只是让补丁不被 SIGBUS 打掉，并不改变判定时间。Round 27 把用户态能插手的环节全部试了一遍，全是零命中：83 个私有 syscall 网关调用点一次都不执行（网关槽是死代码）、上报入口、退出函数、libc 终止原语、`pthread_mach_thread_np`、`mach_port_destroy`、`fopen`/`opendir`/`readlink`/`realpath`/`getenv` 全部零调用。

**Round 28 修正了两条前提**，所以「时间窗是根因」这个说法不再成立：

- 盾的内存 `__TEXT` 与磁盘文件逐页一致（129 页，两个进程零差异），静态反汇编是有效的，不存在「运行期改写代码导致静态分析作废」。
- 「线程在 123ms 内全部消失」是配置相关的，不是环境属性。同一个空插件，其它 tweak 全部关闭时线程只跑到 25ms，全部启用时跑到 525–719ms。第 27 轮那些零命中，都是在「其它 tweak 全部关闭、且探针本身会改变结果」这一种条件下取得的。

已经确定的只有一条：一个插件都不注入时，App 仍在约 1.2 秒处以 `exit(1)` 退出，触发条件是越狱环境本身。

**可能的补法（未实施）**：下一步不再找「用手挡住哪一刀」，而是在 `0x712668` 上挂只记录参数的钩子，看它的四个调用点（`0x0feeec`、`0x37ff04`、`0x38d88c`、`0x5d87a0`）各传进来什么、返回什么。这个函数的返回值直接决定要不要退出，参数都是普通值。挂观测钩子不需要先绕过任何防护。

做之前必须先解决两个口径问题：一是「其它 tweak 是否启用」要固定成一种配置，同一配置下重复测量本身就有两倍波动；二是每次运行都要确认探针真的被加载了——Round 28 发现同一份 dylib 只有紧随部署的第一次启动会注入，之后重复启动不再加载，这条不确认，所有「零命中」都可能只是没加载。

改注入顺序那条路仍然受「不动越狱本体」约束；roothide 的隐藏能力实现在越狱本体里，移植或换用同样卡在禁区。

**详见**：`llmdoc/reference/hsbc-hk-detection-vectors.md` 的「Round 27」一节、`hsbchkbypass/analysis.md`。

---

## 汇丰香港：退出不走 libc，也不走任何可挂的入口

**现象**：进程以退出码 1 正常退出（`procwatch` 读到 `WIFEXITED` 成立、退出码 1），
但把 `exit`、`_exit`、`_Exit`、`abort` 四个实现全部换掉之后，整轮零命中。

**现状**：Round 28 先做自检确认内联钩子在本进程有效（`getpid`、`strlen` 都能拦到），
再确认 `_exit` 的首 16 字节确实被改成了跳转，然后四个都挂上，仍然零命中。
同时扫过整个地址空间的可执行区间（`T0`、`T200` 各 145 段），没有一段落在已加载镜像之外，
所以也不是运行时生成的 syscall 桩。终止到底从哪里发出，目前完全不知道。

**可能的补法（未实施）**：Mach 异常端口可以接住信号，但这里连信号都没有。
下一个可查的方向是检查 `thread_exit` 与 `terminate_with_reason` 一类出口，
以及在终止发生前那一瞬间采样主线程 pc。

---

## 汇丰香港：挡住退出之后改死于 SIGILL（Round 22 的记录，未复核）

**现象**：把退出调用挡住之后，进程没有继续运行，而是改死于 `SIGILL`。那一刀在退出调用返回之后发生，我们的故障处理器收不到。

**现状**：Round 22 据此判断「备用路径在我们所在的层之外」。Round 28 没有复核这一条，而且同一轮发现「钩子零命中」的观察需要先确认探针确实被加载过，所以「故障处理器收不到」这个结论有待重测。

**可能的补法（未实施）**：接管任务级异常端口可以接住 SIGILL 之前的那一步，但需要先确认退出调用本身是不是我们以为的那个。

**详见**：`llmdoc/reference/hsbc-hk-detection-vectors.md` 的「Round 22」「Round 28」。

---

## 汇丰香港：缺一台未越狱设备作基线

**现象**：仓库里所有「存活时长」的对比，基线都是「越狱设备上不加载 tweak」——此时注入基座（systemhook、ElleKit）仍然在进程里。不是干净设备。

**现状**：这导致两个方向都无法判定：一是某条检测到底在测越狱本身还是测注入库，二是「判定在 40–60ms 完成」这件事在干净设备上是否也成立（如果它本来就是启动自检的一部分，那就不算针对越狱的判定）。Round 13 明确写过「触发检测的不是我们注入的库，而是越狱环境本身」，这也是在注入基座仍在的前提下得出的。关于友邦的那条假设——启动期处决可能是防护组件自己的自检——同样卡在这里。

**可能的补法（未实施）**：需要一台同型号、未越狱的设备跑同样的 App，或者把同一 App 装到未越狱设备上测。前者受设备条件限制，后者会改变签名，属于「修改并重签 App 本体」约束之外，需要单独确认。

**详见**：`hsbc-china-unject-round77`、`aiabypass/analysis.md` 第 54 条。

---

## 友邦：越狱判定从未通过，只是接住了处决

**现象**：`aiabypass` 能启动、能进首页、能连续交互，但这是「能用」而不是「通过」。防护组件每次检查仍然走到处决分支，只是被 Mach 异常端口接住。

**现状**：处决发生在 7ms 和 12ms，早于任何 tweak 代码。判定点藏在 `JM+0x11c720 → 0x152ea8 → 0x1574f4 → 0x164794 → 0x16f64c → 0x11a754` 这条检查调度链里，被 ijm 混淆：字符串运行时解密，控制流是跳板式。启动期仍有 2 次处决。

**可能的补法（未实施）**：解开那条链需要专门的去混淆工作，不是运行时探针能达到的。另一条路是调整主程序加载命令顺序让我们的镜像排在防护组件之前，需要改 App 二进制。两者都超出当前约束。

**详见**：`aiabypass/analysis.md` 第 29、40 条，`llmdoc/reference/aiabypass-detection-vectors.md`。

---

## 友邦：启动期两次处决可能是防护组件自己的自检（假设，未验证）

**现象**：两次故障时机固定、手法一致——`pc=lr=0x8` 的 isa 破坏，和 `SIGUSR1` 的 `pc=lr=0xeee1`。

**现状**：这可能是防护组件在启动时做的防调试自检，在干净设备上由它自己的处理器接住后继续运行。如果成立，把它们当成「检测命中」就是误判，而我们在异常端口接住它们恰好还原了原本行为。本机无法验证：需要一台未越狱的同型号设备。

**可能的补法（未实施）**：同上一节的设备条件。在拿到干净设备的对照之前，这条假设既不能确认也不能排除，写结论时要标成假设。

**详见**：`aiabypass/analysis.md` 第 54 条。

---

## 友邦：VM 密钥的取反分支来源未定位

**现象**：`JM+0x11f1dc` 读全局 `JM+0x1b9678`，值等于 1 时用 `0xff` 作密钥，否则用 0。现场观测到 `x8=0xff`，走取反分支；但探针实测这个全局在运行期一直是 0。

**现状**：说明取反分支来自另一条路径，那条路径没有被找到。密钥取错会让字节码解码越界（密钥 0 解出 93，合法；`0xff` 解出 162，表只有 107 项），这解释了部分解码失败，但不是全部。

**可能的补法（未实施）**：需要先找到真正提供 `x8` 的那条路径，可能要先解开 ijm 的调度链。

**详见**：`aiabypass/analysis.md` 第 28 条。

---

## 汇丰中国 3.75.0：判定未消除，只是没有消费者

**现象**：`hsbcchinabypass` 能正常使用，但 ZDefend 照样认为设备不安全，照样跑完整判定流程。实测 11 条威胁：八条来自它比对自身导入的函数指针（我们安装的 hook），一条来自 `_dlopen` 指向 `systemhook.dylib`，两条来自 `statfs("/usr/lib")` 读到 bindfs。

**现状**：我们做的只有两件事——自杀线程入口改 `ret`，威胁列表返回空。判定结果还在，只是没人消费。前两类证据在「已经注入」的前提下无法消除：只要还挂着任何一个 hook，ZDefend 就能看见；要它看不见，唯一办法是不注入，而不注入就没有任何干预手段。这就是 Round 77 记下的两难处境。

**可能的补法（未实施）**：完整解法要求注入库在进程里不可见，那需要在越狱本体里实现（内核改写 `all_image_info` 一类）。在当前约束下，这一条不可能解决，只可能被接受。

**详见**：`llmdoc/reference/hsbc-china-detection-vectors.md` 的「仍然成立的矛盾」。

---

## 汇丰中国：决定退出分支的全局没有找到写入点

**现象**：`+0x1e569c` 按静态全局 `0x33e06c` 分派，值为 1 时正常返回，其余取值都走 `exit`。该全局在文件里初值为 0。

**现状**：没有找到写入点，所以裸启动约 2.8 秒必然退出。知道「它读什么」但不知道「谁写的」，就没法从源头让它读成 1。

**可能的补法（未实施）**：静态扫 `str`/`stur` 到该地址的引用；或在写入点前下断点。前者我们做过一部分，未覆盖间接寻址。注意改成 1 这条路本身有风险：`+0x1e569c` 的另一分支已在实验里出现过 `SIGILL`，要让判定真的通过而不只是跳过退出，还得确认后续清理流程。

**详见**：`llmdoc/reference/hsbc-china-detection-vectors.md` 的「终止链与拦截页」。

---

## 中信：0.0.4 用 `%hook` 崩溃的触发条件未知

**现象**：0.0.4 用 15 个 `%hook` 拦检测方法，主线程立刻 `EXC_BAD_ACCESS`：`SP` 里含 `DEAD` 的哨兵值，`PC` 落进 `__PAGEZERO` 内的 `0xb5a98000`。改用 `method_setImplementation` 之后崩溃消失。

**现状**：仓库早期把原因写成「`%hook` 底层是 `MSHookFunction`，改了函数序言字节，被 `inlineHookedInfo` 查出来」。这条已经更正为错误结论：`%hook` 由 Logos 展开成 `MSHookMessageEx`，换的是 Method 里的 IMP，不碰指令字节，序言比对看不到。两者都只动方法表，差别在哪里，目前没有证据。三个候选：方法来自父类时 `class_addMethod` 多出一条记录；0.0.4 的 Makefile 仍链 substrate；检测方看的是别的特征。

**可能的补法（未实施）**：两组对照探针——一组只链 substrate、零 hook，一组只链 substrate、只用 `method_setImplementation`。这组实验一直没做。做完才能把三个候选收成一个。

**详见**：`citicbypass/analysis.md` 第 3 节。

---

## 中信：登录之后的检测未验证

**现象**：发布版只验证到登录页。首页、账户、我的都能正常打开，转账、理财等需要实名的业务没有测。

**现状**：三个未覆盖的点——`rootOpen` 埋点被跳过后服务端是否会另行判定（本地没有观测手段）；`CITICSquareSDK` 的 `deviceRiskCheck` 与 WebView 的 `showDeviceRisk` 在登录后才走到，从没触发过；实名流程是否另有 native 判定未知。

**可能的补法（未实施）**：需要真实账号走完整流程。在此之前，`CHANGELOG` 里的「已知边界」保持原样，不要写成「已解决」。

**详见**：`citicbypass/analysis.md` 第 6 节、`citicbypass/CHANGELOG.md` 的「已知边界」。

---

## 国家网络身份认证：关掉反调试守卫后仍会在一分钟内静默退出

**现象**：六个炸弹函数改成 `ret` 之后，启动期异常从 1 次降到 0 次。但反调试守卫 `+0x1406b0` 仍然必须掐掉：关掉它时两次启动都在 45 秒内静默退出，日志里没有任何异常记录。

**现状**：守卫由 `0x13f000`～`0x145000` 的混淆状态机当作 block 反复投递，间隔约 6.2 秒。这解释了「为什么关掉守卫补丁后进程仍会在一分钟内消失」，但没有解释「为什么守卫被掐掉之后，状态机还能让进程消失」。守卫它的后续消费者、以及那 45 秒里发生的事，都是空白。守卫计数 `[0x101cbf000+0xf3c]` 有 74 处引用，除 `+0x1406b0` 外还有 `+0x8120c8`、`+0xab8a2c` 等读写点，语义没有逐个确认。

**可能的补法（未实施）**：在 45 秒窗口内做长时程日志，记录状态机推进到哪个状态、最后一个被投递的 block 是哪个。这需要按秒级设计工具——现有日志在 App 静默退出时来不及刷盘，可能是观测手段本身的问题。

**详见**：`whbypass/analysis.md` 第 6、7 节，`llmdoc/reference/whbypass-detection-vectors.md`。

---

## 国家网络身份认证：混淆状态机的检测内容未读通

**现象**：`0x13f000`～`0x145000` 这段状态机负责把六个炸弹函数的地址写进 block 的 `invoke` 字段并投递到全局队列，同时也在投递反调试守卫。

**现状**：知道它「做什么」，不知道它「在检测什么」。`Everisk` 的 27 个 checker 在 467ms 之后才被调度，晚于炸弹投递，所以短路 checker 对闪退没有作用——这个因果关系是清楚的。但状态机在 467ms 之前依据什么决定投递，没有读通。这决定了能否从更上游掐掉整条链，而不是逐个改入口。

**可能的补法（未实施）**：专门读这段混淆代码。之前几轮的经验是「先做最小破坏性补丁确认元凶再读混淆代码」，现在已经确认元凶，可以进入读的阶段。

**详见**：`whbypass/analysis.md` 第 6 节「调用路径」，`llmdoc/reference/whbypass-detection-vectors.md`。

---

## 宝马：Approov 的服务端 attestation 未验证

**现象**：`bmwbypass` 把 IOSSecuritySuite 的八个 `()->Bool` 入口全部短路为 false，客户端弹窗消失。但包里另有 Approov 的远程 attestation，以及 Dynatrace。

**现状**：Approov 在服务端做二次校验，本地短路管不到它。启动时被调用的是 `amIJailbroken` 与 `amIReverseEngineered` 两个入口，这一点已经确认；`amIDebugged`、`amIProxied`、`amIRunInEmulator` 等都是冗余覆盖，与本次缺口无关。真正没验证的是：Approov 侧是否会独立判定越狱环境，以及登录之后服务端会不会拒绝请求。

**可能的补法（未实施）**：需要真实账号登录并观察服务端响应。在此之前，`llmdoc/architecture/bmwbypass-architecture.md` 里「Approov 遗留」的标注保持。

**详见**：`bmwbypass/analysis.md` 尾部、`llmdoc/architecture/bmwbypass-architecture.md`。

---

## 支付宝：刷脸 `DEVICE_NOT_SUPPORT` 的服务端依据未定位

**现象**：支付宝 12.12.56 进入北京实名的刷脸核身入口后，`POST custweb.alipay.com/certify/open/module/query` 成功（返回 `OPEN_CERTIFY_NEED_AUTHORIZE`，允许的因子是 `FA_PHOTO`/`FA`），用户同意后再 `POST …/module/auth`，服务端返回 `{"success":false,"errorCode":"DEVICE_NOT_SUPPORT"}`，页面展示「因兼容性问题，当前手机暂不能使用刷脸功能」。

**现状**：请求体和请求头已经完整抓到（`alipaydiag` 0.0.3 起），可以逐字段枚举：`clientInfo` 里只有 `clientAppName`、`clientAppVersion`、`noBioAuth`、`isiOS`、`bioInfo`（`zimVer`、`appVersion`、`bioMetaInfo`、`appName`、`deviceType`、`osVersion`、`apdidToken`、`deviceModel`）、`umidToken`（为空）、`deviceType`，另有 Nebula 的 UA。**没有明文的越狱/root 标记**；本地几个越狱判定入口（`TeclaDeviceInfoAbilityImpl isJailbroken`、`SSAuthServiceImpl isJailbroken`、`RVPBridgeExtension4Jailbroken isJailbroken`、`DTCTUInfo setJailbreaked:`、SecurityGuard RootDetect/SimulatorDetect）在这条链路上零调用，ZOLOZ 从未启动。空 `umidToken` 已排除：`AccountAuthFrameworkServiceImp getUmidToken` 返回了正常 token，是 `ZimJSApiHandler getMetaInfo` 本身不返回该字段。

客户端确实有越狱标记通道：`aluDeviceInfoManager.isPrisonBreak`（BOOL）、`MOBILEAPPGwCommonReq.isPrisonBreak`（NSNumber）、`ANXRuntimeConfig` 的 `isPrisonBreak`/`isTrojan`，以及 `aluSDK`、`AUGUnifyLoginReq`、`ANXBusVerifyServiceModel`、`AntUserDefaultDelegate`、`MOBILEAPPCOMMONClientUpgradeReq`、`UnifyRegisterAllReqPb`。但 0.0.7 实测这些读写本次会话**全部零调用**；0.0.8 的 `NSURLSession` 出站摘要里只有一条 `mobilegw.alipay.com/mgw.htm`，不含设备字段，四条核身请求也没有 Cookie（`setApdidTokenCookie:` 被调 7 次但没上到这些请求）。`module/query` 与 `module/auth` 的 `clientInfo` 逐字段相同，前者被正常处理、后者被拒绝，说明判定不是这几个字段的纯函数。

2026-11-24 的静态分析把标记来源拆成了两条：MA 那条只看 `fopen("/bin/ssh")` 和 Substrate，rootless 设备报 false；ALU 登录链路是 `aluSDK isPrisonBreak` → `aluDeviceInfoManager isPrisonBreak` → `TBSecretMgr isRoot` → 聚安全 `SecurityGuardRootDetect -isRoot`，`setIsPrisonBreak:` 全二进制 10 个调用点都在登录/注册/推荐请求构造里。但 `SecurityGuardRootDetect -isRoot`、`SecurityGuardSimulatorDetect -isSimulator`、`SecurityGuardOpenSimulatorDetect -isSimulator` 三个入口都是混淆外壳包着的桩：算开跳转后落到 `mov w0,#0; ret`，不读任何文件或全局变量。所以 `TBSecretMgr.isRoot` 恒为 0，ALU 请求里的 `isPrisonBreak` 在这版里永远是 false。聚安全的根/模拟器检测已收进 SecurityBody 的原生数据。这条链本次会话也没走过（已登录直接核身）。

同日另一条线也查清了：`bioMetaInfo` 里的 `32774`（0x8006）不是风险标记，而是 `+[APBAuthEngine getBioMetaInfo]` 用 `@"%@:%llu,%i"` 拼出的引擎能力位掩码，另外三段是引擎版本 4.12.0、引擎启动时间戳和可选的 `APBDeviceInfo uid`/灰度模型路径。整条链只读版本号、算法列表和设备 uid。

**已有客户端→服务端的明文通道**：`ASSSecurityManager getApdidToken:` 用 `ASSStaticInfoCollector` 收集静态信息，`generateEnvironmentInfo` 把 `checkJB` 的状态码写进 `IE2`；静态哈希（SHA1）包含 IE2，哈希一变就触发新的 APDID 申请。请求走 `ASSNetworkCoordinator` → `ASSRPCUpdater sendStaticRequest:` → `TSCENTERReportPBService4IosV7 -reportData:`（DT RPC，不经 `NSURLSession`），`DeviceDataPB` 里显式 `setIE2:`。这条路径的触发点是 `aluDeviceInfoManager sharedInstance` → `initSecureSDKAndModel` → `doInitSecureSDK` → `[ASSSecureSdk initToken:parameters:callback:]` → `ASSSecurityManager initializeSecuritySDKTask:` → `getApdidToken:`，所以第一次取 APDID 时 `checkJB` 已经跑过。另有行为上报 `tscenterdataBehaviorReportPbService upload:` → `getAllStaticRisk:` → `alipay.security.edge.behavior.report.pb`，携带同一份静态信息。`checkJB` 的判定是文件表（Cydia/`/bin/bash`/sshd/`/etc/apt`）、environ 里的 `MobileSubstrate`、以及向 `Documents/asdtemp` 写文件后做 `PROT_WRITE|PROT_EXEC` 的 mmap；另有 `getRootEnhance`（`edge_dyn_sec_root_enhance` 开关，默认开）用 `access()` 扫 11 条 Jailbreak/TweakInject 路径，结果写 `IE18`。`APSecRDS getPortalData` 也调用 `checkJB`，是另一条页面数据通道。

其余越狱取值点：`AIXHardwareRootFeature isJailbreak`（检查 `/private/var/lib/apt/` 与 `/Applications/Cydia.app`，特征名 `mf_hardware_isroot`，被 AIX 特征提取和 ZOLOZ 的 `VISZClientDataManager fillData` 使用，后者把 `"root"` 写进 `VISimModule` envData）；`APSecRDS checkJB` 的结果进入交给 H5 页面的 RDS 数据。MA 的 `MADetectJailbroken` / `V2` 只是第 9 节两条弱检查的包装，`AliSecXDeviceInfo isJailBreak` 是死代码。

**可能的补法（未实施）**：静态侧能看的已经看完，剩下两件事只能上设备验证。第一，打印一次 `ASSStaticInfoCollector checkJB` 的返回值（或观察 `Documents/asdtemp` 是否被写出再删除），确认这台 rootless 设备是 `0` 还是 `8`——这决定 TSCenter 收到的 `IE2` 是否非零。第二，「换一个刷脸入口」的对照在 12.12.56 上做不了——生物识别、生物支付、实名认证、安全中心等处都唤不起人脸认证，入口已收敛到 open-certify 这一条 H5 链路。登录链路那条也可以顺带看：退出登录重登一次，观察 `aluSDK` / `AUGUnifyLoginReq` 是否把 `isPrisonBreak` 置 1 并发出去（会动账号状态，需用户同意）。同一账号在未越狱设备上走同一入口仍是最终对照，但需要第二台设备。

**详见**：`alipaydiag/analysis.md`、`llmdoc/reference/alipaydiag-detection-vectors.md`。

---

## 已解决，不要按旧记录重开

下面这些在旧文档里仍留着「仍未知」「未解决」的字样，但后续轮次已经解决了。读到时按这里理解：

| 旧记录 | 状态 |
|---|---|
| `abcbypass/analysis.md` 的「未解决」四条（第二条检测路径、GCD 定时器杀死、longjmp 后 UI、SDK 生命周期） | 2026-08-21 重写后作废。最终方案是纯 ObjC swizzle `-[DTFrameworkInterface initRiskManage]`，从源头消除 native exit |
| `lianjiabypass/analysis.md` 第 13 轮的「仍未知」（权限修正后能否存活、高 CPU 来源） | 第 14 轮完成，链家与贝壳都能进主界面稳定运行 |
| `icbcbypass/analysis.md:713`「触摸问题与 hitTest 无关，未解决」 | 1.1.0 的速率限制修复后，3.0.80～3.0.90 已验证触摸正常 |
| `llmdoc/reference/simtouch-technical-decisions.md` 第 10 节「新 notification 回调从不触发（原因不明）」 | 改用 `BB_CMD_NOTIFY` 的 `phase` 字段复用单通道，功能已发布。原因仍未查明，但不阻塞任何功能 |
| `llmdoc/reference/simtouch-technical-decisions.md` 第 13 节「系统手势均不触发」 | 根因是 iOS gesture arbiter 校验投递路径，已改用 SpringBoard 私有 API，设计如此，不是缺口 |
| `hsbc-hk-detection-vectors.md:300`「镜像列表从哪来，目前还没查明」 | Round 5 已答：读 dyld 的内存结构，不走任何接口。第 337 行之后是新结论 |
| `bmwbypass/analysis.md:33`「BMW 具体调用哪个入口」 | Round 1 起已确认只调 `amIJailbroken` 与 `amIReverseEngineered` |
