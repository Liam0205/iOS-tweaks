# boringsslcertfix 端到端验证工具

用于在设备上验证 `BoringSSLCertFix` 是否挡住 CVE-2026-114015。iOS 上没有 `log` 命令，抓不到 tweak 的 `os_log`，所以验证方式是行为对照：在设备上起一个把畸形叶证书拼到真实证书链前面的 CONNECT 代理，再用走代理的 `NSURLSession` 客户端访问真实 HTTPS 站点。

- `mitm/`：小型 CONNECT 代理（Go）。对每个 CONNECT 目标先连真实站点的 443，取其证书链；另生成一张攻击者自签证书，只保留 TBSCertificate（去掉 `signatureAlgorithm` 和 `signatureValue`）作为畸形叶证书，把 `[畸形叶证书, 真实证书链...]` 作为服务端证书链完成 TLS 握手，握手成功后回一个 `200 MITM-OK`。
- `client.m`：链接 Foundation 的命令行客户端，用 `connectionProxyDictionary` 把 HTTP/HTTPS 指向本机代理，请求指定 URL。链接 Foundation 会带上 Security.framework，从而满足 tweak 的 Filter 条件。
- `probe.c`：打印进程里 Security 的 bundle 是否可见、已加载镜像里有没有 `BoringSSLCertFix` / `TweakInject` / `ellekit`，用来确认注入。
- `cc-ios.sh`：Go cgo 构建 iOS 目标用的 clang 包装脚本（`GOOS=ios` 必须用外部链接）。里面默认的 `THEOS`、SDK、`LD_LIBRARY_PATH` 路径按本机环境写死，换机器时用环境变量覆盖。

## 构建

以下命令都在仓库根目录执行，先 `export THEOS=/home/safe/theos`。Linux 交叉编译链接器需要用 `ld.orig`，原因见 `llmdoc/guides/build-deploy.md` 和 `llmdoc/reference/simtouch-technical-decisions.md` §20。

```bash
# 代理（GOOS=darwin 的纯 Go 二进制在 iOS 上会因平台标记和 CoreFoundation 路径被 dyld 拒绝，必须走 cgo + ios 目标）
cd boringsslcertfix/tools/mitm
GOOS=ios GOARCH=arm64 CGO_ENABLED=1 CC=$(pwd)/../cc-ios.sh go build -o mitm-ios .
ldid -S mitm-ios
cd ..

# 客户端（arm64 或 arm64e 都可以；arm64e 用来覆盖 ptrauth 切片）
env LD_LIBRARY_PATH="/var/tmp/ldshim:/home/linuxbrew/.linuxbrew/lib" \
  $THEOS/toolchain/linux/iphone/bin/clang -target arm64e-apple-ios15.0 \
  -isysroot $THEOS/sdks/iPhoneOS16.5.sdk \
  -B$THEOS/toolchain/linux/iphone/bin \
  -fuse-ld=$THEOS/toolchain/linux/iphone/bin/ld.orig \
  -fobjc-arc -framework Foundation client.m -o client
ldid -S client

# 注入探测
env LD_LIBRARY_PATH="/var/tmp/ldshim:/home/linuxbrew/.linuxbrew/lib" \
  $THEOS/toolchain/linux/iphone/bin/clang -target arm64e-apple-ios15.0 \
  -isysroot $THEOS/sdks/iPhoneOS16.5.sdk \
  -B$THEOS/toolchain/linux/iphone/bin \
  -fuse-ld=$THEOS/toolchain/linux/iphone/bin/ld.orig \
  -framework Security -framework CoreFoundation probe.c -o probe
ldid -S probe
```

## 运行

设备上的 `/tmp` 是 `private/var/tmp` 的符号链接，实测从那里启动会被系统直接 SIGKILL；放到 `/var/jb/tmp/t/` 下运行。测试完删掉这个目录。

```bash
scp -P <port> mitm-ios client probe mobile@localhost:/var/jb/tmp/t/
ssh -p <port> mobile@localhost 'bash -s' <<'EOF'
cd /var/jb/tmp/t
chmod +x mitm-ios client probe
./probe                      # 应看到 BoringSSLCertFix.dylib 在镜像列表里
./mitm-ios -addr 127.0.0.1:18463 > mitm.log 2>&1 &
MPID=$!
sleep 1
./client 18463 https://www.apple.com/
kill $MPID
cat mitm.log
EOF
```

`client` 的用法是 `./client <端口> [URL]`，默认请求 `https://example.com/`。

- 装了 tweak：客户端报 `NSURLErrorDomain -1202`（certificate is invalid），代理日志出现 `handshake error ... tls: unknown certificate`。
- `sudo dpkg -r page.0x01.boringsslcertfix` 卸载后再跑：客户端拿到 `OK status=200 len=8`，代理由此记录 `handshake OK ... (malformed chain accepted)`，说明畸形叶证书被跳过、真实证书链被接受，原漏洞在本机可复现。测完用 `dpkg -i` 把 deb 装回去。

`example.com` 在本机测试时 Go 侧连接偶尔超时（IPv6 线路问题），换 `https://www.apple.com/`、`https://www.baidu.com/`、`https://www.icloud.com/` 都稳定。
