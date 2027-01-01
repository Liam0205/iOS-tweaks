#!/bin/bash
# cgo cross-compile wrapper for Go binaries targeting iOS (required because
# GOOS=ios needs external linking). Override THEOS / SDK to match your host.
set -e
: "${THEOS:=/home/safe/theos}"
: "${IOS_SDK:=iPhoneOS16.5.sdk}"
export LD_LIBRARY_PATH="/var/tmp/ldshim:/home/linuxbrew/.linuxbrew/lib:$LD_LIBRARY_PATH"
exec "$THEOS/toolchain/linux/iphone/bin/clang" \
  -target arm64-apple-ios15.0 \
  -Wno-unused-command-line-argument \
  -isysroot "$THEOS/sdks/$IOS_SDK" \
  -B"$THEOS/toolchain/linux/iphone/bin" \
  -fuse-ld="$THEOS/toolchain/linux/iphone/bin/ld.orig" \
  "$@"
