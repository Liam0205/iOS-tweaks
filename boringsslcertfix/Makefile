ARCHS = arm64 arm64e
TARGET := iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = BoringSSLCertFix

BoringSSLCertFix_FILES = Tweak.c
BoringSSLCertFix_CFLAGS = -fobjc-arc
BoringSSLCertFix_LIBRARIES = substrate
BoringSSLCertFix_FRAMEWORKS = CoreFoundation Security
ifeq ($(shell uname),Linux)
BoringSSLCertFix_LDFLAGS = -B$(THEOS)/toolchain/linux/iphone/bin -fuse-ld=$(THEOS)/toolchain/linux/iphone/bin/ld
endif

include $(THEOS_MAKE_PATH)/tweak.mk
