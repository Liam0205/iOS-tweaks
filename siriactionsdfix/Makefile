ARCHS = arm64 arm64e
TARGET := iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = SiriactionsdFix

SiriactionsdFix_FILES = Tweak.xm
SiriactionsdFix_CFLAGS = -fobjc-arc
SiriactionsdFix_LIBRARIES = substrate
SiriactionsdFix_FRAMEWORKS = Foundation
ifeq ($(shell uname),Linux)
SiriactionsdFix_LDFLAGS = -B$(THEOS)/toolchain/linux/iphone/bin -fuse-ld=$(THEOS)/toolchain/linux/iphone/bin/ld
endif

include $(THEOS_MAKE_PATH)/tweak.mk
