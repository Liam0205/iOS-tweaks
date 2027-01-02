ARCHS = arm64 arm64e
TARGET := iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = hotd0g-fix

hotd0g-fix_FILES = Tweak.xm
hotd0g-fix_CFLAGS = -fobjc-arc
hotd0g-fix_LIBRARIES = substrate
hotd0g-fix_FRAMEWORKS = Foundation
ifeq ($(shell uname),Linux)
hotd0g-fix_LDFLAGS = -B$(THEOS)/toolchain/linux/iphone/bin -fuse-ld=$(THEOS)/toolchain/linux/iphone/bin/ld
endif

include $(THEOS_MAKE_PATH)/tweak.mk
