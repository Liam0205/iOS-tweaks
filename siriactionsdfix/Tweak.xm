// SiriactionsdFix: restore the missing caller access check on
// -[VCVoiceShortcutManagerAccessWrapper resolveBookmarkData:completion:]
// in siriactionsd (hotd0g sandbox escape).

#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/log.h>

static os_log_t HDLog(void) {
    static os_log_t log;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        log = os_log_create("page.0x01.siriactionsdfix", "hook");
    });
    return log;
}

static BOOL HDAllowFileBookmarksAccess(id spec) {
    if (!spec) {
        return NO;
    }

    // Newer iOS versions ship the same check that resolveFilePath: uses.
    SEL fileBookmarks = NSSelectorFromString(@"allowFileBookmarksAccess");
    if ([spec respondsToSelector:fileBookmarks]) {
        return ((BOOL (*)(id, SEL))objc_msgSend)(spec, fileBookmarks);
    }

    // iOS 15/16 has no allowFileBookmarksAccess. The closest equivalent is the
    // unrestricted-access bit: com.apple.siri.VoiceShortcuts.xpc.
    SEL unrestricted = NSSelectorFromString(@"allowUnrestrictedAccess");
    if ([spec respondsToSelector:unrestricted]) {
        return ((BOOL (*)(id, SEL))objc_msgSend)(spec, unrestricted);
    }

    SEL entitlements = NSSelectorFromString(@"entitlements");
    if ([spec respondsToSelector:entitlements]) {
        long long mask = ((long long (*)(id, SEL))objc_msgSend)(spec, entitlements);
        return (mask & 1LL) != 0;
    }

    return NO;
}

static NSError *HDBookmarkAccessDeniedError(void) {
    SEL helper = NSSelectorFromString(@"vc_voiceShortcutErrorWithCode:reason:");
    Class errorClass = objc_getClass("NSError");
    if (errorClass && [(id)errorClass respondsToSelector:helper]) {
        return ((id (*)(id, SEL, NSInteger, NSString *))objc_msgSend)(
            (id)errorClass, helper, (NSInteger)1011, @"Access was denied");
    }
    return [NSError errorWithDomain:@"VCVoiceShortcutsErrorDomain"
                               code:1011
                           userInfo:@{NSLocalizedFailureReasonErrorKey: @"Access was denied"}];
}

%ctor {
    os_log(HDLog(), "tweak loaded");
}

%hook VCVoiceShortcutManagerAccessWrapper

- (void)resolveBookmarkData:(NSData *)bookmarkData
                 completion:(void (^)(id wrapper, NSData *bookmark, NSError *error))completion {
    id spec = ((id (*)(id, SEL))objc_msgSend)(self, NSSelectorFromString(@"accessSpecifier"));
    if (!HDAllowFileBookmarksAccess(spec)) {
        os_log_error(HDLog(), "denied resolveBookmarkData for client without bookmark access");
        if (completion) {
            completion(nil, nil, HDBookmarkAccessDeniedError());
        }
        return;
    }
    %orig;
}

%end
