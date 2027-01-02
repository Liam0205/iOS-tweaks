#import <Foundation/Foundation.h>
#import <objc/message.h>
#include <stdio.h>

@interface NSXPCConnection (Private)
- (instancetype)initWithMachServiceName:(NSString *)name options:(NSUInteger)options;
@end

@class FPSandboxingURLWrapper;
@protocol HDVoiceShortcuts <NSObject>
- (void)getVoiceShortcutsWithCompletion:(void (^)(NSArray *shortcuts, NSError *error))completion;
- (void)resolveBookmarkData:(NSData *)data
                 completion:(void (^)(FPSandboxingURLWrapper *wrapper, NSData *bookmark, NSError *error))completion;
@end

static NSString *describeError(NSError *e) {
    if (!e) return @"(nil)";
    return [NSString stringWithFormat:@"%@ code=%ld userInfo=%@", e.domain, (long)e.code, e.userInfo];
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    @autoreleasepool {
        NSXPCConnection *conn = ((id (*)(id, SEL, NSString *, NSUInteger))objc_msgSend)(
            [NSXPCConnection alloc], NSSelectorFromString(@"initWithMachServiceName:options:"),
            @"com.apple.siri.VoiceShortcuts.xpc", 0);
        printf("conn=%p\n", conn);
        if (!conn) return 1;
        conn.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(HDVoiceShortcuts)];
        conn.invalidationHandler = ^{ printf("INVALIDATED\n"); };
        conn.interruptionHandler = ^{ printf("INTERRUPTED\n"); };
        [conn resume];
        id<HDVoiceShortcuts> proxy = [conn remoteObjectProxyWithErrorHandler:^(NSError *e) {
            printf("PROXY_ERROR %s\n", describeError(e).UTF8String);
        }];
        printf("proxy=%p\n", proxy);

        __block BOOL done = NO;
        [proxy getVoiceShortcutsWithCompletion:^(NSArray *shortcuts, NSError *error) {
            printf("getVoiceShortcuts count=%lu error=%s\n",
                   (unsigned long)shortcuts.count, describeError(error).UTF8String);
            done = YES;
        }];
        for (int i = 0; i < 50 && !done; i++) {
            [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.1]];
        }
        if (!done) printf("getVoiceShortcuts timeout\n");

        // Make a benign bookmark for a temp file.
        NSString *path = @"/var/jb/tmp/xpcprobe_target.txt";
        [@"hello" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSError *berr = nil;
        NSData *bm = [[NSURL fileURLWithPath:path] bookmarkDataWithOptions:0
                                           includingResourceValuesForKeys:nil
                                                            relativeToURL:nil
                                                                      error:&berr];
        printf("bookmark len=%lu err=%s\n", (unsigned long)bm.length, describeError(berr).UTF8String);
        if (bm) {
            done = NO;
            [proxy resolveBookmarkData:bm completion:^(FPSandboxingURLWrapper *wrapper,
                                                       NSData *bookmark, NSError *error) {
                printf("resolveBookmarkData wrapper=%p bookmark=%lu error=%s\n",
                       wrapper, (unsigned long)bookmark.length, describeError(error).UTF8String);
                if (wrapper) {
                    id wobj = (id)wrapper;
                    printf("  wrapper desc=%s\n", [wobj description].UTF8String);
                    @try {
                        id u = [wobj valueForKey:@"url"];
                        printf("  wrapper.url=%s\n", [[u description] UTF8String]);
                        id sc = [wobj valueForKey:@"scope"];
                        printf("  wrapper.scope=%s len=%lu\n",
                               [[sc description] UTF8String], (unsigned long)[sc length]);
                    } @catch (NSException *ex) {
                        printf("  kvc exception %s\n", ex.reason.UTF8String);
                    }
                }
                done = YES;
            }];
            for (int i = 0; i < 50 && !done; i++) {
                [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.1]];
            }
            if (!done) printf("resolveBookmarkData timeout\n");
        }
        [conn invalidate];
    }
    return 0;
}
