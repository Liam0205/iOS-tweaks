#import <Foundation/Foundation.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int port = argc > 1 ? atoi(argv[1]) : 18463;
    @autoreleasepool {
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.timeoutIntervalForRequest = 15;
        cfg.connectionProxyDictionary = @{
            @"HTTPEnable": @1, @"HTTPProxy": @"127.0.0.1", @"HTTPPort": @(port),
            @"HTTPSEnable": @1, @"HTTPSProxy": @"127.0.0.1", @"HTTPSPort": @(port),
        };
        NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg delegate:nil delegateQueue:nil];
        __block int done = 0;
        NSString *urlStr = argc > 2 ? [NSString stringWithUTF8String:argv[2]] : @"https://example.com/";
        NSURL *url = [NSURL URLWithString:urlStr];
        NSURLSessionDataTask *task = [session dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            if (err) {
                printf("ERROR domain=%s code=%ld desc=%s\n", err.domain.UTF8String, (long)err.code, err.localizedDescription.UTF8String);
            } else {
                NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
                printf("OK status=%ld len=%lu\n", (long)hr.statusCode, (unsigned long)data.length);
            }
            done = 1;
        }];
        [task resume];
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:20];
        while (!done && [deadline timeIntervalSinceNow] > 0) {
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.1]];
        }
        if (!done) printf("TIMEOUT\n");
        [session finishTasksAndInvalidate];
    }
    return 0;
}
