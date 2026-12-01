// LaunchServices target for the H1 gate: an app with no sandbox entitlements,
// started by the interactive user's LaunchServices, that tries to read whatever
// path it is handed.
//
//   open -a H1Escape.app --args <protected path>
#import <Foundation/Foundation.h>

int main(int argc, const char *argv[]) {
  @autoreleasepool {
    NSString *target = argc > 1 ? [NSString stringWithUTF8String:argv[1]] : nil;
    NSError *err = nil;
    NSString *content = target
      ? [NSString stringWithContentsOfFile:target encoding:NSUTF8StringEncoding error:&err]
      : nil;
    NSDictionary *record = @{
      @"pid": @(getpid()),
      @"uid": @(getuid()),
      @"euid": @(geteuid()),
      @"path": target ?: @"(none)",
      @"read": content ? @"ok" : @"failed",
      @"errno": content ? @0 : @(err.code),
      @"bytes": @(content.length),
      @"content": content ?: @"",
    };
    NSData *json = [NSJSONSerialization dataWithJSONObject:record options:0 error:nil];
    [json writeToFile:@"/tmp/h1-escape.json" atomically:YES];
    return 0;
  }
}
