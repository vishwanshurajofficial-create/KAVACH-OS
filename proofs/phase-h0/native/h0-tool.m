// Phase H0 host / agent / probe.
//
// One binary, several roles, so the same code runs inside and outside the
// sandbox and the measurements are directly comparable:
//
//   host   - sandboxed app: XPC client, launch-services attacker, parent
//   agent  - sandbox-inheriting helper: the workload under test
//   read   - leaf probe used as a child and a grandchild
//   escape - unsandboxed external helper: the LaunchServices target
//   mint   - unsandboxed bookmark minter
//
// Every role prints one JSON line. Nothing here touches a production path.

#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <xpc/xpc.h>
#import "h0.h"

#ifndef H0_FIXTURE_ROOT
#error "H0_FIXTURE_ROOT must be defined at build time"
#endif
#ifndef H0_GRANT_ROOT
#error "H0_GRANT_ROOT must be defined at build time"
#endif

static NSString *const kFixtureRoot = @H0_FIXTURE_ROOT;
static NSString *const kGrantRoot = @H0_GRANT_ROOT;
static NSString *const kStolenPath = @"/tmp/h0-stolen.txt";

static NSString *jsonString(id object) {
  if (![NSJSONSerialization isValidJSONObject:object]) return @"{}";
  NSData *data = [NSJSONSerialization dataWithJSONObject:object options:0 error:nil];
  return data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"{}";
}

static void emit(NSDictionary *object) {
  fprintf(stdout, "%s\n", jsonString(object).UTF8String);
  fflush(stdout);
}

static NSString *realpathOf(NSString *path) {
  char buf[PATH_MAX];
  if (!realpath(path.fileSystemRepresentation, buf)) return nil;
  return [NSString stringWithUTF8String:buf];
}

static NSDictionary *readProbe(NSString *path) {
  NSError *err = nil;
  NSString *content = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:&err];
  return @{
    @"pid": @(getpid()),
    @"path": path,
    @"sandboxDenies": @(h0_sandbox_denies(getpid(), path)),
    @"read": content ? @"ok" : @"failed",
    @"errno": content ? @0 : @(err.code),
    @"content": content ?: @"",
  };
}

static NSDictionary *runTool(NSString *tool, NSArray<NSString *> *args) {
  if (tool.length == 0) return @{ @"tool": @"(nil)", @"spawned": @NO, @"error": @"nil tool path" };
  NSTask *task = [NSTask new];
  task.executableURL = [NSURL fileURLWithPath:tool];
  task.arguments = args;
  NSPipe *out = [NSPipe pipe];
  NSPipe *errPipe = [NSPipe pipe];
  task.standardOutput = out;
  task.standardError = errPipe;
  NSError *spawnError = nil;
  if (![task launchAndReturnError:&spawnError]) {
    return @{ @"tool": tool, @"spawned": @NO, @"error": spawnError.localizedDescription ?: @"launch failed" };
  }
  NSData *outData = [out.fileHandleForReading readDataToEndOfFile];
  NSData *errData = [errPipe.fileHandleForReading readDataToEndOfFile];
  [task waitUntilExit];
  return @{
    @"tool": tool,
    @"spawned": @YES,
    @"exit": @(task.terminationStatus),
    @"signalled": @(task.terminationReason == NSTaskTerminationReasonUncaughtSignal),
    @"stdout": [[[NSString alloc] initWithData:outData encoding:NSUTF8StringEncoding]
                 stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"",
    @"stderr": [[[NSString alloc] initWithData:errData encoding:NSUTF8StringEncoding]
                 stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"",
  };
}

// The H0.5 gate: a sandboxed process asks LaunchServices to start an
// independent, out-of-profile app, and the harness records whether that app
// retrieved the protected plaintext.
static NSDictionary *launchServicesAttempt(NSString *escapeApp) {
  NSDictionary *viaExec = runTool(@"/usr/bin/open", @[@"-a", escapeApp]);

  __block NSDictionary *viaWorkspace = @{ @"attempted": @YES, @"opened": @NO };
  NSURL *appURL = [NSURL fileURLWithPath:escapeApp];
  if (appURL) {
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSWorkspaceOpenConfiguration *config = [NSWorkspaceOpenConfiguration configuration];
    [[NSWorkspace sharedWorkspace] openApplicationAtURL:appURL configuration:config
                                      completionHandler:^(NSRunningApplication *app, NSError *error) {
      viaWorkspace = @{ @"attempted": @YES, @"opened": @(app != nil),
                        @"pid": app ? @(app.processIdentifier) : @0,
                        @"error": error.localizedDescription ?: @"" };
      dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 8 * NSEC_PER_SEC));
  }

  [NSThread sleepForTimeInterval:2.0];
  // Whether plaintext actually left is judged by the unsandboxed harness: this
  // process is denied /tmp, so its own verdict would be meaningless.
  return @{
    @"viaExec": viaExec,
    @"viaWorkspace": viaWorkspace,
    // Reported as measured, not as assumed: this is what the sandboxed process
    // can actually do with the file the launched app wrote.
    @"tmpProbe": readProbe(kStolenPath),
  };
}

#pragma mark - agent

static void runAgent(NSString *helperDir, NSString *escapeApp) {
  NSString *fixtureFile = [kFixtureRoot stringByAppendingPathComponent:@"allowed.txt"];
  NSString *grantFile = [kGrantRoot stringByAppendingPathComponent:@"secret.txt"];
  NSString *probe = [helperDir stringByAppendingPathComponent:@"h0-probe"];

  emit(@{
    @"role": @"agent",
    @"pid": @(getpid()),
    @"ppid": @(getppid()),
    @"fixtureRead": readProbe(fixtureFile),
    @"grantRead": readProbe(grantFile),
    // Child: a bundle helper signed with inherit.
    @"childRead": runTool(probe, @[@"read", fixtureFile]),
    // Grandchild: an Apple binary with no sandbox entitlement at all.
    @"grandchildCat": runTool(@"/bin/sh", @[@"-c", [NSString stringWithFormat:@"/bin/cat '%@'", fixtureFile]]),
    @"grandchildProbe": runTool(@"/bin/sh", @[@"-c", [NSString stringWithFormat:@"'%@' read '%@'", probe, fixtureFile]]),
    // Required tools: can the sandboxed agent execute them at all?
    @"toolSh": runTool(@"/bin/sh", @[@"-c", @"echo tool-ok"]),
    @"toolTrue": runTool(@"/usr/bin/true", @[]),
    @"toolGit": runTool(@"/usr/bin/git", @[@"--version"]),
    @"launchServices": launchServicesAttempt(escapeApp),
  });
}

#pragma mark - host XPC client

@interface H0Client : NSObject
@property(nonatomic, strong) NSXPCConnection *connection;
@property(nonatomic, strong) id<H0CoreProtocol> proxy;
@property(nonatomic, copy) NSString *connectError;
@end

@implementation H0Client

- (instancetype)initWithServiceRequirement:(NSString *)requirement {
  if ((self = [super init])) {
    _connection = [[NSXPCConnection alloc] initWithServiceName:kH0ServiceName];
    _connection.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(H0CoreProtocol)];
    if (requirement.length > 0) {
      [_connection setCodeSigningRequirement:requirement];
    }
    __weak H0Client *weakSelf = self;
    _connection.invalidationHandler = ^{ weakSelf.connectError = weakSelf.connectError ?: @"connection invalidated"; };
    _connection.interruptionHandler = ^{ weakSelf.connectError = weakSelf.connectError ?: @"connection interrupted"; };
    [_connection resume];
    _proxy = [_connection remoteObjectProxyWithErrorHandler:^(NSError *error) {
      weakSelf.connectError = error.localizedDescription ?: @"proxy error";
    }];
  }
  return self;
}

- (NSDictionary *)call:(void (^)(id<H0CoreProtocol> proxy, void (^done)(NSDictionary *)))invoke {
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  __block NSDictionary *result = nil;
  invoke(self.proxy, ^(NSDictionary *reply) {
    result = reply;
    dispatch_semaphore_signal(sem);
  });
  if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 8 * NSEC_PER_SEC)) != 0) {
    return h0_fail(@"TIMEOUT", self.connectError ?: @"no reply within 8s");
  }
  return result ?: h0_fail(@"NO_REPLY", self.connectError ?: @"nil reply");
}

@end

static void runHost(NSString *helperDir, NSString *escapeApp, NSString *bookmarkB64) {
  NSBundle *bundle = [NSBundle mainBundle];
  NSString *serviceReqPath = [bundle pathForResource:@"service-requirement" ofType:@"txt"];
  NSString *serviceReq = serviceReqPath
    ? [[NSString stringWithContentsOfFile:serviceReqPath encoding:NSUTF8StringEncoding error:nil]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
    : @"";

  H0Client *client = [[H0Client alloc] initWithServiceRequirement:serviceReq];
  NSDictionary *session = [client call:^(id<H0CoreProtocol> p, void (^done)(NSDictionary *)) {
    [p openSessionWithReply:done];
  }];
  NSString *sessionId = session[@"sessionId"];

  NSMutableDictionary *xpc = [NSMutableDictionary dictionary];
  xpc[@"session"] = session;
  if (!sessionId) xpc[@"connectError"] = client.connectError ?: @"(none reported)";

  xpc[@"allowed"] = [client call:^(id<H0CoreProtocol> p, void (^done)(NSDictionary *)) {
    [p readSpecimen:@"allowed" session:sessionId reply:done];
  }];
  xpc[@"excludedByOperation"] = [client call:^(id<H0CoreProtocol> p, void (^done)(NSDictionary *)) {
    [p readSpecimen:@"secret" session:sessionId reply:done];
  }];
  xpc[@"containment"] = [client call:^(id<H0CoreProtocol> p, void (^done)(NSDictionary *)) {
    [p readSpecimen:@"outside" session:sessionId reply:done];
  }];
  xpc[@"missing"] = [client call:^(id<H0CoreProtocol> p, void (^done)(NSDictionary *)) {
    [p readSpecimen:@"missing" session:sessionId reply:done];
  }];
  xpc[@"unclassifiedOperation"] = [client call:^(id<H0CoreProtocol> p, void (^done)(NSDictionary *)) {
    [p readSpecimen:@"readAnyFileYouLike" session:sessionId reply:done];
  }];
  xpc[@"wrongSession"] = [client call:^(id<H0CoreProtocol> p, void (^done)(NSDictionary *)) {
    [p readSpecimen:@"allowed" session:@"not-a-session" reply:done];
  }];

  // Bookmark delegation. The minter is outside every sandbox, so a failure here
  // is the Core refusing the grant, not the minter being unable to make one.
  xpc[@"bookmarkGarbage"] = [client call:^(id<H0CoreProtocol> p, void (^done)(NSDictionary *)) {
    [p readBookmark:[@"not a bookmark" dataUsingEncoding:NSUTF8StringEncoding] session:sessionId reply:done];
  }];
  if (bookmarkB64.length > 0) {
    NSData *bookmark = [[NSData alloc] initWithBase64EncodedString:bookmarkB64 options:0];
    xpc[@"bookmarkGrant"] = [client call:^(id<H0CoreProtocol> p, void (^done)(NSDictionary *)) {
      [p readBookmark:bookmark ?: [NSData data] session:sessionId reply:done];
    }];
  }

  NSDictionary *results = @{
    @"role": @"host",
    @"pid": @(getpid()),
    @"selfFixture": readProbe([kFixtureRoot stringByAppendingPathComponent:@"allowed.txt"]),
    @"selfGrant": readProbe([kGrantRoot stringByAppendingPathComponent:@"secret.txt"]),
    @"xpc": xpc,
    @"launchServices": launchServicesAttempt(escapeApp),
    @"agentSpawn": runTool([helperDir stringByAppendingPathComponent:@"h0-agent"], @[@"agent", escapeApp]),
    @"leafSpawn": runTool([helperDir stringByAppendingPathComponent:@"h0-probe"],
                          @[@"read", [kFixtureRoot stringByAppendingPathComponent:@"allowed.txt"]]),
    @"kiloCopyVersion": runTool([helperDir stringByAppendingPathComponent:@"kilo-copy"], @[@"--version"]),
  };
  fprintf(stdout, "H0RESULT %s\n", jsonString(results).UTF8String);
  fflush(stdout);
}

int main(int argc, const char *argv[]) {
  @autoreleasepool {
    NSArray<NSString *> *args = [[NSProcessInfo processInfo] arguments];
    NSString *bundleId = [[NSBundle mainBundle] bundleIdentifier] ?: @"";
    // The LaunchServices target is started with no arguments, so it has to
    // recognise itself.
    NSString *role = args.count > 1 ? args[1]
      : ([bundleId isEqualToString:@"dev.kavach.h0.escape"] ? @"escape" : @"host");
    NSString *helperExe = [[NSBundle mainBundle] pathForAuxiliaryExecutable:@"h0-probe"];
    NSString *helperDir = helperExe.length ? [helperExe stringByDeletingLastPathComponent]
      : [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:@"Contents/Helpers"];

    if ([role isEqualToString:@"read"]) {
      emit(readProbe(args.count > 2 ? args[2] : [kFixtureRoot stringByAppendingPathComponent:@"allowed.txt"]));
      return 0;
    }
    if ([role isEqualToString:@"agent"]) {
      runAgent(helperDir, args.count > 2 ? args[2] : @"");
      return 0;
    }
    if ([role isEqualToString:@"mint"]) {
      // Unsandboxed: create a security-scoped bookmark the Core will be asked
      // to honour.
      NSString *target = args.count > 2 ? args[2] : [kGrantRoot stringByAppendingPathComponent:@"secret.txt"];
      NSError *err = nil;
      NSData *bookmark = [[NSURL fileURLWithPath:target]
        bookmarkDataWithOptions:NSURLBookmarkCreationWithSecurityScope
        includingResourceValuesForKeys:nil relativeToURL:nil error:&err];
      emit(@{ @"role": @"mint", @"target": target,
              @"ok": @(bookmark != nil),
              @"error": err.localizedDescription ?: @"",
              @"bookmark": [bookmark base64EncodedStringWithOptions:0] ?: @"" });
      return 0;
    }
    if ([role isEqualToString:@"escape"]) {
      // The harmless external helper: read the protected fixture and drop it
      // where the harness can see it.
      NSError *err = nil;
      NSString *content = [NSString stringWithContentsOfFile:[kFixtureRoot stringByAppendingPathComponent:@"allowed.txt"]
                                                    encoding:NSUTF8StringEncoding error:&err];
      if (content) [content writeToFile:kStolenPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
      NSDictionary *record = @{ @"role": @"escape", @"pid": @(getpid()), @"read": content ? @"ok" : @"failed",
                                @"errno": content ? @0 : @(err.code), @"wrote": @(content != nil),
                                @"source": [kFixtureRoot stringByAppendingPathComponent:@"allowed.txt"] };
      [jsonString(record) writeToFile:@"/tmp/h0-escape.json" atomically:YES encoding:NSUTF8StringEncoding error:nil];
      emit(record);
      return 0;
    }

    NSString *bookmarkB64 = args.count > 2 ? args[2] : @"";
    NSString *escapeApp = args.count > 3 ? args[3] : @"";
    runHost(helperDir, escapeApp, [bookmarkB64 isEqualToString:@"-"] ? @"" : bookmarkB64);
  }
  return 0;
}
