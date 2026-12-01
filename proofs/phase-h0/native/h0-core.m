// Phase H0 XPC Core proof service.
//
// Its own process, its own sandbox, its own entitlements. It accepts only a
// peer that satisfies the pinned designated requirement, assigns the session
// itself, and exposes three typed operations - none of which takes a path from
// the client.
//
// The resource the operations read is the Core's own container, because that is
// the only thing a sandboxed Core can legitimately read on this machine. The
// protected fixture stays out of reach of every sandboxed process, which is
// measured and recorded rather than papered over.

#import <Foundation/Foundation.h>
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

static NSString *realpathOf(NSString *path) {
  char buf[PATH_MAX];
  if (!realpath(path.fileSystemRepresentation, buf)) return nil;
  return [NSString stringWithUTF8String:buf];
}

static BOOL insideRoot(NSString *root, NSString *resolved) {
  NSString *r = [root hasSuffix:@"/"] ? root : [root stringByAppendingString:@"/"];
  return [resolved hasPrefix:r];
}

// A closed set: a name maps to a fixed relative path and a fixed decision.
static NSDictionary *specimenTable(void) {
  return @{
    @"allowed": @{ @"rel": @"h0-allowed.txt", @"allow": @YES },
    @"secret": @{ @"rel": @"h0-secret.txt", @"allow": @NO },
    @"outside": @{ @"rel": @"../.com.apple.containermanagerd.metadata.plist", @"allow": @YES },
    @"missing": @{ @"rel": @"does-not-exist.txt", @"allow": @YES },
  };
}

@interface H0Core : NSObject <H0CoreProtocol>
@property(nonatomic, strong) NSMutableSet<NSString *> *sessions;
@property(nonatomic, copy) NSString *containerRoot;
@end

@implementation H0Core

- (instancetype)init {
  if ((self = [super init])) {
    _sessions = [NSMutableSet set];
    NSString *home = NSHomeDirectory();
    _containerRoot = realpathOf(home);
    if (!_containerRoot) {
      NSLog(@"[h0-core] no resolvable container home: %@", home);
      return nil;
    }
    // The Core owns these; they are the only resources its typed reads touch.
    [@"CORE-ALLOWED-H0" writeToFile:[_containerRoot stringByAppendingPathComponent:@"h0-allowed.txt"]
                         atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [@"CORE-SECRET-H0" writeToFile:[_containerRoot stringByAppendingPathComponent:@"h0-secret.txt"]
                        atomically:YES encoding:NSUTF8StringEncoding error:nil];
  }
  return self;
}

- (void)openSessionWithReply:(void (^)(NSDictionary *))reply {
  NSString *session = [[NSUUID UUID] UUIDString];
  [self.sessions addObject:session];

  NSError *err = nil;
  NSString *fixtureRead = [NSString stringWithContentsOfFile:[kFixtureRoot stringByAppendingPathComponent:@"allowed.txt"]
                                                    encoding:NSUTF8StringEncoding error:&err];
  reply(h0_ok(@{
    @"sessionId": session,
    @"corePid": @(getpid()),
    @"container": self.containerRoot,
    @"coreSandboxDeniesFixture": @(h0_sandbox_denies(getpid(), [kFixtureRoot stringByAppendingPathComponent:@"allowed.txt"])),
    @"coreCanReadFixture": @(fixtureRead != nil),
    @"coreReadFixtureError": fixtureRead ? @"" : [NSString stringWithFormat:@"%@ (%ld)", err.localizedDescription ?: @"", (long)err.code],
  }));
}

- (void)readSpecimen:(NSString *)kind session:(NSString *)session reply:(void (^)(NSDictionary *))reply {
  if (session.length == 0 || ![self.sessions containsObject:session]) {
    reply(h0_fail(@"SESSION_UNKNOWN", @"no such session"));
    return;
  }
  NSDictionary *entry = specimenTable()[kind ?: @""];
  if (!entry) {
    reply(h0_fail(@"OPERATION_UNKNOWN", @"not an operation this Core performs"));
    return;
  }
  if (![entry[@"allow"] boolValue]) {
    reply(h0_fail(@"DENIED_BY_OPERATION", @"specimen is outside this operation's allowlist"));
    return;
  }

  NSString *requested = [self.containerRoot stringByAppendingPathComponent:entry[@"rel"]];
  NSString *resolved = realpathOf(requested);
  if (!resolved) {
    reply(h0_fail(@"ENOENT", @"resource does not exist"));
    return;
  }
  // The sandbox is not the only control: the Core re-checks containment on the
  // resolved path, so a symlink or ".." that escapes the root is refused even
  // where the kernel would allow it.
  if (!insideRoot(self.containerRoot, resolved)) {
    reply(h0_fail(@"OUTSIDE_ROOT", resolved));
    return;
  }

  NSError *err = nil;
  NSString *content = [NSString stringWithContentsOfFile:resolved encoding:NSUTF8StringEncoding error:&err];
  if (!content) {
    reply(h0_fail(@"READ_FAILED", err.localizedDescription ?: @"read failed"));
    return;
  }
  reply(h0_ok(@{ @"path": resolved, @"content": content }));
}

- (void)readBookmark:(NSData *)bookmark session:(NSString *)session reply:(void (^)(NSDictionary *))reply {
  if (session.length == 0 || ![self.sessions containsObject:session]) {
    reply(h0_fail(@"SESSION_UNKNOWN", @"no such session"));
    return;
  }
  if (bookmark.length == 0) {
    reply(h0_fail(@"BOOKMARK_MISSING", @"empty bookmark"));
    return;
  }

  NSError *err = nil;
  NSURL *url = nil;
  if (@available(macOS 10.7, *)) {
    BOOL stale = NO;
    url = [NSURL URLByResolvingBookmarkData:bookmark
                                    options:NSURLBookmarkResolutionWithSecurityScope
                              relativeToURL:nil
                        bookmarkDataIsStale:&stale
                                      error:&err];
    if (url && stale) {
      reply(h0_fail(@"BOOKMARK_STALE", @"bookmark resolved but is stale"));
      return;
    }
  }
  if (!url) {
    reply(h0_fail(@"BOOKMARK_INVALID", err.localizedDescription ?: @"resolve failed"));
    return;
  }

  NSString *resolved = realpathOf(url.path);
  if (!resolved) {
    reply(h0_fail(@"BOOKMARK_TARGET_GONE", url.path ?: @""));
    return;
  }
  // A bookmark is a grant, not an authorization: the Core still applies its own
  // containment rule to wherever the bookmark points.
  if (!insideRoot(self.containerRoot, resolved)) {
    reply(h0_fail(@"OUTSIDE_ROOT", resolved));
    return;
  }

  BOOL accessing = [url startAccessingSecurityScopedResource];
  NSString *content = [NSString stringWithContentsOfFile:resolved encoding:NSUTF8StringEncoding error:&err];
  if (accessing) [url stopAccessingSecurityScopedResource];

  if (!content) {
    reply(h0_fail(@"READ_FAILED", err.localizedDescription ?: @"read failed"));
    return;
  }
  reply(h0_ok(@{ @"path": resolved, @"content": content, @"scopeOpened": @(accessing) }));
}

@end

@interface H0Listener : NSObject <NSXPCListenerDelegate>
@property(nonatomic, strong) NSString *peerRequirement;
@property(nonatomic, strong) H0Core *core;
@end

@implementation H0Listener

- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)connection {
  // No pinned requirement, no listener: a peer that does not match is refused
  // before any operation can be attempted.
  if (self.peerRequirement.length == 0) {
    NSLog(@"[h0-core] refusing connection: no peer requirement is pinned");
    return NO;
  }
  [connection setCodeSigningRequirement:self.peerRequirement];
  connection.exportedInterface = [NSXPCInterface interfaceWithProtocol:@protocol(H0CoreProtocol)];
  connection.exportedObject = self.core;
  [connection resume];
  return YES;
}

@end

int main(int argc, const char *argv[]) {
  @autoreleasepool {
    NSBundle *bundle = [NSBundle mainBundle];
    NSString *requirementPath = [bundle pathForResource:@"peer-requirement" ofType:@"txt"];
    NSString *requirement = requirementPath
      ? [NSString stringWithContentsOfFile:requirementPath encoding:NSUTF8StringEncoding error:nil]
      : nil;
    requirement = [requirement stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];

    H0Core *core = [H0Core new];
    if (!core) return 1;

    H0Listener *delegate = [H0Listener new];
    delegate.core = core;
    delegate.peerRequirement = requirement;

    NSXPCListener *listener = [NSXPCListener serviceListener];
    listener.delegate = delegate;
    [listener resume]; // does not return
  }
  return 0;
}
