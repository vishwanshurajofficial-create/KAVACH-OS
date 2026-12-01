// Phase H0 shared protocol and probes.
//
// Everything here is a proof fixture: synthetic roots, synthetic sentinels, no
// production path. The two sides talk over a nested XPC service inside the host
// bundle, and every reply is a dictionary so the harness can record exactly
// what happened rather than what was expected.

#import <Foundation/Foundation.h>

// Private libsystem entry point. Used to ask the kernel what it thinks of a
// pid's sandbox, so a denial is attributed to the sandbox and not to a missing
// file or a bad path.
extern int sandbox_check(pid_t pid, const char *operation, int filter_type, ...);
#define H0_SB_FILTER_PATH 1

// Seatbelt matches the canonical path, so /tmp must be asked about as
// /private/tmp or the answer is a false negative. `realpath` requires the file
// to exist; resolving symlinks does not.
static inline int h0_sandbox_denies(pid_t pid, NSString *path) {
  NSString *canonical = [path stringByResolvingSymlinksInPath];
  return sandbox_check(pid, "file-read-data", H0_SB_FILTER_PATH, canonical.fileSystemRepresentation);
}

@protocol H0CoreProtocol
// Identity of the Core process plus a Core-assigned session. No caller input
// determines either value.
- (void)openSessionWithReply:(void (^)(NSDictionary *reply))reply;

// The only read operation. `kind` is a closed enum, never a path.
- (void)readSpecimen:(NSString *)kind
             session:(NSString *)session
               reply:(void (^)(NSDictionary *reply))reply;

// Delegated access: the bookmark is resolved by the Core, checked for
// containment, and used only for the duration of this call.
- (void)readBookmark:(NSData *)bookmark
             session:(NSString *)session
               reply:(void (^)(NSDictionary *reply))reply;
@end

static NSString *const kH0ServiceName = @"dev.kavach.h0.core3";

static NSDictionary *h0_fail(NSString *code, NSString *detail) {
  return @{ @"ok": @NO, @"code": code, @"detail": detail ?: @"" };
}

static NSDictionary *h0_ok(NSDictionary *fields) {
  NSMutableDictionary *reply = [@{ @"ok": @YES } mutableCopy];
  [reply addEntriesFromDictionary:fields ?: @{}];
  return reply;
}
