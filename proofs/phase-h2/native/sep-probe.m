// H2.2 custody probe: can an ad-hoc signed process create/use a Secure
// Enclave-backed key? SEP keys are gated on a code-signing entitlement, so the
// expected answer without a Developer ID is errSecMissingEntitlement (-34018).
#import <Foundation/Foundation.h>
#import <Security/Security.h>

static void report(const char *label, OSStatus status, CFErrorRef err) {
  NSMutableDictionary *out = [@{
    @"probe": [NSString stringWithUTF8String:label],
    @"status": @(status),
  } mutableCopy];
  if (err) {
    out[@"error"] = (__bridge_transfer NSString *)CFErrorCopyDescription(err);
    out[@"errorCode"] = @(CFErrorGetCode(err));
  }
  NSData *json = [NSJSONSerialization dataWithJSONObject:out options:0 error:nil];
  printf("%s\n", [[[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding] UTF8String]);
}

int main(void) {
  @autoreleasepool {
    if (getuid() != (uid_t)geteuid()) {
      fprintf(stderr, "unexpected euid\n");
    }

    NSData *tag = [@"dev.kavach.h2.sep.probe" dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *attrs = @{
      (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
      (__bridge id)kSecAttrKeySizeInBits: @256,
      (__bridge id)kSecAttrTokenID: (__bridge id)kSecAttrTokenIDSecureEnclave,
      (__bridge id)kSecPrivateKeyAttrs: @{
        (__bridge id)kSecAttrIsPermanent: @YES,
        (__bridge id)kSecAttrApplicationTag: tag,
      },
    };

    CFErrorRef err = NULL;
    SecKeyRef key = SecKeyCreateRandomKey((__bridge CFDictionaryRef)attrs, &err);
    report("secure-enclave-generate", key ? errSecSuccess : (err ? (OSStatus)CFErrorGetCode(err) : -1), err);
    if (err) CFRelease(err);
    if (!key) return 0;

    // Only reached if the entitlement is present: prove signing works too.
    CFErrorRef signErr = NULL;
    NSData *digest = [@"h2-probe" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sig = (__bridge_transfer NSData *)SecKeyCreateSignature(key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, (__bridge CFDataRef)digest, &signErr);
    report("secure-enclave-sign", sig ? errSecSuccess : (signErr ? (OSStatus)CFErrorGetCode(signErr) : -1), signErr);
    if (signErr) CFRelease(signErr);
    NSDictionary *del = @{
      (__bridge id)kSecClass: (__bridge id)kSecClassKey,
      (__bridge id)kSecAttrApplicationTag: tag,
    };
    SecItemDelete((__bridge CFDictionaryRef)del);
    CFRelease(key);
  }
  return 0;
}
