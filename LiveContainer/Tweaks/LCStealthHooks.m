//
//  LCStealthHooks.m
//  LiveContainerShared
//
//  In-process stealth hardening:
//   - proc_pidpath, proc_name, getprogname, sysctl(KERN_PROC_PID)
//   - NSProcessInfo.environment sanitization
//   - dladdr image-name masking
//   - Guest entitlement & code-signing emulation (SecTask*, csops, csops_audittoken)
//

@import Foundation;
@import ObjectiveC;
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <libkern/OSByteOrder.h>
#import "../../litehook/src/litehook.h"
#import "../LCMachOUtils.h"
#import "../utils.h"
#import "Tweaks.h"

#ifndef CS_OPS_STATUS
#define CS_OPS_STATUS 0
#endif
#ifndef CS_OPS_ENTITLEMENTS_BLOB
#define CS_OPS_ENTITLEMENTS_BLOB 7
#endif
#ifndef CS_OPS_DER_ENTITLEMENTS_BLOB
#define CS_OPS_DER_ENTITLEMENTS_BLOB 16
#endif
#ifndef CS_OPS_IDENTITY
#define CS_OPS_IDENTITY 11
#endif
#ifndef CS_OPS_TEAMID
#define CS_OPS_TEAMID 14
#endif

#ifndef CS_VALID
#define CS_VALID 0x00000001
#endif
#ifndef CS_ADHOC
#define CS_ADHOC 0x00000002
#endif
#ifndef CS_GET_TASK_ALLOW
#define CS_GET_TASK_ALLOW 0x00000004
#endif
#ifndef CS_DEBUGGED
#define CS_DEBUGGED 0x10000000
#endif
#ifndef P_TRACED
#define P_TRACED 0x00000800
#endif

static NSString *gGuestExecPath = nil;
static NSString *gGuestBundlePath = nil;
static NSString *gGuestProcessName = nil;
static NSString *gGuestBundleId = nil;
static NSString *gGuestTeamId = nil;
static NSString *gGuestEntitlementsXML = nil;
static NSDictionary *gGuestEntitlements = nil;
static char gGuestPrognameBuf[256] = {0};
static char gGuestBundlePathBuf[PATH_MAX] = {0};

#pragma mark - Process & Path Hooks

static int (*orig_proc_pidpath)(int pid, void *buffer, uint32_t buffersize) = NULL;
static int (*orig_proc_name)(int pid, void *buffer, uint32_t buffersize) = NULL;
static const char *(*orig_getprogname)(void) = getprogname;
static char *(*orig_getenv)(const char *name) = getenv;
static int (*orig_dladdr)(const void *addr, Dl_info *info) = NULL;
static __thread bool gInDladdrHook = false;

static bool lc_is_hidden_env_key(const char *name) {
    if (!name) return false;
    return strncmp(name, "LC_", 3) == 0 ||
           strncmp(name, "LP_", 3) == 0 ||
           strcmp(name, "DYLD_INSERT_LIBRARIES") == 0 ||
           strcmp(name, "DYLD_FRAMEWORK_PATH") == 0 ||
           strcmp(name, "DYLD_LIBRARY_PATH") == 0;
}

static bool lc_caller_is_guest(void *callerAddr) {
    if (gGuestBundlePathBuf[0] == '\0' || !orig_dladdr || !callerAddr) return false;
    Dl_info ci;
    if (orig_dladdr(callerAddr, &ci) != 0 && ci.dli_fname) {
        return strstr(ci.dli_fname, gGuestBundlePathBuf) != NULL;
    }
    return false;
}

static char *hook_getenv(const char *name) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.stealthProcessAndPaths && lc_is_hidden_env_key(name)) {
        // Positive check: ONLY hide LC_*/LP_*/DYLD_* from callers inside the guest app bundle.
        // Never interfere with TweakLoader, SideStoreSupport, LiveContainerShared, or Apple frameworks.
        if (lc_caller_is_guest(__builtin_return_address(0))) {
            return NULL;
        }
    }
    return orig_getenv ? orig_getenv(name) : NULL;
}

static int hook_proc_pidpath(int pid, void *buffer, uint32_t buffersize) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.stealthProcessAndPaths && pid == getpid() && gGuestExecPath.length > 0 && buffer && buffersize > 0) {
        const char *p = gGuestExecPath.fileSystemRepresentation;
        size_t len = strlcpy((char *)buffer, p, buffersize);
        return (int)(len < buffersize ? len : buffersize - 1);
    }
    return orig_proc_pidpath ? orig_proc_pidpath(pid, buffer, buffersize) : -1;
}

static int hook_proc_name(int pid, void *buffer, uint32_t buffersize) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.stealthProcessAndPaths && pid == getpid() && gGuestProcessName.length > 0 && buffer && buffersize > 0) {
        const char *p = gGuestProcessName.UTF8String;
        size_t len = strlcpy((char *)buffer, p, buffersize);
        return (int)(len < buffersize ? len : buffersize - 1);
    }
    return orig_proc_name ? orig_proc_name(pid, buffer, buffersize) : -1;
}

static const char *hook_getprogname(void) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.stealthProcessAndPaths && gGuestPrognameBuf[0] != '\0') {
        return gGuestPrognameBuf;
    }
    return orig_getprogname ? orig_getprogname() : "";
}

bool LCStealthHandleSysctlProc(int *name, u_int namelen, void *oldp, size_t *oldlenp) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled || !cfg.stealthProcessAndPaths) return false;
    if (!name || namelen < 4 || !oldp || !oldlenp) return false;
    if (name[0] != CTL_KERN || name[1] != KERN_PROC || name[2] != KERN_PROC_PID) return false;
    if (name[3] != getpid()) return false;
    if (*oldlenp < sizeof(struct kinfo_proc)) return false;

    struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
    kp->kp_proc.p_flag &= ~P_TRACED;
    if (gGuestPrognameBuf[0] != '\0') {
        strlcpy(kp->kp_proc.p_comm, gGuestPrognameBuf, sizeof(kp->kp_proc.p_comm));
    }
    return true;
}

static bool lc_path_exposes_host(const char *path) {
    if (!path) return false;
    return strstr(path, "LiveContainer") != NULL ||
           strstr(path, "LiveProcess") != NULL ||
           strstr(path, "TweakLoader") != NULL ||
           strstr(path, "CydiaSubstrate") != NULL ||
           strstr(path, "SideStoreSupport") != NULL;
}

static int hook_dladdr(const void *addr, Dl_info *info) {
    if (!orig_dladdr || gInDladdrHook) {
        return 0;
    }
    gInDladdrHook = true;
    int ret = orig_dladdr(addr, info);
    gInDladdrHook = false;
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (ret != 0 && info && info->dli_fname && cfg.enabled && cfg.stealthHideLiveContainer) {
        if (lc_path_exposes_host(info->dli_fname)) {
            info->dli_fname = "/usr/lib/libSystem.B.dylib";
        }
    }
    return ret;
}

@implementation NSProcessInfo (LCPrivacyStealth)

- (NSDictionary<NSString *, NSString *> *)lcpriv_environment {
    NSDictionary<NSString *, NSString *> *orig = [self lcpriv_environment];
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled || !cfg.stealthProcessAndPaths || !orig) {
        return orig;
    }
    NSMutableDictionary<NSString *, NSString *> *clean = [orig mutableCopy];
    NSArray<NSString *> *keys = [clean allKeys];
    for (NSString *k in keys) {
        if ([k hasPrefix:@"LC_"] ||
            [k hasPrefix:@"LP_"] ||
            [k isEqualToString:@"DYLD_INSERT_LIBRARIES"] ||
            [k isEqualToString:@"DYLD_FRAMEWORK_PATH"] ||
            [k isEqualToString:@"DYLD_LIBRARY_PATH"]) {
            [clean removeObjectForKey:k];
        }
    }
    return [clean copy];
}

@end

#pragma mark - Entitlements & Code Signing Hooks

static CFTypeRef (*orig_SecTaskCopyValueForEntitlement)(void *task, CFStringRef entitlement, CFErrorRef *error) = NULL;
static CFDictionaryRef (*orig_SecTaskCopyValuesForEntitlements)(void *task, CFArrayRef entitlements, CFErrorRef *error) = NULL;
static CFStringRef (*orig_SecTaskCopySigningIdentifier)(void *task, CFErrorRef *error) = NULL;
static CFStringRef (*orig_SecTaskCopyTeamIdentifier)(void *task, CFErrorRef *error) = NULL;
static int (*orig_csops)(pid_t pid, unsigned int ops, void *useraddr, size_t usersize) = csops;
static int (*orig_csops_audittoken)(pid_t pid, unsigned int ops, void *useraddr, size_t usersize, audit_token_t *token) = csops_audittoken;

static CFTypeRef hook_SecTaskCopyValueForEntitlement(void *task, CFStringRef entitlement, CFErrorRef *error) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofEntitlementsAndSigning && entitlement &&
        lc_caller_is_guest(__builtin_return_address(0))) {
        NSString *key = (__bridge NSString *)entitlement;
        if ([key isEqualToString:@"get-task-allow"]) {
            if (error) *error = NULL;
            return CFRetain(kCFBooleanFalse);
        }
        id val = gGuestEntitlements[key];
        if (val) {
            if (error) *error = NULL;
            return CFBridgingRetain(val);
        }
        // Do not fall through to LiveContainer's host entitlements for guest callers
        if (gGuestEntitlements.count > 0) {
            if (error) *error = NULL;
            return NULL;
        }
    }
    return orig_SecTaskCopyValueForEntitlement ? orig_SecTaskCopyValueForEntitlement(task, entitlement, error) : NULL;
}

static CFDictionaryRef hook_SecTaskCopyValuesForEntitlements(void *task, CFArrayRef entitlements, CFErrorRef *error) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofEntitlementsAndSigning && entitlements && gGuestEntitlements.count > 0 &&
        lc_caller_is_guest(__builtin_return_address(0))) {
        if (error) *error = NULL;
        NSMutableDictionary *out = [NSMutableDictionary dictionary];
        NSArray *keys = (__bridge NSArray *)entitlements;
        for (id k in keys) {
            if (![k isKindOfClass:NSString.class]) continue;
            NSString *ks = (NSString *)k;
            if ([ks isEqualToString:@"get-task-allow"]) {
                out[ks] = @NO;
            } else if (gGuestEntitlements[ks]) {
                out[ks] = gGuestEntitlements[ks];
            }
        }
        return (CFDictionaryRef)CFBridgingRetain([out copy]);
    }
    return orig_SecTaskCopyValuesForEntitlements ? orig_SecTaskCopyValuesForEntitlements(task, entitlements, error) : NULL;
}

static CFStringRef hook_SecTaskCopySigningIdentifier(void *task, CFErrorRef *error) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofEntitlementsAndSigning && gGuestBundleId.length > 0 &&
        lc_caller_is_guest(__builtin_return_address(0))) {
        if (error) *error = NULL;
        return (CFStringRef)CFBridgingRetain(gGuestBundleId);
    }
    return orig_SecTaskCopySigningIdentifier ? orig_SecTaskCopySigningIdentifier(task, error) : NULL;
}

static CFStringRef hook_SecTaskCopyTeamIdentifier(void *task, CFErrorRef *error) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofEntitlementsAndSigning && gGuestTeamId.length > 0 &&
        lc_caller_is_guest(__builtin_return_address(0))) {
        if (error) *error = NULL;
        return (CFStringRef)CFBridgingRetain(gGuestTeamId);
    }
    return orig_SecTaskCopyTeamIdentifier ? orig_SecTaskCopyTeamIdentifier(task, error) : NULL;
}

static int lc_write_cs_blob(uint32_t magic, const void *payload, size_t payloadLen, void *useraddr, size_t usersize) {
    size_t totalLen = 8 + payloadLen;
    if (!useraddr || usersize < 8) {
        errno = ERANGE;
        return -1;
    }
    uint32_t hdr[2];
    hdr[0] = OSSwapHostToBigInt32(magic);
    hdr[1] = OSSwapHostToBigInt32((uint32_t)totalLen);
    memcpy(useraddr, hdr, 8);
    if (usersize < totalLen) {
        errno = ERANGE;
        return -1;
    }
    if (payload && payloadLen > 0) {
        memcpy((uint8_t *)useraddr + 8, payload, payloadLen);
    }
    return 0;
}

static int lc_handle_csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize, int origRet) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled || !cfg.spoofEntitlementsAndSigning) return origRet;
    if (pid != 0 && pid != getpid()) return origRet;

    if (ops == CS_OPS_STATUS && origRet == 0 && useraddr && usersize >= sizeof(uint32_t)) {
        uint32_t flags = *(uint32_t *)useraddr;
        flags |= CS_VALID;
        flags &= ~(CS_DEBUGGED | CS_GET_TASK_ALLOW | CS_ADHOC);
        *(uint32_t *)useraddr = flags;
        return 0;
    }
    if (ops == CS_OPS_IDENTITY && gGuestBundleId.length > 0) {
        const char *bid = gGuestBundleId.UTF8String;
        return lc_write_cs_blob(0xfade0c02, bid, strlen(bid) + 1, useraddr, usersize);
    }
    if (ops == CS_OPS_TEAMID && gGuestTeamId.length > 0) {
        const char *tid = gGuestTeamId.UTF8String;
        return lc_write_cs_blob(0xfade0c03, tid, strlen(tid) + 1, useraddr, usersize);
    }
    if (ops == CS_OPS_ENTITLEMENTS_BLOB && gGuestEntitlementsXML.length > 0) {
        NSData *xmlData = [gGuestEntitlementsXML dataUsingEncoding:NSUTF8StringEncoding];
        return lc_write_cs_blob(0xfade7171, xmlData.bytes, xmlData.length, useraddr, usersize);
    }
    if (ops == CS_OPS_DER_ENTITLEMENTS_BLOB) {
        // Hide host LiveContainer DER entitlements; callers fall back cleanly to CS_OPS_ENTITLEMENTS_BLOB
        errno = ENOENT;
        return -1;
    }
    return origRet;
}

static int hook_csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize) {
    int ret = orig_csops(pid, ops, useraddr, usersize);
    return lc_handle_csops(pid, ops, useraddr, usersize, ret);
}

static int hook_csops_audittoken(pid_t pid, unsigned int ops, void *useraddr, size_t usersize, audit_token_t *token) {
    int ret = orig_csops_audittoken(pid, ops, useraddr, usersize, token);
    return lc_handle_csops(pid, ops, useraddr, usersize, ret);
}

static void lc_load_guest_entitlements(NSString *guestBundlePath) {
    NSDictionary *appInfo = NSUserDefaults.guestAppInfo;
    NSString *xml = [appInfo[@"LCOriginalEntitlementsXML"] isKindOfClass:NSString.class]
        ? appInfo[@"LCOriginalEntitlementsXML"] : nil;

    if (xml.length == 0 && gGuestExecPath.length > 0) {
        NSString *extracted = getExecutableEntitlementXML(gGuestExecPath);
        if ([extracted containsString:@"<plist"]) {
            xml = extracted;
        }
    }

    NSMutableDictionary *parsed = [NSMutableDictionary dictionary];
    if (xml.length > 0 && [xml containsString:@"<plist"]) {
        NSData *xmlData = [xml dataUsingEncoding:NSUTF8StringEncoding];
        id plist = [NSPropertyListSerialization propertyListWithData:xmlData options:0 format:NULL error:nil];
        if ([plist isKindOfClass:NSDictionary.class]) {
            [parsed addEntriesFromDictionary:(NSDictionary *)plist];
        }
    }

    // Derive team identifier & application-identifier cleanly
    NSString *teamId = [parsed[@"com.apple.developer.team-identifier"] isKindOfClass:NSString.class]
        ? parsed[@"com.apple.developer.team-identifier"] : nil;
    if (teamId.length == 0 && [parsed[@"application-identifier"] isKindOfClass:NSString.class]) {
        NSString *appId = parsed[@"application-identifier"];
        NSRange dot = [appId rangeOfString:@"."];
        if (dot.location != NSNotFound && dot.location > 0) {
            teamId = [appId substringToIndex:dot.location];
        }
    }
    if (teamId.length == 0) {
        // Deterministic realistic 10-char Apple Team ID derived from guest bundle ID
        static const char kTeamChars[] = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
        uint64_t h = 14695981039346656037ULL;
        const char *s = (gGuestBundleId.length > 0 ? gGuestBundleId : @"com.apple.app").UTF8String;
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            h ^= (uint64_t)(*p);
            h *= 1099511628211ULL;
        }
        char tidBuf[11] = {0};
        for (int i = 0; i < 10; i++) {
            h ^= h >> 30; h *= 0xBF58476D1CE4E5B9ULL; h ^= h >> 27;
            tidBuf[i] = kTeamChars[h % (sizeof(kTeamChars) - 1)];
        }
        teamId = @(tidBuf);
    }
    gGuestTeamId = teamId;

    if (gGuestBundleId.length > 0) {
        NSString *existingAppId = [parsed[@"application-identifier"] isKindOfClass:NSString.class]
            ? parsed[@"application-identifier"] : nil;
        if (existingAppId.length == 0 || [existingAppId.lowercaseString containsString:@"livecontainer"]) {
            parsed[@"application-identifier"] = [NSString stringWithFormat:@"%@.%@", teamId, gGuestBundleId];
        }
        if (!parsed[@"com.apple.developer.team-identifier"]) {
            parsed[@"com.apple.developer.team-identifier"] = teamId;
        }
    }
    // Scrub any host LiveContainer identifiers from array entitlements
    for (NSString *arrKey in @[@"keychain-access-groups", @"com.apple.security.application-groups"]) {
        if ([parsed[arrKey] isKindOfClass:NSArray.class]) {
            NSMutableArray *filtered = [NSMutableArray array];
            for (id item in (NSArray *)parsed[arrKey]) {
                if ([item isKindOfClass:NSString.class]) {
                    NSString *lc = [(NSString *)item lowercaseString];
                    if ([lc containsString:@"livecontainer"] ||
                        [lc containsString:@"sidestore"] ||
                        [lc containsString:@"altstore"]) {
                        continue;
                    }
                }
                [filtered addObject:item];
            }
            parsed[arrKey] = filtered;
        }
    }
    parsed[@"get-task-allow"] = @NO;

    gGuestEntitlements = [parsed copy];
    NSData *rebuiltXML = [NSPropertyListSerialization dataWithPropertyList:gGuestEntitlements
                                                                    format:NSPropertyListXMLFormat_v1_0
                                                                   options:0
                                                                     error:nil];
    if (rebuiltXML) {
        gGuestEntitlementsXML = [[NSString alloc] initWithData:rebuiltXML encoding:NSUTF8StringEncoding];
    } else if (xml.length > 0) {
        gGuestEntitlementsXML = xml;
    }
    (void)guestBundlePath;
}

#pragma mark - Initialization

void LCStealthHooksInit(NSString *guestBundlePath, NSString *guestHomePath) {
    (void)guestHomePath;
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled) return;

    NSBundle *mainBundle = NSBundle.mainBundle;
    gGuestBundlePath = guestBundlePath ?: mainBundle.bundlePath ?: @"";
    gGuestExecPath = mainBundle.executablePath ?: @"";
    gGuestBundleId = NSUserDefaults.lcGuestAppId ?: mainBundle.bundleIdentifier ?: @"";
    gGuestProcessName = mainBundle.infoDictionary[@"CFBundleExecutable"] ?: gGuestExecPath.lastPathComponent ?: @"App";
    strlcpy(gGuestPrognameBuf, gGuestProcessName.UTF8String, sizeof(gGuestPrognameBuf));
    if (gGuestBundlePath.length > 0) {
        strlcpy(gGuestBundlePathBuf, gGuestBundlePath.fileSystemRepresentation, sizeof(gGuestBundlePathBuf));
    }

    // Resolve real dladdr pointer BEFORE rebinding so compiler cannot constant-fold calls into GOT stubs
    orig_dladdr = (int (*)(const void *, Dl_info *))dlsym(RTLD_DEFAULT, "dladdr");

    if (cfg.stealthProcessAndPaths) {
        orig_proc_pidpath = dlsym(RTLD_DEFAULT, "proc_pidpath");
        if (orig_proc_pidpath) {
            litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, orig_proc_pidpath, hook_proc_pidpath, nil);
        }
        orig_proc_name = dlsym(RTLD_DEFAULT, "proc_name");
        if (orig_proc_name) {
            litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, orig_proc_name, hook_proc_name, nil);
        }
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, getprogname, hook_getprogname, nil);
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, getenv, hook_getenv, nil);
        swizzle(NSProcessInfo.class, @selector(environment), @selector(lcpriv_environment));
        Class runtimeProcCls = [NSProcessInfo.processInfo class];
        if (runtimeProcCls && runtimeProcCls != NSProcessInfo.class) {
            Method origEnv = class_getInstanceMethod(runtimeProcCls, @selector(environment));
            Method baseEnv = class_getInstanceMethod(NSProcessInfo.class, @selector(environment));
            if (origEnv && baseEnv && origEnv != baseEnv) {
                class_addMethod(runtimeProcCls, @selector(lcpriv_environment), method_getImplementation(origEnv), method_getTypeEncoding(origEnv));
                method_setImplementation(origEnv, method_getImplementation(baseEnv));
            }
        }
    }

    if (cfg.stealthHideLiveContainer && orig_dladdr) {
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, orig_dladdr, hook_dladdr, nil);
    }

    if (cfg.spoofEntitlementsAndSigning) {
        lc_load_guest_entitlements(guestBundlePath);

        orig_SecTaskCopyValueForEntitlement = dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
        if (orig_SecTaskCopyValueForEntitlement) {
            litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, orig_SecTaskCopyValueForEntitlement, hook_SecTaskCopyValueForEntitlement, nil);
        }
        orig_SecTaskCopyValuesForEntitlements = dlsym(RTLD_DEFAULT, "SecTaskCopyValuesForEntitlements");
        if (orig_SecTaskCopyValuesForEntitlements) {
            litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, orig_SecTaskCopyValuesForEntitlements, hook_SecTaskCopyValuesForEntitlements, nil);
        }
        orig_SecTaskCopySigningIdentifier = dlsym(RTLD_DEFAULT, "SecTaskCopySigningIdentifier");
        if (orig_SecTaskCopySigningIdentifier) {
            litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, orig_SecTaskCopySigningIdentifier, hook_SecTaskCopySigningIdentifier, nil);
        }
        orig_SecTaskCopyTeamIdentifier = dlsym(RTLD_DEFAULT, "SecTaskCopyTeamIdentifier");
        if (orig_SecTaskCopyTeamIdentifier) {
            litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, orig_SecTaskCopyTeamIdentifier, hook_SecTaskCopyTeamIdentifier, nil);
        }
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, csops, hook_csops, nil);
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, csops_audittoken, hook_csops_audittoken, nil);
    }
}
