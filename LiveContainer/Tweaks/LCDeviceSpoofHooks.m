//
//  LCDeviceSpoofHooks.m
//  LiveContainerShared
//
//  Coherent device/hardware spoofing (UIDevice, NSProcessInfo, uname, sysctl,
//  MobileGestalt, Metal GPU), IDFA/ATT, and Locale/Timezone hooks.
//

@import Foundation;
@import UIKit;
@import ObjectiveC;
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <sys/utsname.h>
#include <sys/sysctl.h>
#import "../../litehook/src/litehook.h"
#import "../utils.h"
#import "Tweaks.h"

#pragma mark - Helpers

static BOOL lc_should_spoof_os_version(LCPrivacyRuntimeConfig *cfg) {
    return cfg.enabled && cfg.spoofDeviceProfile &&
           cfg.systemVersion.length > 0 && ![cfg.systemVersion isEqualToString:@"auto"];
}

static NSOperatingSystemVersion lc_parse_os_version(NSString *verStr) {
    NSOperatingSystemVersion ver = {18, 3, 1};
    NSArray<NSString *> *parts = [verStr componentsSeparatedByString:@"."];
    if (parts.count >= 1) ver.majorVersion = parts[0].integerValue;
    if (parts.count >= 2) ver.minorVersion = parts[1].integerValue;
    else ver.minorVersion = 0;
    if (parts.count >= 3) ver.patchVersion = parts[2].integerValue;
    else ver.patchVersion = 0;
    return ver;
}

static int lc_write_cstr_sysctl(const char *val, void *oldp, size_t *oldlenp) {
    if (!oldlenp) return -1;
    size_t needed = strlen(val) + 1;
    if (!oldp) {
        *oldlenp = needed;
        return 0;
    }
    if (*oldlenp < needed) {
        if (*oldlenp > 0) {
            memcpy(oldp, val, *oldlenp - 1);
            ((char *)oldp)[*oldlenp - 1] = '\0';
        }
        *oldlenp = needed;
        errno = ENOMEM;
        return -1;
    }
    memcpy(oldp, val, needed);
    *oldlenp = needed;
    return 0;
}

static int lc_write_u64_sysctl(uint64_t val, void *oldp, size_t *oldlenp) {
    if (!oldlenp) return -1;
    if (!oldp) {
        *oldlenp = sizeof(uint64_t);
        return 0;
    }
    if (*oldlenp >= sizeof(uint64_t)) {
        *(uint64_t *)oldp = val;
        *oldlenp = sizeof(uint64_t);
        return 0;
    } else if (*oldlenp == sizeof(uint32_t)) {
        *(uint32_t *)oldp = (uint32_t)val;
        return 0;
    }
    *oldlenp = sizeof(uint64_t);
    errno = ENOMEM;
    return -1;
}

static int lc_write_i32_sysctl(int32_t val, void *oldp, size_t *oldlenp) {
    if (!oldlenp) return -1;
    if (!oldp) {
        *oldlenp = sizeof(int32_t);
        return 0;
    }
    if (*oldlenp >= sizeof(int32_t)) {
        *(int32_t *)oldp = val;
        *oldlenp = sizeof(int32_t);
        return 0;
    }
    *oldlenp = sizeof(int32_t);
    errno = ENOMEM;
    return -1;
}

#pragma mark - uname / sysctl / sysctlbyname hooks

static int (*orig_uname)(struct utsname *) = uname;
static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = sysctl;
static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = sysctlbyname;

static int hook_uname(struct utsname *buf) {
    int ret = orig_uname(buf);
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (ret == 0 && buf && cfg.enabled && cfg.spoofDeviceProfile && cfg.spoofSysctlAndUname) {
        strlcpy(buf->sysname, "Darwin", sizeof(buf->sysname));
        if (cfg.deviceName.length > 0) {
            strlcpy(buf->nodename, cfg.deviceName.UTF8String, sizeof(buf->nodename));
        }
        if (lc_should_spoof_os_version(cfg) && cfg.darwinRelease.length > 0) {
            strlcpy(buf->release, cfg.darwinRelease.UTF8String, sizeof(buf->release));
            NSString *verStr = [NSString stringWithFormat:@"Darwin Kernel Version %@: root:xnu-11215.81.4~3/RELEASE_ARM64_T8130", cfg.darwinRelease];
            strlcpy(buf->version, verStr.UTF8String, sizeof(buf->version));
        }
        if (cfg.devicePresetId.length > 0) {
            strlcpy(buf->machine, cfg.devicePresetId.UTF8String, sizeof(buf->machine));
        }
    }
    return ret;
}

static int hook_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (name && !newp && cfg.enabled && cfg.spoofDeviceProfile && cfg.spoofSysctlAndUname) {
        if (strcmp(name, "hw.machine") == 0) {
            return lc_write_cstr_sysctl(cfg.devicePresetId.UTF8String, oldp, oldlenp);
        } else if (strcmp(name, "hw.model") == 0) {
            return lc_write_cstr_sysctl(cfg.hwModel.UTF8String, oldp, oldlenp);
        } else if (strcmp(name, "kern.osversion") == 0 && lc_should_spoof_os_version(cfg) && cfg.buildVersion.length > 0) {
            return lc_write_cstr_sysctl(cfg.buildVersion.UTF8String, oldp, oldlenp);
        } else if (strcmp(name, "kern.osproductversion") == 0 && lc_should_spoof_os_version(cfg)) {
            return lc_write_cstr_sysctl(cfg.systemVersion.UTF8String, oldp, oldlenp);
        } else if (strcmp(name, "kern.osrelease") == 0 && lc_should_spoof_os_version(cfg) && cfg.darwinRelease.length > 0) {
            return lc_write_cstr_sysctl(cfg.darwinRelease.UTF8String, oldp, oldlenp);
        } else if (strcmp(name, "kern.hostname") == 0) {
            return lc_write_cstr_sysctl(cfg.deviceName.UTF8String, oldp, oldlenp);
        } else if (strcmp(name, "kern.version") == 0 && lc_should_spoof_os_version(cfg) && cfg.darwinRelease.length > 0) {
            NSString *verStr = [NSString stringWithFormat:@"Darwin Kernel Version %@: root:xnu-11215.81.4~3/RELEASE_ARM64_T8130", cfg.darwinRelease];
            return lc_write_cstr_sysctl(verStr.UTF8String, oldp, oldlenp);
        } else if (strcmp(name, "hw.ncpu") == 0 ||
                   strcmp(name, "hw.activecpu") == 0 ||
                   strcmp(name, "hw.physicalcpu") == 0 ||
                   strcmp(name, "hw.physicalcpu_max") == 0 ||
                   strcmp(name, "hw.logicalcpu") == 0 ||
                   strcmp(name, "hw.logicalcpu_max") == 0) {
            return lc_write_i32_sysctl((int32_t)cfg.cpuCount, oldp, oldlenp);
        } else if (strcmp(name, "hw.memsize") == 0) {
            return lc_write_u64_sysctl(cfg.memoryBytes, oldp, oldlenp);
        }
    }
    return orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

static int hook_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (name && namelen >= 2 && !newp && cfg.enabled) {
        // Hardware & kernel sysctls
        if (cfg.spoofDeviceProfile && cfg.spoofSysctlAndUname) {
            if (name[0] == CTL_HW) {
                switch (name[1]) {
                    case HW_MACHINE:
                        return lc_write_cstr_sysctl(cfg.devicePresetId.UTF8String, oldp, oldlenp);
                    case HW_MODEL:
                        return lc_write_cstr_sysctl(cfg.hwModel.UTF8String, oldp, oldlenp);
                    case HW_NCPU:
                    case HW_AVAILCPU:
                        return lc_write_i32_sysctl((int32_t)cfg.cpuCount, oldp, oldlenp);
                    case HW_MEMSIZE:
                        return lc_write_u64_sysctl(cfg.memoryBytes, oldp, oldlenp);
                    default:
                        break;
                }
            } else if (name[0] == CTL_KERN) {
                switch (name[1]) {
                    case KERN_OSVERSION:
                        if (lc_should_spoof_os_version(cfg) && cfg.buildVersion.length > 0) {
                            return lc_write_cstr_sysctl(cfg.buildVersion.UTF8String, oldp, oldlenp);
                        }
                        break;
                    case KERN_OSRELEASE:
                        if (lc_should_spoof_os_version(cfg) && cfg.darwinRelease.length > 0) {
                            return lc_write_cstr_sysctl(cfg.darwinRelease.UTF8String, oldp, oldlenp);
                        }
                        break;
                    case KERN_HOSTNAME:
                        return lc_write_cstr_sysctl(cfg.deviceName.UTF8String, oldp, oldlenp);
                    case KERN_VERSION:
                        if (lc_should_spoof_os_version(cfg) && cfg.darwinRelease.length > 0) {
                            NSString *verStr = [NSString stringWithFormat:@"Darwin Kernel Version %@: root:xnu-11215.81.4~3/RELEASE_ARM64_T8130", cfg.darwinRelease];
                            return lc_write_cstr_sysctl(verStr.UTF8String, oldp, oldlenp);
                        }
                        break;
                    default:
                        break;
                }
            }
        }
    }

    int ret = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (ret == 0 && cfg.enabled && cfg.stealthProcessAndPaths && name && namelen >= 3 &&
        name[0] == CTL_KERN && name[1] == KERN_PROC) {
        LCStealthHandleSysctlProc(name, namelen, oldp, oldlenp);
    }
    return ret;
}

#pragma mark - MobileGestalt hooks

static CFTypeRef (*orig_MGCopyAnswer)(CFStringRef property) = NULL;
static CFTypeRef (*orig_MGCopyAnswerWithError)(CFStringRef property, int *error) = NULL;
static CFStringRef (*orig_MGGetStringAnswer)(CFStringRef property) = NULL;

static id lc_spoofed_gestalt_value(NSString *key) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!key || !cfg.enabled || !cfg.spoofDeviceProfile || !cfg.spoofMobileGestalt) return nil;

    if ([key isEqualToString:@"ProductType"] || [key isEqualToString:@"h9jDsbgj7xIVeIQ8S3/X3Q"]) {
        return cfg.devicePresetId;
    }
    if ([key isEqualToString:@"HardwareModel"] || [key isEqualToString:@"/YYygAofPDbhrwToVsXdeA"]) {
        return cfg.hwModel;
    }
    if ([key isEqualToString:@"DeviceName"] || [key isEqualToString:@"UserAssignedDeviceName"] ||
        [key isEqualToString:@"ivIu8YTDnBSrYv/SN4G8Ag"]) {
        return cfg.deviceName;
    }
    if ([key isEqualToString:@"ProductVersion"] || [key isEqualToString:@"mZfUC7qo4pURNhyMHZ62RQ"]) {
        return lc_should_spoof_os_version(cfg) ? cfg.systemVersion : nil;
    }
    if ([key isEqualToString:@"BuildVersion"] || [key isEqualToString:@"m+FD6mX8VTIwyWEZoHUEQg"]) {
        return (lc_should_spoof_os_version(cfg) && cfg.buildVersion.length > 0) ? cfg.buildVersion : nil;
    }
    if ([key isEqualToString:@"MarketingProductName"]) {
        return cfg.deviceDisplayName;
    }
    if ([key isEqualToString:@"DeviceClass"] || [key isEqualToString:@"+3Uf0Pm5F8Xy7Onyvko0vA"]) {
        return @"iPhone";
    }
    if ([key isEqualToString:@"UniqueDeviceID"] || [key isEqualToString:@"SerialNumber"] ||
        [key isEqualToString:@"nFRqKto/RuQAV1P+0/qkBA"] || [key isEqualToString:@"mlb-serial-number"]) {
        // Stable synthetic hex derived from container's spoofed IDFV
        return [cfg.spoofedIDFV stringByReplacingOccurrencesOfString:@"-" withString:@""];
    }
    if ([key isEqualToString:@"WifiAddress"] || [key isEqualToString:@"BluetoothAddress"] ||
        [key isEqualToString:@"EthernetMacAddress"]) {
        // Locally administered synthetic MAC derived from fingerprintSeed
        uint64_t s = cfg.fingerprintSeed;
        return [NSString stringWithFormat:@"%02x:%02x:%02x:%02x:%02x:%02x",
                (unsigned)(((s >> 0) & 0xFC) | 0x02),
                (unsigned)((s >> 8) & 0xFF),
                (unsigned)((s >> 16) & 0xFF),
                (unsigned)((s >> 24) & 0xFF),
                (unsigned)((s >> 32) & 0xFF),
                (unsigned)((s >> 40) & 0xFF)];
    }
    return nil;
}

static CFTypeRef hook_MGCopyAnswer(CFStringRef property) {
    id spoof = lc_spoofed_gestalt_value((__bridge NSString *)property);
    if (spoof) {
        return CFBridgingRetain(spoof);
    }
    return orig_MGCopyAnswer ? orig_MGCopyAnswer(property) : NULL;
}

static CFTypeRef hook_MGCopyAnswerWithError(CFStringRef property, int *error) {
    id spoof = lc_spoofed_gestalt_value((__bridge NSString *)property);
    if (spoof) {
        if (error) *error = 0;
        return CFBridgingRetain(spoof);
    }
    return orig_MGCopyAnswerWithError ? orig_MGCopyAnswerWithError(property, error) : NULL;
}

static CFStringRef hook_MGGetStringAnswer(CFStringRef property) {
    id spoof = lc_spoofed_gestalt_value((__bridge NSString *)property);
    if ([spoof isKindOfClass:NSString.class]) {
        return (CFStringRef)CFBridgingRetain(spoof);
    }
    return orig_MGGetStringAnswer ? orig_MGGetStringAnswer(property) : NULL;
}

#pragma mark - Metal GPU hook

static void *(*orig_MTLCreateSystemDefaultDevice)(void) = NULL;
static NSString *(*orig_MTLDevice_name)(id, SEL) = NULL;

static NSString *hook_MTLDevice_name(id self, SEL _cmd) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofDeviceProfile && cfg.spoofMetalGPU && cfg.gpuName.length > 0) {
        return cfg.gpuName;
    }
    return orig_MTLDevice_name ? orig_MTLDevice_name(self, _cmd) : @"Apple GPU";
}

static void *hook_MTLCreateSystemDefaultDevice(void) {
    void *rawDev = orig_MTLCreateSystemDefaultDevice ? orig_MTLCreateSystemDefaultDevice() : NULL;
    if (rawDev) {
        id dev = (__bridge id)rawDev;
        static dispatch_once_t onceToken;
        dispatch_once(&onceToken, ^{
            Class cls = [dev class];
            Method m = class_getInstanceMethod(cls, @selector(name));
            if (m) {
                orig_MTLDevice_name = (NSString *(*)(id, SEL))method_getImplementation(m);
                method_setImplementation(m, (IMP)hook_MTLDevice_name);
            }
        });
    }
    return rawDev;
}

#pragma mark - UIDevice & NSProcessInfo hooks

@implementation UIDevice (LCPrivacySpoof)

- (NSString *)lcpriv_name {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofDeviceProfile && cfg.deviceName.length > 0) {
        return cfg.deviceName;
    }
    return [self lcpriv_name];
}

- (NSString *)lcpriv_model {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofDeviceProfile) {
        return @"iPhone";
    }
    return [self lcpriv_model];
}

- (NSString *)lcpriv_localizedModel {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofDeviceProfile) {
        return @"iPhone";
    }
    return [self lcpriv_localizedModel];
}

- (NSString *)lcpriv_systemName {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofDeviceProfile) {
        return @"iOS";
    }
    return [self lcpriv_systemName];
}

- (NSString *)lcpriv_systemVersion {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (lc_should_spoof_os_version(cfg)) {
        return cfg.systemVersion;
    }
    return [self lcpriv_systemVersion];
}

- (NSUUID *)lcpriv_identifierForVendor {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofIDFV && cfg.spoofedIDFV.length > 0) {
        NSUUID *u = [[NSUUID alloc] initWithUUIDString:cfg.spoofedIDFV];
        if (u) return u;
    }
    return [self lcpriv_identifierForVendor];
}

@end

@implementation NSProcessInfo (LCPrivacySpoof)

- (NSOperatingSystemVersion)lcpriv_operatingSystemVersion {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (lc_should_spoof_os_version(cfg)) {
        return lc_parse_os_version(cfg.systemVersion);
    }
    return [self lcpriv_operatingSystemVersion];
}

- (NSString *)lcpriv_operatingSystemVersionString {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (lc_should_spoof_os_version(cfg)) {
        return [NSString stringWithFormat:@"Version %@ (Build %@)", cfg.systemVersion, cfg.buildVersion];
    }
    return [self lcpriv_operatingSystemVersionString];
}

- (NSUInteger)lcpriv_processorCount {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofDeviceProfile && cfg.cpuCount > 0) {
        return (NSUInteger)cfg.cpuCount;
    }
    return [self lcpriv_processorCount];
}

- (NSUInteger)lcpriv_activeProcessorCount {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofDeviceProfile && cfg.cpuCount > 0) {
        return (NSUInteger)cfg.cpuCount;
    }
    return [self lcpriv_activeProcessorCount];
}

- (unsigned long long)lcpriv_physicalMemory {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofDeviceProfile && cfg.memoryBytes > 0) {
        return cfg.memoryBytes;
    }
    return [self lcpriv_physicalMemory];
}

@end

#pragma mark - NSTimeZone & NSLocale hooks

static NSTimeZone *gSpoofedTimeZone = nil;
static NSLocale *gSpoofedLocale = nil;
static NSArray<NSString *> *gSpoofedLanguages = nil;

@implementation NSTimeZone (LCPrivacySpoof)

+ (NSTimeZone *)lcpriv_localTimeZone {
    if (gSpoofedTimeZone) return gSpoofedTimeZone;
    return [self lcpriv_localTimeZone];
}

+ (NSTimeZone *)lcpriv_systemTimeZone {
    if (gSpoofedTimeZone) return gSpoofedTimeZone;
    return [self lcpriv_systemTimeZone];
}

+ (NSTimeZone *)lcpriv_defaultTimeZone {
    if (gSpoofedTimeZone) return gSpoofedTimeZone;
    return [self lcpriv_defaultTimeZone];
}

@end

@implementation NSLocale (LCPrivacySpoof)

+ (NSLocale *)lcpriv_currentLocale {
    if (gSpoofedLocale) return gSpoofedLocale;
    return [self lcpriv_currentLocale];
}

+ (NSLocale *)lcpriv_autoupdatingCurrentLocale {
    if (gSpoofedLocale) return gSpoofedLocale;
    return [self lcpriv_autoupdatingCurrentLocale];
}

+ (NSArray<NSString *> *)lcpriv_preferredLanguages {
    if (gSpoofedLanguages) return gSpoofedLanguages;
    return [self lcpriv_preferredLanguages];
}

@end

#pragma mark - Late Class Hooks (AdSupport / AppTrackingTransparency)

static BOOL gAdSupportHooked = NO;
static BOOL gATTHooked = NO;
static NSUUID *(*orig_ASIdManager_advertisingIdentifier)(id, SEL) = NULL;
static BOOL (*orig_ASIdManager_isTrackingEnabled)(id, SEL) = NULL;
static NSUInteger (*orig_ATT_trackingAuthorizationStatus)(id, SEL) = NULL;

static NSUUID *hook_ASIdManager_advertisingIdentifier(id self, SEL _cmd) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofIDFA) {
        if ([cfg.idfaMode isEqualToString:@"zero"]) {
            return [[NSUUID alloc] initWithUUIDString:@"00000000-0000-0000-0000-000000000000"];
        } else if ([cfg.idfaMode isEqualToString:@"spoofed"] && cfg.spoofedIDFA.length > 0) {
            NSUUID *u = [[NSUUID alloc] initWithUUIDString:cfg.spoofedIDFA];
            if (u) return u;
        }
    }
    return orig_ASIdManager_advertisingIdentifier ? orig_ASIdManager_advertisingIdentifier(self, _cmd)
        : [[NSUUID alloc] initWithUUIDString:@"00000000-0000-0000-0000-000000000000"];
}

static BOOL hook_ASIdManager_isTrackingEnabled(id self, SEL _cmd) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.spoofIDFA) {
        if ([cfg.idfaMode isEqualToString:@"zero"]) return NO;
        if ([cfg.idfaMode isEqualToString:@"spoofed"]) return YES;
    }
    return orig_ASIdManager_isTrackingEnabled ? orig_ASIdManager_isTrackingEnabled(self, _cmd) : NO;
}

static NSUInteger hook_ATT_trackingAuthorizationStatus(id self, SEL _cmd) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.denyATTTracking) {
        return 2; // ATTrackingManagerAuthorizationStatusDenied
    }
    return orig_ATT_trackingAuthorizationStatus ? orig_ATT_trackingAuthorizationStatus(self, _cmd) : 2;
}

static void hook_ATT_requestTrackingAuthorization(id self, SEL _cmd, void (^completion)(NSUInteger status)) {
    (void)self; (void)_cmd;
    if (completion) {
        dispatch_async(dispatch_get_main_queue(), ^{
            completion(2); // ATTrackingManagerAuthorizationStatusDenied
        });
    }
}

void LCDeviceSpoofApplyLateClassHooks(void) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled) return;

    if (!gAdSupportHooked && cfg.spoofIDFA) {
        Class cls = objc_getClass("ASIdentifierManager");
        if (cls) {
            gAdSupportHooked = YES;
            Method mId = class_getInstanceMethod(cls, NSSelectorFromString(@"advertisingIdentifier"));
            if (mId) {
                orig_ASIdManager_advertisingIdentifier = (NSUUID *(*)(id, SEL))method_getImplementation(mId);
                method_setImplementation(mId, (IMP)hook_ASIdManager_advertisingIdentifier);
            }
            Method mEn = class_getInstanceMethod(cls, NSSelectorFromString(@"isAdvertisingTrackingEnabled"));
            if (mEn) {
                orig_ASIdManager_isTrackingEnabled = (BOOL (*)(id, SEL))method_getImplementation(mEn);
                method_setImplementation(mEn, (IMP)hook_ASIdManager_isTrackingEnabled);
            }
        }
    }

    if (!gATTHooked && cfg.denyATTTracking) {
        Class cls = objc_getClass("ATTrackingManager");
        if (cls) {
            gATTHooked = YES;
            Method mStatus = class_getClassMethod(cls, NSSelectorFromString(@"trackingAuthorizationStatus"));
            if (mStatus) {
                orig_ATT_trackingAuthorizationStatus = (NSUInteger (*)(id, SEL))method_getImplementation(mStatus);
                method_setImplementation(mStatus, (IMP)hook_ATT_trackingAuthorizationStatus);
            }
            Method mReq = class_getClassMethod(cls, NSSelectorFromString(@"requestTrackingAuthorizationWithCompletionHandler:"));
            if (mReq) {
                method_setImplementation(mReq, (IMP)hook_ATT_requestTrackingAuthorization);
            }
        }
    }
}

#pragma mark - Initialization

static void lc_swizzle_process_info_method(SEL origSel, SEL hookSel) {
    swizzle(NSProcessInfo.class, origSel, hookSel);
    Class runtimeCls = [NSProcessInfo.processInfo class];
    if (runtimeCls && runtimeCls != NSProcessInfo.class) {
        Method origM = class_getInstanceMethod(runtimeCls, origSel);
        Method baseM = class_getInstanceMethod(NSProcessInfo.class, origSel);
        if (origM && baseM && origM != baseM) {
            // Subclass (_NSSwiftProcessInfo on iOS 17+) overrides this selector; forward it to NSProcessInfo's swizzled IMP
            Method hookM = class_getInstanceMethod(NSProcessInfo.class, hookSel);
            if (hookM) {
                class_addMethod(runtimeCls, hookSel, method_getImplementation(origM), method_getTypeEncoding(origM));
                method_setImplementation(origM, method_getImplementation(baseM));
            }
        }
    }
}

void LCDeviceSpoofHooksInit(void) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled) return;

    // 1. UIDevice & NSProcessInfo (including _NSSwiftProcessInfo subclass on iOS 17+)
    if (cfg.spoofDeviceProfile) {
        swizzle(UIDevice.class, @selector(name), @selector(lcpriv_name));
        swizzle(UIDevice.class, @selector(model), @selector(lcpriv_model));
        swizzle(UIDevice.class, @selector(localizedModel), @selector(lcpriv_localizedModel));
        swizzle(UIDevice.class, @selector(systemName), @selector(lcpriv_systemName));
        swizzle(UIDevice.class, @selector(systemVersion), @selector(lcpriv_systemVersion));

        lc_swizzle_process_info_method(@selector(operatingSystemVersion), @selector(lcpriv_operatingSystemVersion));
        lc_swizzle_process_info_method(@selector(operatingSystemVersionString), @selector(lcpriv_operatingSystemVersionString));
        lc_swizzle_process_info_method(@selector(processorCount), @selector(lcpriv_processorCount));
        lc_swizzle_process_info_method(@selector(activeProcessorCount), @selector(lcpriv_activeProcessorCount));
        lc_swizzle_process_info_method(@selector(physicalMemory), @selector(lcpriv_physicalMemory));
    }

    if (cfg.spoofIDFV) {
        swizzle(UIDevice.class, @selector(identifierForVendor), @selector(lcpriv_identifierForVendor));
    }

    // 2. uname, sysctl, sysctlbyname (always rebind sysctl if either device or stealth needs it)
    if ((cfg.spoofDeviceProfile && cfg.spoofSysctlAndUname) || cfg.stealthProcessAndPaths) {
        if (cfg.spoofDeviceProfile && cfg.spoofSysctlAndUname) {
            litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, uname, hook_uname, nil);
            litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, sysctlbyname, hook_sysctlbyname, nil);
        }
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, sysctl, hook_sysctl, nil);
    }

    // 3. MobileGestalt (soft-loaded via dlopen/dlsym, zero hard link)
    if (cfg.spoofDeviceProfile && cfg.spoofMobileGestalt) {
        void *mgHandle = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY);
        if (mgHandle) {
            orig_MGCopyAnswer = dlsym(mgHandle, "MGCopyAnswer");
            if (orig_MGCopyAnswer) {
                litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, orig_MGCopyAnswer, hook_MGCopyAnswer, nil);
            }
            orig_MGCopyAnswerWithError = dlsym(mgHandle, "MGCopyAnswerWithError");
            if (orig_MGCopyAnswerWithError) {
                litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, orig_MGCopyAnswerWithError, hook_MGCopyAnswerWithError, nil);
            }
            orig_MGGetStringAnswer = dlsym(mgHandle, "MGGetStringAnswer");
            if (orig_MGGetStringAnswer) {
                litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, orig_MGGetStringAnswer, hook_MGGetStringAnswer, nil);
            }
        }
    }

    // 4. Metal GPU name (soft-loaded)
    if (cfg.spoofDeviceProfile && cfg.spoofMetalGPU) {
        void *mtlHandle = dlopen("/System/Library/Frameworks/Metal.framework/Metal", RTLD_LAZY);
        if (mtlHandle) {
            orig_MTLCreateSystemDefaultDevice = dlsym(mtlHandle, "MTLCreateSystemDefaultDevice");
            if (orig_MTLCreateSystemDefaultDevice) {
                litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, orig_MTLCreateSystemDefaultDevice, hook_MTLCreateSystemDefaultDevice, nil);
            }
        }
    }

    // 5. Locale & TimeZone
    if (cfg.spoofLocaleAndTimezone) {
        if (cfg.timezoneIdentifier.length > 0) {
            NSTimeZone *tz = [NSTimeZone timeZoneWithName:cfg.timezoneIdentifier];
            if (tz) {
                gSpoofedTimeZone = tz;
                setenv("TZ", cfg.timezoneIdentifier.UTF8String, 1);
                tzset();
                [NSTimeZone setDefaultTimeZone:tz];
                swizzleClassMethod(NSTimeZone.class, @selector(localTimeZone), @selector(lcpriv_localTimeZone));
                swizzleClassMethod(NSTimeZone.class, @selector(systemTimeZone), @selector(lcpriv_systemTimeZone));
                swizzleClassMethod(NSTimeZone.class, @selector(defaultTimeZone), @selector(lcpriv_defaultTimeZone));
            }
        }
        if (cfg.localeIdentifier.length > 0) {
            NSLocale *loc = [NSLocale localeWithLocaleIdentifier:cfg.localeIdentifier];
            if (loc) {
                gSpoofedLocale = loc;
                swizzleClassMethod(NSLocale.class, @selector(currentLocale), @selector(lcpriv_currentLocale));
                swizzleClassMethod(NSLocale.class, @selector(autoupdatingCurrentLocale), @selector(lcpriv_autoupdatingCurrentLocale));
            }
        }
        if (cfg.languageCode.length > 0) {
            gSpoofedLanguages = @[cfg.languageCode];
            swizzleClassMethod(NSLocale.class, @selector(preferredLanguages), @selector(lcpriv_preferredLanguages));
        }
    }

    LCDeviceSpoofApplyLateClassHooks();
}
