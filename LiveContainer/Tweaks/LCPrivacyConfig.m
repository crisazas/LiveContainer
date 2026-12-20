//
//  LCPrivacyConfig.m
//  LiveContainerShared
//
//  Runtime configuration loader and deterministic default profile generator.
//

@import Foundation;
@import UIKit;
#import "../utils.h"
#import "Tweaks.h"
#include <mach-o/dyld.h>
#include <os/lock.h>
#include <stdatomic.h>
#include <sys/utsname.h>

typedef struct {
    const char *presetId;
    const char *displayName;
    const char *hwModel;
    const char *socId;
    const char *gpuName;
    int cpuCount;
    int memoryGB;
    int screenWidth;
    int screenHeight;
    int screenScale;
} LCDevicePresetC;

static const LCDevicePresetC kLCDevicePresets[] = {
    {"iPhone17,1", "iPhone 16 Pro",     "D93AP", "T8140", "Apple A18 Pro GPU", 6, 8, 402, 874, 3},
    {"iPhone17,2", "iPhone 16 Pro Max", "D94AP", "T8140", "Apple A18 Pro GPU", 6, 8, 440, 956, 3},
    {"iPhone17,3", "iPhone 16",         "D47AP", "T8140", "Apple A18 GPU",     6, 8, 393, 852, 3},
    {"iPhone17,4", "iPhone 16 Plus",    "D48AP", "T8140", "Apple A18 GPU",     6, 8, 430, 932, 3},
    {"iPhone17,5", "iPhone 16e",        "V59AP", "T8140", "Apple A18 GPU",     6, 8, 390, 844, 3},
    {"iPhone16,1", "iPhone 15 Pro",     "D83AP", "T8130", "Apple A17 Pro GPU", 6, 8, 393, 852, 3},
    {"iPhone16,2", "iPhone 15 Pro Max", "D84AP", "T8130", "Apple A17 Pro GPU", 6, 8, 430, 932, 3},
    {"iPhone15,4", "iPhone 15",         "D37AP", "T8120", "Apple A16 GPU",     6, 6, 393, 852, 3},
    {"iPhone15,5", "iPhone 15 Plus",    "D38AP", "T8120", "Apple A16 GPU",     6, 6, 430, 932, 3},
    {"iPhone15,2", "iPhone 14 Pro",     "D73AP", "T8120", "Apple A16 GPU",     6, 6, 393, 852, 3},
    {"iPhone15,3", "iPhone 14 Pro Max", "D74AP", "T8120", "Apple A16 GPU",     6, 6, 430, 932, 3},
    {"iPhone14,7", "iPhone 14",         "D27AP", "T8110", "Apple A15 GPU",     6, 6, 390, 844, 3},
    {"iPhone14,2", "iPhone 13 Pro",     "D63AP", "T8110", "Apple A15 GPU",     6, 6, 390, 844, 3},
    {"iPhone14,5", "iPhone 13",         "D17AP", "T8110", "Apple A15 GPU",     6, 4, 390, 844, 3},
};

typedef struct {
    const char *version;
    const char *build;
    const char *darwin;
    const char *xnuTag;
    const char *kernelDate;
} LCIOSVersionPresetC;

static const LCIOSVersionPresetC kLCIOSVersions[] = {
    {"27.0.1", "24A446",  "26.0.0", "xnu-12377.41.6~2",  "Tue Sep 22 21:10:15 PDT 2026"},
    {"26.3",   "23D50",   "25.3.0", "xnu-11920.81.2~4",  "Wed Jan 21 19:42:08 PST 2026"},
    {"18.3.1", "22D72",   "24.3.0", "xnu-11215.81.4~3",  "Thu Jan  2 20:24:23 PST 2025"},
    {"18.3",   "22D63",   "24.3.0", "xnu-11215.81.4~3",  "Thu Jan  2 20:24:23 PST 2025"},
    {"18.2.1", "22C161",  "24.2.0", "xnu-11215.61.5~2",  "Fri Dec  6 19:02:41 PST 2024"},
    {"18.1.1", "22B91",   "24.1.0", "xnu-11215.41.3~2",  "Mon Oct  7 23:10:11 PDT 2024"},
    {"18.0.1", "22A3370", "24.0.0", "xnu-11215.1.12~1",  "Tue Sep 24 23:39:07 PDT 2024"},
};

static uint64_t lc_fnv1a_64(const char *str) {
    uint64_t hash = 14695981039346656037ULL;
    if (str) {
        for (const unsigned char *p = (const unsigned char *)str; *p; p++) {
            hash ^= (uint64_t)(*p);
            hash *= 1099511628211ULL;
        }
    }
    return hash == 0 ? 1ULL : hash;
}

static NSString *lc_deterministic_uuid(uint64_t seed, uint64_t salt) {
    uint64_t s1 = seed ^ (salt * 0x9E3779B97F4A7C15ULL);
    uint64_t s2 = (seed * 0xBF58476D1CE4E5B9ULL) ^ salt;
    s1 ^= s1 >> 30; s1 *= 0xBF58476D1CE4E5B9ULL; s1 ^= s1 >> 27; s1 *= 0x94D049BB133111EBULL; s1 ^= s1 >> 31;
    s2 ^= s2 >> 30; s2 *= 0xBF58476D1CE4E5B9ULL; s2 ^= s2 >> 27; s2 *= 0x94D049BB133111EBULL; s2 ^= s2 >> 31;
    uint8_t bytes[16];
    for (int i = 0; i < 8; i++) {
        bytes[i] = (uint8_t)((s1 >> (i * 8)) & 0xFF);
        bytes[8 + i] = (uint8_t)((s2 >> (i * 8)) & 0xFF);
    }
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDBytes:bytes];
    return uuid.UUIDString;
}

static BOOL lc_bool_default(NSDictionary *dict, NSString *key, BOOL defaultVal) {
    id val = dict[key];
    if ([val isKindOfClass:NSNumber.class]) {
        return [val boolValue];
    }
    return defaultVal;
}

static NSString *lc_str_default(NSDictionary *dict, NSString *key, NSString *defaultVal) {
    id val = dict[key];
    if ([val isKindOfClass:NSString.class] && [(NSString *)val length] > 0) {
        return val;
    }
    return defaultVal;
}

@implementation LCPrivacyRuntimeConfig

+ (instancetype)shared {
    static LCPrivacyRuntimeConfig *gPrivacyConfig = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gPrivacyConfig = [[LCPrivacyRuntimeConfig alloc] init];
    });
    return gPrivacyConfig;
}

- (BOOL)hasActiveProxyEndpoint {
    if (!self.enabled || !self.proxyEnabled) return NO;
    NSString *trimmed = [self.proxyHost stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    return trimmed.length > 0 && self.proxyPort > 0 && self.proxyPort <= 65535;
}

- (NSString *)effectiveUserAgent {
    NSString *ver = self.systemVersion;
    if (ver.length == 0 || [ver isEqualToString:@"auto"]) {
        NSOperatingSystemVersion osVer = NSProcessInfo.processInfo.operatingSystemVersion;
        if (osVer.patchVersion > 0) {
            ver = [NSString stringWithFormat:@"%ld.%ld.%ld", (long)osVer.majorVersion, (long)osVer.minorVersion, (long)osVer.patchVersion];
        } else {
            ver = [NSString stringWithFormat:@"%ld.%ld", (long)osVer.majorVersion, (long)osVer.minorVersion];
        }
    }
    NSString *osUnderscore = [ver stringByReplacingOccurrencesOfString:@"." withString:@"_"];
    // Standard iOS Mobile Safari / WKWebView User-Agent format
    return [NSString stringWithFormat:
            @"Mozilla/5.0 (iPhone; CPU iPhone OS %@ like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%@ Mobile/15E148 Safari/604.1",
            osUnderscore ?: @"18_3_1",
            ver ?: @"18.3.1"];
}

@end

static BOOL lc_host_screen_dims(int *outW, int *outH) {
    struct utsname u;
    if (uname(&u) != 0) return NO;
    size_t count = sizeof(kLCDevicePresets) / sizeof(kLCDevicePresets[0]);
    for (size_t i = 0; i < count; i++) {
        if (strcmp(kLCDevicePresets[i].presetId, u.machine) == 0) {
            *outW = kLCDevicePresets[i].screenWidth;
            *outH = kLCDevicePresets[i].screenHeight;
            return YES;
        }
    }
    if (strcmp(u.machine, "iPhone13,2") == 0 || strcmp(u.machine, "iPhone13,3") == 0) {
        *outW = 390;
        *outH = 844;
        return YES;
    }
    return NO;
}

static const LCDevicePresetC *lc_find_preset(NSString *presetId, uint64_t seed) {
    size_t count = sizeof(kLCDevicePresets) / sizeof(kLCDevicePresets[0]);
    if (presetId.length > 0) {
        const char *cstr = presetId.UTF8String;
        for (size_t i = 0; i < count; i++) {
            if (strcmp(kLCDevicePresets[i].presetId, cstr) == 0) {
                return &kLCDevicePresets[i];
            }
        }
    }
    int hostW = 0, hostH = 0;
    if (lc_host_screen_dims(&hostW, &hostH)) {
        size_t matches[sizeof(kLCDevicePresets) / sizeof(kLCDevicePresets[0])];
        size_t matchCount = 0;
        for (size_t i = 0; i < count; i++) {
            if (kLCDevicePresets[i].screenWidth == hostW && kLCDevicePresets[i].screenHeight == hostH) {
                matches[matchCount++] = i;
            }
        }
        if (matchCount >= 2) {
            return &kLCDevicePresets[matches[seed % matchCount]];
        }
    }
    return &kLCDevicePresets[seed % count];
}

static const LCIOSVersionPresetC *lc_find_ios_preset(NSString *verStr) {
    size_t count = sizeof(kLCIOSVersions) / sizeof(kLCIOSVersions[0]);
    if (verStr.length > 0) {
        const char *cstr = verStr.UTF8String;
        for (size_t i = 0; i < count; i++) {
            if (strcmp(kLCIOSVersions[i].version, cstr) == 0) {
                return &kLCIOSVersions[i];
            }
        }
    }
    return &kLCIOSVersions[2]; // 18.3.1 fallback
}

void LCPrivacyConfigInit(NSString *containerFolderName, NSDictionary *containerInfo) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    cfg.containerFolderName = containerFolderName ?: @"default";

    uint64_t seed = lc_fnv1a_64(cfg.containerFolderName.UTF8String);
    NSDictionary *pdict = [containerInfo[@"privacyProfile"] isKindOfClass:NSDictionary.class]
        ? containerInfo[@"privacyProfile"] : nil;

    // Master toggle: ON by default
    cfg.enabled = lc_bool_default(pdict, @"enabled", YES);

    // Device profile: ON by default
    cfg.spoofDeviceProfile = lc_bool_default(pdict, @"spoofDeviceProfile", YES);
    NSString *savedPresetId = [pdict[@"devicePresetId"] isKindOfClass:NSString.class] ? pdict[@"devicePresetId"] : nil;
    const LCDevicePresetC *preset = lc_find_preset(savedPresetId, seed);

    cfg.devicePresetId = lc_str_default(pdict, @"devicePresetId", @(preset->presetId));
    cfg.deviceDisplayName = lc_str_default(pdict, @"deviceDisplayName", @(preset->displayName));
    cfg.hwModel = lc_str_default(pdict, @"hwModel", @(preset->hwModel));
    cfg.socId = lc_str_default(pdict, @"socId", @(preset->socId));
    cfg.gpuName = lc_str_default(pdict, @"gpuName", @(preset->gpuName));
    cfg.cpuCount = [pdict[@"cpuCount"] isKindOfClass:NSNumber.class] ? [pdict[@"cpuCount"] integerValue] : preset->cpuCount;
    cfg.memoryBytes = [pdict[@"memoryBytes"] isKindOfClass:NSNumber.class]
        ? [pdict[@"memoryBytes"] unsignedLongLongValue]
        : ((uint64_t)preset->memoryGB * 1024ULL * 1024ULL * 1024ULL);
    cfg.screenWidth = [pdict[@"screenWidth"] isKindOfClass:NSNumber.class] ? [pdict[@"screenWidth"] integerValue] : preset->screenWidth;
    cfg.screenHeight = [pdict[@"screenHeight"] isKindOfClass:NSNumber.class] ? [pdict[@"screenHeight"] integerValue] : preset->screenHeight;
    cfg.screenScale = [pdict[@"screenScale"] isKindOfClass:NSNumber.class] ? [pdict[@"screenScale"] integerValue] : preset->screenScale;
    cfg.deviceName = lc_str_default(pdict, @"deviceName", @"iPhone");
    cfg.systemVersion = lc_str_default(pdict, @"systemVersion", @"auto");
    if ([cfg.systemVersion isEqualToString:@"auto"]) {
        cfg.buildVersion = @"";
        cfg.darwinRelease = @"";
        cfg.xnuVersionString = @"";
    } else {
        const LCIOSVersionPresetC *iosPreset = lc_find_ios_preset(cfg.systemVersion);
        cfg.buildVersion = lc_str_default(pdict, @"buildVersion", @(iosPreset->build));
        cfg.darwinRelease = lc_str_default(pdict, @"darwinRelease", @(iosPreset->darwin));
        cfg.xnuVersionString = [NSString stringWithFormat:@"Darwin Kernel Version %@: %s; root:%s/RELEASE_ARM64_%@",
                                cfg.darwinRelease,
                                iosPreset->kernelDate,
                                iosPreset->xnuTag,
                                cfg.socId ?: @"T8130"];
    }
    cfg.spoofMetalGPU = lc_bool_default(pdict, @"spoofMetalGPU", YES);
    cfg.spoofMobileGestalt = lc_bool_default(pdict, @"spoofMobileGestalt", YES);
    cfg.spoofSysctlAndUname = lc_bool_default(pdict, @"spoofSysctlAndUname", YES);

    // Identifiers: IDFV & IDFA ON by default
    BOOL containerIdfvFlag = [containerInfo[@"spoofIdentifierForVendor"] isKindOfClass:NSNumber.class]
        ? [containerInfo[@"spoofIdentifierForVendor"] boolValue] : YES;
    cfg.spoofIDFV = cfg.enabled && containerIdfvFlag;
    cfg.spoofedIDFV = lc_str_default(containerInfo, @"spoofedIdentifierForVendor", lc_deterministic_uuid(seed, 0x1DF0ULL));

    cfg.spoofIDFA = lc_bool_default(pdict, @"spoofIDFA", YES);
    cfg.idfaMode = lc_str_default(pdict, @"idfaMode", @"zero");
    cfg.spoofedIDFA = lc_str_default(pdict, @"spoofedIDFA", lc_deterministic_uuid(seed, 0x1DFAULL));
    cfg.denyATTTracking = lc_bool_default(pdict, @"denyATTTracking", YES);

    // Locale & Timezone: manual (default OFF so direct connections match real IP)
    cfg.spoofLocaleAndTimezone = lc_bool_default(pdict, @"spoofLocaleAndTimezone", NO);
    cfg.timezoneIdentifier = lc_str_default(pdict, @"timezoneIdentifier", @"America/New_York");
    cfg.localeIdentifier = lc_str_default(pdict, @"localeIdentifier", @"en_US");
    cfg.languageCode = lc_str_default(pdict, @"languageCode", @"en-US");

    // Privacy Firewall: clipboard & GPS OFF by default (direct IP parity); TCC ON by default
    cfg.isolatePasteboard = lc_bool_default(pdict, @"isolatePasteboard", NO);
    cfg.spoofLocation = lc_bool_default(pdict, @"spoofLocation", NO);
    cfg.fakeLatitude = [pdict[@"fakeLatitude"] isKindOfClass:NSNumber.class] ? [pdict[@"fakeLatitude"] doubleValue] : 40.7128;
    cfg.fakeLongitude = [pdict[@"fakeLongitude"] isKindOfClass:NSNumber.class] ? [pdict[@"fakeLongitude"] doubleValue] : -74.0060;
    cfg.firewallTCC = lc_bool_default(pdict, @"firewallTCC", YES);
    cfg.tccFakeAuthorized = lc_bool_default(pdict, @"tccFakeAuthorized", YES);

    // WebKit DataStore & Proxy: ON by default
    cfg.isolateWebDataStore = lc_bool_default(pdict, @"isolateWebDataStore", YES);
    cfg.webDataStoreUUID = lc_str_default(pdict, @"webDataStoreUUID", lc_deterministic_uuid(seed, 0x57EBULL));
    cfg.proxyEnabled = lc_bool_default(pdict, @"proxyEnabled", YES);
    cfg.proxyType = lc_str_default(pdict, @"proxyType", @"socks5");
    cfg.proxyHost = [pdict[@"proxyHost"] isKindOfClass:NSString.class]
        ? [pdict[@"proxyHost"] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
        : @"";
    cfg.proxyPort = [pdict[@"proxyPort"] isKindOfClass:NSNumber.class] ? [pdict[@"proxyPort"] integerValue] : 1080;
    cfg.proxyUsername = [pdict[@"proxyUsername"] isKindOfClass:NSString.class] ? pdict[@"proxyUsername"] : @"";
    cfg.proxyPassword = [pdict[@"proxyPassword"] isKindOfClass:NSString.class] ? pdict[@"proxyPassword"] : @"";
    cfg.blockWithoutProxy = lc_bool_default(pdict, @"blockWithoutProxy", NO);

    // WKWebView Anti-Fingerprint: ON by default
    cfg.antiFingerprintWebView = lc_bool_default(pdict, @"antiFingerprintWebView", YES);
    cfg.blockWebRTCLeak = lc_bool_default(pdict, @"blockWebRTCLeak", YES);
    cfg.fingerprintSeed = [pdict[@"fingerprintSeed"] isKindOfClass:NSNumber.class]
        ? [pdict[@"fingerprintSeed"] unsignedLongLongValue] : seed;
    if (cfg.fingerprintSeed == 0) cfg.fingerprintSeed = 1ULL;

    // Stealth Hardening: ON by default
    cfg.stealthHideLiveContainer = lc_bool_default(pdict, @"stealthHideLiveContainer", YES);
    cfg.stealthProcessAndPaths = lc_bool_default(pdict, @"stealthProcessAndPaths", YES);
    cfg.spoofEntitlementsAndSigning = lc_bool_default(pdict, @"spoofEntitlementsAndSigning", YES);
}

static os_unfair_lock gLateHooksLock = OS_UNFAIR_LOCK_INIT;
static BOOL gDyldLateCallbackRegistered = NO;
static dispatch_queue_t gLateHooksQueue = nil;
static atomic_bool gLateHookDispatchPending = false;

static void lc_apply_late_hooks_trampoline(void *ctx) {
    (void)ctx;
    atomic_store_explicit(&gLateHookDispatchPending, false, memory_order_release);
    LCPrivacyApplyAllLateClassHooks();
}

static void lc_privacy_dyld_add_image_cb(const struct mach_header *mh, intptr_t vmaddr_slide) {
    (void)mh;
    (void)vmaddr_slide;
    // Never acquire ObjC runtime locks or call ObjC methods inside dyld's add-image callback,
    // which holds dyld's internal lock and can deadlock against ObjC class realization.
    if (!gLateHooksQueue) return;
    bool expected = false;
    if (atomic_compare_exchange_strong_explicit(&gLateHookDispatchPending, &expected, true,
                                                memory_order_acq_rel, memory_order_relaxed)) {
        dispatch_async_f(gLateHooksQueue, NULL, lc_apply_late_hooks_trampoline);
    }
}

void LCPrivacyApplyAllLateClassHooks(void) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled) return;

    BOOL shouldRegisterDyldCb = NO;
    os_unfair_lock_lock(&gLateHooksLock);
    LCDeviceSpoofApplyLateClassHooks();
    LCPrivacyFirewallApplyLateClassHooks();
    LCWebViewPrivacyApplyLateClassHooks();
    if (!gDyldLateCallbackRegistered) {
        gDyldLateCallbackRegistered = YES;
        gLateHooksQueue = dispatch_queue_create("com.lc.privacy.latehooks", DISPATCH_QUEUE_SERIAL);
        shouldRegisterDyldCb = YES;
    }
    os_unfair_lock_unlock(&gLateHooksLock);

    if (shouldRegisterDyldCb) {
        _dyld_register_func_for_add_image(lc_privacy_dyld_add_image_cb);
    }
}
