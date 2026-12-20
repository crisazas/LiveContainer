//
//  LCPrivacyFirewallHooks.m
//  LiveContainerShared
//
//  Privacy firewall hooks: isolated per-container UIPasteboard, synthetic GPS
//  (CLLocationManager), and empty-data TCC firewall (Contacts, Photos,
//  Calendar, Camera/Mic status, Wi-Fi SSID/BSSID, Carrier, Motion sensors).
//

@import Foundation;
@import UIKit;
@import ObjectiveC;
#include <objc/message.h>
#include <dlfcn.h>
#import "../../litehook/src/litehook.h"
#import "../utils.h"
#import "Tweaks.h"

#pragma mark - Isolated Per-Container UIPasteboard

static UIPasteboard *gIsolatedPasteboard = nil;

@implementation UIPasteboard (LCPrivacyFirewall)

+ (UIPasteboard *)lcpriv_generalPasteboard {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.enabled && cfg.isolatePasteboard) {
        static dispatch_once_t onceToken;
        dispatch_once(&onceToken, ^{
            gIsolatedPasteboard = [UIPasteboard pasteboardWithUniqueName];
        });
        if (gIsolatedPasteboard) {
            return gIsolatedPasteboard;
        }
    }
    return [self lcpriv_generalPasteboard];
}

@end

#pragma mark - Synthetic GPS (CLLocationManager, zero hard link)

static BOOL gCoreLocationHooked = NO;

static id lc_build_synthetic_location(void) {
    Class clLocClass = objc_getClass("CLLocation");
    if (!clLocClass) return nil;
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    // Natural tiny micro-jitter (~5 meters) so coordinates aren't unnaturally frozen
    double jLat = ((double)(arc4random_uniform(1000)) - 500.0) * 0.0000001;
    double jLon = ((double)(arc4random_uniform(1000)) - 500.0) * 0.0000001;
    double lat = cfg.fakeLatitude + jLat;
    double lon = cfg.fakeLongitude + jLon;
    void *rawAlloc = ((void *(*)(id, SEL))objc_msgSend)(clLocClass, @selector(alloc));
    void *rawLoc = ((void *(*)(void *, SEL, double, double))objc_msgSend)(rawAlloc, NSSelectorFromString(@"initWithLatitude:longitude:"), lat, lon);
    return CFBridgingRelease(rawLoc);
}

static void lc_deliver_synthetic_location(id manager) {
    if (!manager) return;
    SEL delSel = @selector(delegate);
    if (![manager respondsToSelector:delSel]) return;
    id delegate = ((id (*)(id, SEL))objc_msgSend)(manager, delSel);
    if (!delegate) return;
    SEL updateSel = NSSelectorFromString(@"locationManager:didUpdateLocations:");
    if ([delegate respondsToSelector:updateSel]) {
        id loc = lc_build_synthetic_location();
        if (loc) {
            dispatch_async(dispatch_get_main_queue(), ^{
                ((void (*)(id, SEL, id, id))objc_msgSend)(delegate, updateSel, manager, @[loc]);
            });
        }
    }
}

static int hook_CL_authorizationStatus(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    // kCLAuthorizationStatusAuthorizedWhenInUse = 4
    return 4;
}

static BOOL hook_CL_locationServicesEnabled(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return YES;
}

static id hook_CL_location(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return lc_build_synthetic_location();
}

static void hook_CL_startUpdatingLocation(id self, SEL _cmd) {
    (void)_cmd;
    lc_deliver_synthetic_location(self);
}

static void hook_CL_requestLocation(id self, SEL _cmd) {
    (void)_cmd;
    lc_deliver_synthetic_location(self);
}

static void hook_CL_requestAuthorization(id self, SEL _cmd) {
    (void)_cmd;
    SEL delSel = @selector(delegate);
    if (![self respondsToSelector:delSel]) return;
    id delegate = ((id (*)(id, SEL))objc_msgSend)(self, delSel);
    if (!delegate) return;
    SEL didChangeAuth = NSSelectorFromString(@"locationManagerDidChangeAuthorization:");
    SEL oldChangeAuth = NSSelectorFromString(@"locationManager:didChangeAuthorizationStatus:");
    dispatch_async(dispatch_get_main_queue(), ^{
        if ([delegate respondsToSelector:didChangeAuth]) {
            ((void (*)(id, SEL, id))objc_msgSend)(delegate, didChangeAuth, self);
        } else if ([delegate respondsToSelector:oldChangeAuth]) {
            ((void (*)(id, SEL, id, int))objc_msgSend)(delegate, oldChangeAuth, self, 4);
        }
    });
}

#pragma mark - TCC Firewall (Contacts, Photos, Calendar, AV, Wi-Fi, Carrier, Motion)

static BOOL gContactsHooked = NO;
static BOOL gPhotosHooked = NO;
static BOOL gEventKitHooked = NO;
static BOOL gAVCaptureHooked = NO;
static BOOL gTelephonyHooked = NO;
static BOOL gMotionHooked = NO;

// Contacts (CNContactStore)
static NSInteger hook_CN_authStatus(id self, SEL _cmd, NSInteger entityType) {
    (void)self; (void)_cmd; (void)entityType;
    return [LCPrivacyRuntimeConfig shared].tccFakeAuthorized ? 3 : 2; // Authorized(3) / Denied(2)
}

static void hook_CN_requestAccess(id self, SEL _cmd, NSInteger entityType, void (^handler)(BOOL, NSError *)) {
    (void)self; (void)_cmd; (void)entityType;
    if (handler) {
        BOOL granted = [LCPrivacyRuntimeConfig shared].tccFakeAuthorized;
        dispatch_async(dispatch_get_main_queue(), ^{
            handler(granted, nil);
        });
    }
}

static NSArray *hook_CN_unifiedContacts(id self, SEL _cmd, id predicate, id keys, NSError **error) {
    (void)self; (void)_cmd; (void)predicate; (void)keys;
    if (error) *error = nil;
    return @[];
}

static NSArray *hook_CN_matchingWithError(id self, SEL _cmd, id predicate, NSError **error) {
    (void)self; (void)_cmd; (void)predicate;
    if (error) *error = nil;
    return @[];
}

static NSArray *hook_EK_eventsMatching(id self, SEL _cmd, id predicate) {
    (void)self; (void)_cmd; (void)predicate;
    return @[];
}

static NSArray *hook_EK_calendarsForType(id self, SEL _cmd, NSUInteger entityType) {
    (void)self; (void)_cmd; (void)entityType;
    return @[];
}

static BOOL hook_CN_enumerateContacts(id self, SEL _cmd, id fetchRequest, NSError **error, void (^block)(id, BOOL *)) {
    (void)self; (void)_cmd; (void)fetchRequest; (void)block;
    if (error) *error = nil;
    return YES; // Succeeds cleanly with zero contacts exposed
}

// Photos (PHPhotoLibrary)
static NSInteger hook_PH_authStatus(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return [LCPrivacyRuntimeConfig shared].tccFakeAuthorized ? 3 : 2;
}

static NSInteger hook_PH_authStatusLevel(id self, SEL _cmd, NSInteger level) {
    (void)self; (void)_cmd; (void)level;
    return [LCPrivacyRuntimeConfig shared].tccFakeAuthorized ? 3 : 2;
}

static void hook_PH_requestAuth(id self, SEL _cmd, void (^handler)(NSInteger)) {
    (void)self; (void)_cmd;
    if (handler) {
        NSInteger st = [LCPrivacyRuntimeConfig shared].tccFakeAuthorized ? 3 : 2;
        dispatch_async(dispatch_get_main_queue(), ^{ handler(st); });
    }
}

static void hook_PH_requestAuthLevel(id self, SEL _cmd, NSInteger level, void (^handler)(NSInteger)) {
    (void)self; (void)_cmd; (void)level;
    if (handler) {
        NSInteger st = [LCPrivacyRuntimeConfig shared].tccFakeAuthorized ? 3 : 2;
        dispatch_async(dispatch_get_main_queue(), ^{ handler(st); });
    }
}

// EventKit (EKEventStore)
static NSInteger hook_EK_authStatus(id self, SEL _cmd, NSUInteger entityType) {
    (void)self; (void)_cmd; (void)entityType;
    return [LCPrivacyRuntimeConfig shared].tccFakeAuthorized ? 3 : 2;
}

static void hook_EK_requestAccess(id self, SEL _cmd, NSUInteger entityType, void (^completion)(BOOL, NSError *)) {
    (void)self; (void)_cmd; (void)entityType;
    if (completion) {
        BOOL granted = [LCPrivacyRuntimeConfig shared].tccFakeAuthorized;
        dispatch_async(dispatch_get_main_queue(), ^{ completion(granted, nil); });
    }
}

static void hook_EK_requestFullAccess(id self, SEL _cmd, void (^completion)(BOOL, NSError *)) {
    (void)self; (void)_cmd;
    if (completion) {
        BOOL granted = [LCPrivacyRuntimeConfig shared].tccFakeAuthorized;
        dispatch_async(dispatch_get_main_queue(), ^{ completion(granted, nil); });
    }
}

// AVCaptureDevice
static NSInteger hook_AV_authStatus(id self, SEL _cmd, NSString *mediaType) {
    (void)self; (void)_cmd; (void)mediaType;
    return [LCPrivacyRuntimeConfig shared].tccFakeAuthorized ? 3 : 2;
}

static void hook_AV_requestAccess(id self, SEL _cmd, NSString *mediaType, void (^handler)(BOOL granted)) {
    (void)self; (void)_cmd; (void)mediaType;
    if (handler) {
        BOOL granted = [LCPrivacyRuntimeConfig shared].tccFakeAuthorized;
        dispatch_async(dispatch_get_main_queue(), ^{ handler(granted); });
    }
}

// CoreTelephony
static NSDictionary *hook_CT_emptyProviders(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return @{};
}

static id hook_CT_nilCarrier(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return nil;
}

// CoreMotion
static BOOL hook_CM_returnNO(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return NO;
}

// CaptiveNetwork (Wi-Fi SSID/BSSID)
static CFDictionaryRef hook_CNCopyCurrentNetworkInfo(CFStringRef interfaceName) {
    (void)interfaceName;
    return NULL;
}

static CFArrayRef hook_CNCopySupportedInterfaces(void) {
    return NULL;
}

static void lc_replace_instance_method(Class cls, NSString *selName, IMP imp) {
    Method m = class_getInstanceMethod(cls, NSSelectorFromString(selName));
    if (m) method_setImplementation(m, imp);
}

static void lc_replace_class_method(Class cls, NSString *selName, IMP imp) {
    Method m = class_getClassMethod(cls, NSSelectorFromString(selName));
    if (m) method_setImplementation(m, imp);
}

void LCPrivacyFirewallApplyLateClassHooks(void) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled) return;

    if (!gCoreLocationHooked && cfg.spoofLocation) {
        Class cls = objc_getClass("CLLocationManager");
        if (cls) {
            gCoreLocationHooked = YES;
            lc_replace_class_method(cls, @"authorizationStatus", (IMP)hook_CL_authorizationStatus);
            lc_replace_instance_method(cls, @"authorizationStatus", (IMP)hook_CL_authorizationStatus);
            lc_replace_class_method(cls, @"locationServicesEnabled", (IMP)hook_CL_locationServicesEnabled);
            lc_replace_instance_method(cls, @"location", (IMP)hook_CL_location);
            lc_replace_instance_method(cls, @"startUpdatingLocation", (IMP)hook_CL_startUpdatingLocation);
            lc_replace_instance_method(cls, @"requestLocation", (IMP)hook_CL_requestLocation);
            lc_replace_instance_method(cls, @"startMonitoringSignificantLocationChanges", (IMP)hook_CL_startUpdatingLocation);
            lc_replace_instance_method(cls, @"requestWhenInUseAuthorization", (IMP)hook_CL_requestAuthorization);
            lc_replace_instance_method(cls, @"requestAlwaysAuthorization", (IMP)hook_CL_requestAuthorization);
        }
    }

    if (!cfg.firewallTCC) return;

    if (!gContactsHooked) {
        Class cls = objc_getClass("CNContactStore");
        if (cls) {
            gContactsHooked = YES;
            lc_replace_class_method(cls, @"authorizationStatusForEntityType:", (IMP)hook_CN_authStatus);
            lc_replace_instance_method(cls, @"requestAccessForEntityType:completionHandler:", (IMP)hook_CN_requestAccess);
            lc_replace_instance_method(cls, @"unifiedContactsMatchingPredicate:keysToFetch:error:", (IMP)hook_CN_unifiedContacts);
            lc_replace_instance_method(cls, @"groupsMatchingPredicate:error:", (IMP)hook_CN_matchingWithError);
            lc_replace_instance_method(cls, @"containersMatchingPredicate:error:", (IMP)hook_CN_matchingWithError);
            lc_replace_instance_method(cls, @"enumerateContactsWithFetchRequest:error:usingBlock:", (IMP)hook_CN_enumerateContacts);
        }
    }

    if (!gPhotosHooked) {
        Class cls = objc_getClass("PHPhotoLibrary");
        if (cls) {
            gPhotosHooked = YES;
            lc_replace_class_method(cls, @"authorizationStatus", (IMP)hook_PH_authStatus);
            lc_replace_class_method(cls, @"authorizationStatusForAccessLevel:", (IMP)hook_PH_authStatusLevel);
            lc_replace_class_method(cls, @"requestAuthorization:", (IMP)hook_PH_requestAuth);
            lc_replace_class_method(cls, @"requestAuthorizationForAccessLevel:handler:", (IMP)hook_PH_requestAuthLevel);
        }
    }

    if (!gEventKitHooked) {
        Class cls = objc_getClass("EKEventStore");
        if (cls) {
            gEventKitHooked = YES;
            lc_replace_class_method(cls, @"authorizationStatusForEntityType:", (IMP)hook_EK_authStatus);
            lc_replace_instance_method(cls, @"requestAccessToEntityType:completion:", (IMP)hook_EK_requestAccess);
            lc_replace_instance_method(cls, @"requestFullAccessToEventsWithCompletion:", (IMP)hook_EK_requestFullAccess);
            lc_replace_instance_method(cls, @"requestFullAccessToRemindersWithCompletion:", (IMP)hook_EK_requestFullAccess);
            lc_replace_instance_method(cls, @"eventsMatchingPredicate:", (IMP)hook_EK_eventsMatching);
            lc_replace_instance_method(cls, @"calendarsForEntityType:", (IMP)hook_EK_calendarsForType);
        }
    }

    if (!gAVCaptureHooked) {
        Class cls = objc_getClass("AVCaptureDevice");
        if (cls) {
            gAVCaptureHooked = YES;
            lc_replace_class_method(cls, @"authorizationStatusForMediaType:", (IMP)hook_AV_authStatus);
            lc_replace_class_method(cls, @"requestAccessForMediaType:completionHandler:", (IMP)hook_AV_requestAccess);
        }
    }

    if (!gTelephonyHooked) {
        Class cls = objc_getClass("CTTelephonyNetworkInfo");
        if (cls) {
            gTelephonyHooked = YES;
            lc_replace_instance_method(cls, @"serviceSubscriberCellularProviders", (IMP)hook_CT_emptyProviders);
            lc_replace_instance_method(cls, @"subscriberCellularProvider", (IMP)hook_CT_nilCarrier);
            lc_replace_instance_method(cls, @"serviceCurrentRadioAccessTechnology", (IMP)hook_CT_emptyProviders);
        }
    }

    if (!gMotionHooked) {
        Class cls = objc_getClass("CMMotionManager");
        if (cls) {
            gMotionHooked = YES;
            lc_replace_instance_method(cls, @"isAccelerometerAvailable", (IMP)hook_CM_returnNO);
            lc_replace_instance_method(cls, @"isGyroAvailable", (IMP)hook_CM_returnNO);
            lc_replace_instance_method(cls, @"isMagnetometerAvailable", (IMP)hook_CM_returnNO);
            lc_replace_instance_method(cls, @"isDeviceMotionAvailable", (IMP)hook_CM_returnNO);
        }
    }
}

void LCPrivacyFirewallHooksInit(void) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled) return;

    if (cfg.isolatePasteboard) {
        swizzleClassMethod(UIPasteboard.class, @selector(generalPasteboard), @selector(lcpriv_generalPasteboard));
    }

    if (cfg.firewallTCC) {
        // Hide Wi-Fi SSID / BSSID via CaptiveNetwork
        void *scHandle = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_LAZY);
        if (scHandle) {
            void *cnInfo = dlsym(scHandle, "CNCopyCurrentNetworkInfo");
            if (cnInfo) {
                litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, cnInfo, hook_CNCopyCurrentNetworkInfo, nil);
            }
            void *cnIfs = dlsym(scHandle, "CNCopySupportedInterfaces");
            if (cnIfs) {
                litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, cnIfs, hook_CNCopySupportedInterfaces, nil);
            }
        }
    }

    LCPrivacyFirewallApplyLateClassHooks();
}
