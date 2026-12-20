//
//  LCPrivacyFirewallHooks.m
//  LiveContainerShared
//
//  Privacy firewall hooks: isolated per-container UIPasteboard, realistic synthetic GPS
//  (CLLocationManager), and empty-data TCC firewall (Contacts, Photos/PHAsset,
//  Calendar/Reminders, Camera/Mic devices, Wi-Fi SSID/BSSID, Carrier).
//  CoreMotion is intentionally left untouched so the device behaves like a real iPhone.
//

@import Foundation;
@import UIKit;
@import ObjectiveC;
#include <objc/message.h>
#include <dlfcn.h>
#include <stdlib.h>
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

#pragma mark - Realistic Synthetic GPS (CLLocationManager, zero hard link)

typedef struct {
    double latitude;
    double longitude;
} LCCoordinate2D;

static BOOL gCoreLocationHooked = NO;

static id lc_build_synthetic_location(void) {
    Class clLocClass = objc_getClass("CLLocation");
    if (!clLocClass) return nil;
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];

    // Natural GPS micro-jitter (~3-6 meters) and realistic accuracy/altitude (never 0.0 accuracy)
    double jLat = ((double)(arc4random_uniform(1000)) - 500.0) * 0.00000008;
    double jLon = ((double)(arc4random_uniform(1000)) - 500.0) * 0.00000008;
    LCCoordinate2D coord = {
        .latitude = cfg.fakeLatitude + jLat,
        .longitude = cfg.fakeLongitude + jLon
    };

    double baseAlt = 14.0 + (double)(cfg.fingerprintSeed % 34ULL);
    double alt = baseAlt + (((double)arc4random_uniform(300) - 150.0) * 0.01);
    double hAcc = 6.5 + ((double)arc4random_uniform(900) * 0.01);  // 6.5m .. 15.5m
    double vAcc = 4.0 + ((double)arc4random_uniform(600) * 0.01);  // 4.0m .. 10.0m
    NSDate *now = [NSDate date];

    SEL fullInitSel = NSSelectorFromString(@"initWithCoordinate:altitude:horizontalAccuracy:verticalAccuracy:course:speed:timestamp:");
    if ([clLocClass instancesRespondToSelector:fullInitSel]) {
        void *rawAlloc = ((void *(*)(id, SEL))objc_msgSend)(clLocClass, @selector(alloc));
        void *rawLoc = ((void *(*)(void *, SEL, LCCoordinate2D, double, double, double, double, double, id))objc_msgSend)(
            rawAlloc, fullInitSel, coord, alt, hAcc, vAcc, -1.0, 0.0, now);
        if (rawLoc) return CFBridgingRelease(rawLoc);
    }

    void *rawAlloc = ((void *(*)(id, SEL))objc_msgSend)(clLocClass, @selector(alloc));
    void *rawLoc = ((void *(*)(void *, SEL, double, double))objc_msgSend)(
        rawAlloc, NSSelectorFromString(@"initWithLatitude:longitude:"), coord.latitude, coord.longitude);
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
    return 4; // kCLAuthorizationStatusAuthorizedWhenInUse
}

static NSInteger hook_CL_accuracyAuthorization(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return 0; // CLAccuracyAuthorizationFullAccuracy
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

#pragma mark - TCC Firewall (Contacts, Photos, Calendar, AV, Wi-Fi, Carrier)

static BOOL gContactsHooked = NO;
static BOOL gPhotosHooked = NO;
static BOOL gEventKitHooked = NO;
static BOOL gAVCaptureHooked = NO;
static BOOL gTelephonyHooked = NO;
static BOOL gHotspotHooked = NO;

// Contacts (CNContactStore)
static NSInteger hook_CN_authStatus(id self, SEL _cmd, NSInteger entityType) {
    (void)self; (void)_cmd; (void)entityType;
    return [LCPrivacyRuntimeConfig shared].tccFakeAuthorized ? 3 : 2;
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

static id hook_CN_unifiedContact(id self, SEL _cmd, id identifier, id keys, NSError **error) {
    (void)self; (void)_cmd; (void)identifier; (void)keys;
    if (error) *error = nil;
    return nil;
}

static id hook_CN_meContact(id self, SEL _cmd, id keys, NSError **error) {
    (void)self; (void)_cmd; (void)keys;
    if (error) *error = nil;
    return nil;
}

static NSArray *hook_CN_matchingWithError(id self, SEL _cmd, id predicate, NSError **error) {
    (void)self; (void)_cmd; (void)predicate;
    if (error) *error = nil;
    return @[];
}

static id hook_CN_enumerator(id self, SEL _cmd, id fetchRequest, NSError **error) {
    (void)self; (void)_cmd; (void)fetchRequest;
    if (error) *error = nil;
    return nil;
}

static BOOL hook_CN_enumerateContacts(id self, SEL _cmd, id fetchRequest, NSError **error, void (^block)(id, BOOL *)) {
    (void)self; (void)_cmd; (void)fetchRequest; (void)block;
    if (error) *error = nil;
    return YES;
}

// Photos (PHPhotoLibrary + PHAsset / PHAssetCollection / PHCollection)
static id (*orig_PHAsset_fetchByIds)(id, SEL, id, id) = NULL;
static id (*orig_PHAssetCollection_fetchByIds)(id, SEL, id, id) = NULL;
static id (*orig_PHCollectionList_fetchByIds)(id, SEL, id, id) = NULL;

static id lc_empty_ph_asset_fetch_result(void) {
    Class cls = objc_getClass("PHAsset");
    if (cls && orig_PHAsset_fetchByIds) {
        return orig_PHAsset_fetchByIds(cls, NSSelectorFromString(@"fetchAssetsWithLocalIdentifiers:options:"), @[], nil);
    }
    Class frCls = objc_getClass("PHFetchResult");
    return frCls ? [[frCls alloc] init] : nil;
}

static id lc_empty_ph_collection_fetch_result(void) {
    Class cls = objc_getClass("PHAssetCollection");
    if (cls && orig_PHAssetCollection_fetchByIds) {
        return orig_PHAssetCollection_fetchByIds(cls, NSSelectorFromString(@"fetchAssetCollectionsWithLocalIdentifiers:options:"), @[], nil);
    }
    return lc_empty_ph_asset_fetch_result();
}

static id lc_empty_ph_list_fetch_result(void) {
    Class cls = objc_getClass("PHCollectionList");
    if (cls && orig_PHCollectionList_fetchByIds) {
        return orig_PHCollectionList_fetchByIds(cls, NSSelectorFromString(@"fetchCollectionListsWithLocalIdentifiers:options:"), @[], nil);
    }
    return lc_empty_ph_collection_fetch_result();
}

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

static id hook_PHAsset_empty1(id self, SEL _cmd, id a1) {
    (void)self; (void)_cmd; (void)a1;
    return lc_empty_ph_asset_fetch_result();
}

static id hook_PHAsset_empty2(id self, SEL _cmd, id a1, id a2) {
    (void)self; (void)_cmd; (void)a1; (void)a2;
    return lc_empty_ph_asset_fetch_result();
}

static id hook_PHAsset_emptyMedia(id self, SEL _cmd, NSInteger mediaType, id opts) {
    (void)self; (void)_cmd; (void)mediaType; (void)opts;
    return lc_empty_ph_asset_fetch_result();
}

static id hook_PHCollection_empty1(id self, SEL _cmd, id a1) {
    (void)self; (void)_cmd; (void)a1;
    return lc_empty_ph_collection_fetch_result();
}

static id hook_PHCollection_empty2(id self, SEL _cmd, id a1, id a2) {
    (void)self; (void)_cmd; (void)a1; (void)a2;
    return lc_empty_ph_collection_fetch_result();
}

static id hook_PHCollection_emptyType(id self, SEL _cmd, NSInteger type, NSInteger subtype, id opts) {
    (void)self; (void)_cmd; (void)type; (void)subtype; (void)opts;
    return lc_empty_ph_collection_fetch_result();
}

static id hook_PHCollection_emptyAssetType(id self, SEL _cmd, id asset, NSInteger type, id opts) {
    (void)self; (void)_cmd; (void)asset; (void)type; (void)opts;
    return lc_empty_ph_collection_fetch_result();
}

static id hook_PHList_emptyType(id self, SEL _cmd, NSInteger type, NSInteger subtype, id opts) {
    (void)self; (void)_cmd; (void)type; (void)subtype; (void)opts;
    return lc_empty_ph_list_fetch_result();
}

static id hook_PHList_empty2(id self, SEL _cmd, id a1, id a2) {
    (void)self; (void)_cmd; (void)a1; (void)a2;
    return lc_empty_ph_list_fetch_result();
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

static NSArray *hook_EK_eventsMatching(id self, SEL _cmd, id predicate) {
    (void)self; (void)_cmd; (void)predicate;
    return @[];
}

static NSArray *hook_EK_calendarsForType(id self, SEL _cmd, NSUInteger entityType) {
    (void)self; (void)_cmd; (void)entityType;
    return @[];
}

static void hook_EK_enumerateEvents(id self, SEL _cmd, id predicate, void (^block)(id, BOOL *)) {
    (void)self; (void)_cmd; (void)predicate; (void)block;
}

static id hook_EK_fetchReminders(id self, SEL _cmd, id predicate, void (^completion)(NSArray *)) {
    (void)self; (void)_cmd; (void)predicate;
    if (completion) {
        dispatch_async(dispatch_get_main_queue(), ^{ completion(@[]); });
    }
    return nil;
}

// AVCaptureDevice (block real camera/mic hardware exposure even if LiveContainer holds TCC permission)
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

static NSArray *hook_AV_emptyDevices(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return @[];
}

static NSArray *hook_AV_emptyDevicesForType(id self, SEL _cmd, id mediaType) {
    (void)self; (void)_cmd; (void)mediaType;
    return @[];
}

static id hook_AV_nilDeviceForType(id self, SEL _cmd, id mediaType) {
    (void)self; (void)_cmd; (void)mediaType;
    return nil;
}

static id hook_AV_nilDeviceForSpec(id self, SEL _cmd, id deviceType, id mediaType, NSInteger position) {
    (void)self; (void)_cmd; (void)deviceType; (void)mediaType; (void)position;
    return nil;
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

// NetworkExtension (iOS 14+ NEHotspotNetwork Wi-Fi SSID/BSSID)
static void hook_NEHotspot_fetchCurrent(id self, SEL _cmd, void (^completionHandler)(id)) {
    (void)self; (void)_cmd;
    if (completionHandler) {
        dispatch_async(dispatch_get_main_queue(), ^{
            completionHandler(nil);
        });
    }
}

// CaptiveNetwork (legacy Wi-Fi SSID/BSSID)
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
            lc_replace_instance_method(cls, @"accuracyAuthorization", (IMP)hook_CL_accuracyAuthorization);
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
            lc_replace_instance_method(cls, @"unifiedContactWithIdentifier:keysToFetch:error:", (IMP)hook_CN_unifiedContact);
            lc_replace_instance_method(cls, @"unifiedMeContactWithKeysToFetch:error:", (IMP)hook_CN_meContact);
            lc_replace_instance_method(cls, @"groupsMatchingPredicate:error:", (IMP)hook_CN_matchingWithError);
            lc_replace_instance_method(cls, @"containersMatchingPredicate:error:", (IMP)hook_CN_matchingWithError);
            lc_replace_instance_method(cls, @"enumeratorForContactFetchRequest:error:", (IMP)hook_CN_enumerator);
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

            Class assetCls = objc_getClass("PHAsset");
            if (assetCls) {
                Method mByIds = class_getClassMethod(assetCls, NSSelectorFromString(@"fetchAssetsWithLocalIdentifiers:options:"));
                if (mByIds) {
                    orig_PHAsset_fetchByIds = (id (*)(id, SEL, id, id))method_getImplementation(mByIds);
                    method_setImplementation(mByIds, (IMP)hook_PHAsset_empty2);
                }
                lc_replace_class_method(assetCls, @"fetchAssetsWithOptions:", (IMP)hook_PHAsset_empty1);
                lc_replace_class_method(assetCls, @"fetchAssetsWithMediaType:options:", (IMP)hook_PHAsset_emptyMedia);
                lc_replace_class_method(assetCls, @"fetchAssetsInAssetCollection:options:", (IMP)hook_PHAsset_empty2);
                lc_replace_class_method(assetCls, @"fetchAssetsWithBurstIdentifier:options:", (IMP)hook_PHAsset_empty2);
            }
            Class colCls = objc_getClass("PHAssetCollection");
            if (colCls) {
                Method mByIds = class_getClassMethod(colCls, NSSelectorFromString(@"fetchAssetCollectionsWithLocalIdentifiers:options:"));
                if (mByIds) {
                    orig_PHAssetCollection_fetchByIds = (id (*)(id, SEL, id, id))method_getImplementation(mByIds);
                    method_setImplementation(mByIds, (IMP)hook_PHCollection_empty2);
                }
                lc_replace_class_method(colCls, @"fetchAssetCollectionsWithType:subtype:options:", (IMP)hook_PHCollection_emptyType);
                lc_replace_class_method(colCls, @"fetchAssetCollectionsContainingAsset:withType:options:", (IMP)hook_PHCollection_emptyAssetType);
            }
            Class listCls = objc_getClass("PHCollectionList");
            if (listCls) {
                Method mByIds = class_getClassMethod(listCls, NSSelectorFromString(@"fetchCollectionListsWithLocalIdentifiers:options:"));
                if (mByIds) {
                    orig_PHCollectionList_fetchByIds = (id (*)(id, SEL, id, id))method_getImplementation(mByIds);
                    method_setImplementation(mByIds, (IMP)hook_PHList_empty2);
                }
                lc_replace_class_method(listCls, @"fetchCollectionListsWithType:subtype:options:", (IMP)hook_PHList_emptyType);
            }
            Class baseColCls = objc_getClass("PHCollection");
            if (baseColCls) {
                lc_replace_class_method(baseColCls, @"fetchTopLevelUserCollectionsWithOptions:", (IMP)hook_PHCollection_empty1);
            }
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
            lc_replace_instance_method(cls, @"enumerateEventsMatchingPredicate:usingBlock:", (IMP)hook_EK_enumerateEvents);
            lc_replace_instance_method(cls, @"fetchRemindersMatchingPredicate:completion:", (IMP)hook_EK_fetchReminders);
        }
    }

    if (!gAVCaptureHooked) {
        Class cls = objc_getClass("AVCaptureDevice");
        if (cls) {
            gAVCaptureHooked = YES;
            lc_replace_class_method(cls, @"authorizationStatusForMediaType:", (IMP)hook_AV_authStatus);
            lc_replace_class_method(cls, @"requestAccessForMediaType:completionHandler:", (IMP)hook_AV_requestAccess);
            lc_replace_class_method(cls, @"devices", (IMP)hook_AV_emptyDevices);
            lc_replace_class_method(cls, @"devicesWithMediaType:", (IMP)hook_AV_emptyDevicesForType);
            lc_replace_class_method(cls, @"defaultDeviceWithMediaType:", (IMP)hook_AV_nilDeviceForType);
            lc_replace_class_method(cls, @"defaultDeviceWithDeviceType:mediaType:position:", (IMP)hook_AV_nilDeviceForSpec);
        }
        Class discCls = objc_getClass("AVCaptureDeviceDiscoverySession");
        if (discCls) {
            lc_replace_instance_method(discCls, @"devices", (IMP)hook_AV_emptyDevices);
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

    if (!gHotspotHooked) {
        Class cls = objc_getClass("NEHotspotNetwork");
        if (cls) {
            gHotspotHooked = YES;
            lc_replace_class_method(cls, @"fetchCurrentWithCompletionHandler:", (IMP)hook_NEHotspot_fetchCurrent);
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
