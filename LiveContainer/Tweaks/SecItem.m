//
//  SecItem.m
//  LiveContainer
//
//  Created by s s on 2024/11/29.
//
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import "utils.h"
#import <CommonCrypto/CommonDigest.h>
#import "../../litehook/src/litehook.h"
#import "LCSharedUtils.h"

extern void* (*msHookFunction)(void *symbol, void *hook, void **old);
OSStatus (*orig_SecItemAdd)(CFDictionaryRef attributes, CFTypeRef *result) = SecItemAdd;
OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef query, CFTypeRef *result) = SecItemCopyMatching;
OSStatus (*orig_SecItemUpdate)(CFDictionaryRef query, CFDictionaryRef attributesToUpdate) = SecItemUpdate;
OSStatus (*orig_SecItemDelete)(CFDictionaryRef query) = SecItemDelete;
SecKeyRef (*orig_SecKeyCreateRandomKey)(CFDictionaryRef parameters, CFErrorRef *error) = SecKeyCreateRandomKey;
SecKeyRef (*orig_SecKeyCreateWithData)(CFDataRef keyData, CFDictionaryRef parameters, CFErrorRef *error) = SecKeyCreateWithData;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
OSStatus (*orig_SecKeyGeneratePair)(CFDictionaryRef query, SecKeyRef *publicKey, SecKeyRef *privateKey) = SecKeyGeneratePair;
#pragma clang diagnostic pop
NSString* accessGroup = nil;
NSString* containerId = nil;
static NSString* containerKeychainPrefix = nil;

static NSString *lc_kc_prefix_string(NSString *str) {
    if (!containerKeychainPrefix || !str) return str;
    if ([str hasPrefix:containerKeychainPrefix]) return str;
    return [containerKeychainPrefix stringByAppendingString:str];
}

static NSString *lc_kc_unprefix_string(NSString *str) {
    if (!containerKeychainPrefix || ![str isKindOfClass:NSString.class]) return str;
    if ([str hasPrefix:containerKeychainPrefix]) {
        return [str substringFromIndex:containerKeychainPrefix.length];
    }
    return str;
}

static id lc_kc_prefix_tag(id tag) {
    if (!containerKeychainPrefix || !tag) return tag;
    if ([tag isKindOfClass:NSString.class]) {
        return lc_kc_prefix_string((NSString *)tag);
    }
    if ([tag isKindOfClass:NSData.class]) {
        NSData *prefixData = [containerKeychainPrefix dataUsingEncoding:NSUTF8StringEncoding];
        NSData *origData = (NSData *)tag;
        if (origData.length >= prefixData.length &&
            memcmp(origData.bytes, prefixData.bytes, prefixData.length) == 0) {
            return origData;
        }
        NSMutableData *combined = [NSMutableData dataWithCapacity:prefixData.length + origData.length];
        [combined appendData:prefixData];
        [combined appendData:origData];
        return [combined copy];
    }
    return tag;
}

static id lc_kc_unprefix_tag(id tag) {
    if (!containerKeychainPrefix || !tag) return tag;
    if ([tag isKindOfClass:NSString.class]) {
        return lc_kc_unprefix_string((NSString *)tag);
    }
    if ([tag isKindOfClass:NSData.class]) {
        NSData *prefixData = [containerKeychainPrefix dataUsingEncoding:NSUTF8StringEncoding];
        NSData *data = (NSData *)tag;
        if (data.length >= prefixData.length &&
            memcmp(data.bytes, prefixData.bytes, prefixData.length) == 0) {
            return [data subdataWithRange:NSMakeRange(prefixData.length, data.length - prefixData.length)];
        }
    }
    return tag;
}

static BOOL lc_kc_has_scoped_primary_key(NSDictionary *dict) {
    if (!dict || !containerKeychainPrefix) return NO;
    id svc = dict[(__bridge id)kSecAttrService];
    if ([svc isKindOfClass:NSString.class] && [(NSString *)svc hasPrefix:containerKeychainPrefix]) {
        return YES;
    }
    id srv = dict[(__bridge id)kSecAttrServer];
    if ([srv isKindOfClass:NSString.class] && [(NSString *)srv hasPrefix:containerKeychainPrefix]) {
        return YES;
    }
    id tag = dict[(__bridge id)kSecAttrApplicationTag];
    if ([tag isKindOfClass:NSString.class] && [(NSString *)tag hasPrefix:containerKeychainPrefix]) {
        return YES;
    }
    if ([tag isKindOfClass:NSData.class]) {
        NSData *prefixData = [containerKeychainPrefix dataUsingEncoding:NSUTF8StringEncoding];
        NSData *data = (NSData *)tag;
        if (data.length >= prefixData.length &&
            memcmp(data.bytes, prefixData.bytes, prefixData.length) == 0) {
            return YES;
        }
    }
    return NO;
}

static void lc_kc_scope_dict(NSMutableDictionary *dict, BOOL isAdd, BOOL includeAlis) {
    if (!dict) return;
    // Persistent ref queries already uniquely reference a specific Keychain row
    if (!isAdd && dict[(__bridge id)kSecValuePersistentRef]) {
        return;
    }
    dict[(__bridge id)kSecAttrAccessGroup] = accessGroup;
    if (containerId.length == 0) return;

    if (includeAlis) {
        dict[@"alis"] = containerId;
    }

    id secClass = dict[(__bridge id)kSecClass];
    id svc = dict[(__bridge id)kSecAttrService];
    if ([svc isKindOfClass:NSString.class]) {
        dict[(__bridge id)kSecAttrService] = lc_kc_prefix_string((NSString *)svc);
    } else if (isAdd && [secClass isEqual:(__bridge id)kSecClassGenericPassword]) {
        dict[(__bridge id)kSecAttrService] = lc_kc_prefix_string(@"");
    }

    id srv = dict[(__bridge id)kSecAttrServer];
    if ([srv isKindOfClass:NSString.class]) {
        dict[(__bridge id)kSecAttrServer] = lc_kc_prefix_string((NSString *)srv);
    } else if (isAdd && [secClass isEqual:(__bridge id)kSecClassInternetPassword]) {
        dict[(__bridge id)kSecAttrServer] = lc_kc_prefix_string(@"");
    }

    id tag = dict[(__bridge id)kSecAttrApplicationTag];
    if (tag) {
        dict[(__bridge id)kSecAttrApplicationTag] = lc_kc_prefix_tag(tag);
    }
}

static void lc_kc_scope_key_params(NSMutableDictionary *params, BOOL includeAlis) {
    if (!params) return;
    params[(__bridge id)kSecAttrAccessGroup] = accessGroup;
    if (containerId.length == 0) return;

    if (includeAlis) {
        params[@"alis"] = containerId;
    }
    if (params[(__bridge id)kSecAttrApplicationTag]) {
        params[(__bridge id)kSecAttrApplicationTag] = lc_kc_prefix_tag(params[(__bridge id)kSecAttrApplicationTag]);
    }
    for (id subKey in @[(__bridge id)kSecPrivateKeyAttrs, (__bridge id)kSecPublicKeyAttrs]) {
        id subAttrs = params[subKey];
        if ([subAttrs isKindOfClass:NSDictionary.class]) {
            NSMutableDictionary *subMut = [(NSDictionary *)subAttrs mutableCopy];
            subMut[(__bridge id)kSecAttrAccessGroup] = accessGroup;
            if (includeAlis) {
                subMut[@"alis"] = containerId;
            }
            if (subMut[(__bridge id)kSecAttrApplicationTag]) {
                subMut[(__bridge id)kSecAttrApplicationTag] = lc_kc_prefix_tag(subMut[(__bridge id)kSecAttrApplicationTag]);
            }
            params[subKey] = subMut;
        }
    }
}

static NSDictionary *lc_kc_unscope_item_dict(NSDictionary *item, BOOL *didModify) {
    if (![item isKindOfClass:NSDictionary.class]) return item;
    id svc = item[(__bridge id)kSecAttrService];
    id srv = item[(__bridge id)kSecAttrServer];
    id tag = item[(__bridge id)kSecAttrApplicationTag];
    id newSvc = [svc isKindOfClass:NSString.class] ? lc_kc_unprefix_string((NSString *)svc) : svc;
    id newSrv = [srv isKindOfClass:NSString.class] ? lc_kc_unprefix_string((NSString *)srv) : srv;
    id newTag = tag ? lc_kc_unprefix_tag(tag) : nil;
    if (newSvc == svc && newSrv == srv && newTag == tag) {
        return item;
    }
    NSMutableDictionary *copy = [item mutableCopy];
    if (newSvc != svc && newSvc) copy[(__bridge id)kSecAttrService] = newSvc;
    if (newSrv != srv && newSrv) copy[(__bridge id)kSecAttrServer] = newSrv;
    if (newTag != tag && newTag) copy[(__bridge id)kSecAttrApplicationTag] = newTag;
    if (didModify) *didModify = YES;
    return [copy copy];
}

static void lc_kc_unscope_result(CFTypeRef *result) {
    if (!result || !*result || !containerKeychainPrefix) return;
    id obj = (__bridge id)*result;
    if ([obj isKindOfClass:NSDictionary.class]) {
        BOOL modified = NO;
        NSDictionary *clean = lc_kc_unscope_item_dict((NSDictionary *)obj, &modified);
        if (modified) {
            CFRelease(*result);
            *result = CFBridgingRetain(clean);
        }
    } else if ([obj isKindOfClass:NSArray.class]) {
        NSArray *arr = (NSArray *)obj;
        BOOL anyModified = NO;
        NSMutableArray *cleanArr = [NSMutableArray arrayWithCapacity:arr.count];
        for (id elem in arr) {
            if ([elem isKindOfClass:NSDictionary.class]) {
                BOOL m = NO;
                [cleanArr addObject:lc_kc_unscope_item_dict((NSDictionary *)elem, &m)];
                if (m) anyModified = YES;
            } else {
                [cleanArr addObject:elem];
            }
        }
        if (anyModified) {
            CFRelease(*result);
            *result = CFBridgingRetain([cleanArr copy]);
        }
    }
}

OSStatus new_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result) {
    if (!attributes) return orig_SecItemAdd(attributes, result);
    NSMutableDictionary *attributesCopy = ((__bridge NSDictionary *)attributes).mutableCopy;
    lc_kc_scope_dict(attributesCopy, YES, YES);
    
    OSStatus status = orig_SecItemAdd((__bridge CFDictionaryRef)attributesCopy, result);
    if (status == errSecParam && containerId.length > 0) {
        [attributesCopy removeObjectForKey:@"alis"];
        status = orig_SecItemAdd((__bridge CFDictionaryRef)attributesCopy, result);
    }
    if(status == errSecParam) {
        return orig_SecItemAdd(attributes, result);
    }
    if (status == errSecSuccess) {
        lc_kc_unscope_result(result);
    }
    
    return status;
}

OSStatus new_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    if (!query) return orig_SecItemCopyMatching(query, result);
    NSMutableDictionary *queryCopy = ((__bridge NSDictionary *)query).mutableCopy;
    lc_kc_scope_dict(queryCopy, NO, YES);
    OSStatus status = orig_SecItemCopyMatching((__bridge CFDictionaryRef)queryCopy, result);
    // Retry without 'alis' on errSecParam, OR on errSecItemNotFound ONLY if the query is already
    // strictly isolated by a container-prefixed service/server/applicationTag (e.g. SecKey items
    // created without 'alis'). Wildcard queries never drop 'alis' on errSecItemNotFound.
    if (containerId.length > 0 && queryCopy[@"alis"] &&
        (status == errSecParam || (status == errSecItemNotFound && lc_kc_has_scoped_primary_key(queryCopy)))) {
        [queryCopy removeObjectForKey:@"alis"];
        status = orig_SecItemCopyMatching((__bridge CFDictionaryRef)queryCopy, result);
    }
    if(status == errSecParam) {
        // if this search don't support kSecAttrAccessGroup, we just use the original search
        return orig_SecItemCopyMatching(query, result);
    }
    if (status == errSecSuccess) {
        lc_kc_unscope_result(result);
    }
    
    return status;
}

OSStatus new_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributesToUpdate) {
    if (!query || !attributesToUpdate) return orig_SecItemUpdate(query, attributesToUpdate);
    NSMutableDictionary *queryCopy = ((__bridge NSDictionary *)query).mutableCopy;
    lc_kc_scope_dict(queryCopy, NO, YES);
    
    NSMutableDictionary *attrCopy = ((__bridge NSDictionary *)attributesToUpdate).mutableCopy;
    lc_kc_scope_dict(attrCopy, NO, NO);

    OSStatus status = orig_SecItemUpdate((__bridge CFDictionaryRef)queryCopy, (__bridge CFDictionaryRef)attrCopy);
    if (containerId.length > 0 && queryCopy[@"alis"] &&
        (status == errSecParam || (status == errSecItemNotFound && lc_kc_has_scoped_primary_key(queryCopy)))) {
        [queryCopy removeObjectForKey:@"alis"];
        status = orig_SecItemUpdate((__bridge CFDictionaryRef)queryCopy, (__bridge CFDictionaryRef)attrCopy);
    }

    if(status == errSecParam) {
        return orig_SecItemUpdate(query, attributesToUpdate);
    }
    
    return status;
}

OSStatus new_SecItemDelete(CFDictionaryRef query){
    if (!query) return orig_SecItemDelete(query);
    NSMutableDictionary *queryCopy = ((__bridge NSDictionary *)query).mutableCopy;
    lc_kc_scope_dict(queryCopy, NO, YES);
    OSStatus status = orig_SecItemDelete((__bridge CFDictionaryRef)queryCopy);
    if (containerId.length > 0 && queryCopy[@"alis"] &&
        (status == errSecParam || (status == errSecItemNotFound && lc_kc_has_scoped_primary_key(queryCopy)))) {
        [queryCopy removeObjectForKey:@"alis"];
        status = orig_SecItemDelete((__bridge CFDictionaryRef)queryCopy);
    }
    if(status == errSecParam) {
        return orig_SecItemDelete(query);
    }
    
    return status;
}

SecKeyRef new_SecKeyCreateRandomKey(CFDictionaryRef parameters, CFErrorRef *error) {
    if (!parameters) return orig_SecKeyCreateRandomKey(parameters, error);
    NSMutableDictionary *paramsCopy = ((__bridge NSDictionary *)parameters).mutableCopy;
    lc_kc_scope_key_params(paramsCopy, YES);
    SecKeyRef key = orig_SecKeyCreateRandomKey((__bridge CFDictionaryRef)paramsCopy, error);
    if (!key && containerId.length > 0) {
        if (error && *error) { CFRelease(*error); *error = NULL; }
        NSMutableDictionary *noAlisCopy = ((__bridge NSDictionary *)parameters).mutableCopy;
        lc_kc_scope_key_params(noAlisCopy, NO);
        key = orig_SecKeyCreateRandomKey((__bridge CFDictionaryRef)noAlisCopy, error);
    }
    if(!key && error && *error) {
        CFRelease(*error);
        *error = NULL;
        key = orig_SecKeyCreateRandomKey(parameters, error);
    }
    
    return key;
}

SecKeyRef new_SecKeyCreateWithData(CFDataRef keyData, CFDictionaryRef parameters, CFErrorRef *error) {
    if (!parameters) return orig_SecKeyCreateWithData(keyData, parameters, error);
    NSMutableDictionary *paramsCopy = ((__bridge NSDictionary *)parameters).mutableCopy;
    lc_kc_scope_key_params(paramsCopy, YES);
    SecKeyRef key = orig_SecKeyCreateWithData(keyData, (__bridge CFDictionaryRef)paramsCopy, error);
    if (!key && containerId.length > 0) {
        if (error && *error) { CFRelease(*error); *error = NULL; }
        NSMutableDictionary *noAlisCopy = ((__bridge NSDictionary *)parameters).mutableCopy;
        lc_kc_scope_key_params(noAlisCopy, NO);
        key = orig_SecKeyCreateWithData(keyData, (__bridge CFDictionaryRef)noAlisCopy, error);
    }
    if(!key && error && *error) {
        CFRelease(*error);
        *error = NULL;
        key = orig_SecKeyCreateWithData(keyData, parameters, error);
    }
    
    return key;
}

OSStatus new_SecKeyGeneratePair(CFDictionaryRef parameters, SecKeyRef *publicKey, SecKeyRef *privateKey) {
    if (!parameters) return orig_SecKeyGeneratePair(parameters, publicKey, privateKey);
    NSMutableDictionary *queryCopy = ((__bridge NSDictionary *)parameters).mutableCopy;
    lc_kc_scope_key_params(queryCopy, YES);
    OSStatus status = orig_SecKeyGeneratePair((__bridge CFDictionaryRef)queryCopy, publicKey, privateKey);
    if (status == errSecParam && containerId.length > 0) {
        NSMutableDictionary *noAlisCopy = ((__bridge NSDictionary *)parameters).mutableCopy;
        lc_kc_scope_key_params(noAlisCopy, NO);
        status = orig_SecKeyGeneratePair((__bridge CFDictionaryRef)noAlisCopy, publicKey, privateKey);
    }
    if(status == errSecParam) {
        return orig_SecKeyGeneratePair(parameters, publicKey, privateKey);
    }
    
    return status;
}

void SecItemGuestHooksInit(void)  {

    const char *homeEnv = getenv("HOME");
    containerId = homeEnv ? [NSString stringWithUTF8String:homeEnv].lastPathComponent : @"";
    if (containerId.length > 0) {
        containerKeychainPrefix = [NSString stringWithFormat:@"lc:%@:", containerId];
    }
    NSDictionary* infoDict = [NSUserDefaults guestContainerInfo];
    int keychainGroupId = [infoDict[@"keychainGroupId"] intValue];
    NSString* groupId = [LCSharedUtils teamIdentifier];
    if(keychainGroupId == 0) {
        accessGroup = [NSString stringWithFormat:@"%@.com.kdt.livecontainer.shared", groupId];
    } else {
        accessGroup = [NSString stringWithFormat:@"%@.com.kdt.livecontainer.shared.%d", groupId, keychainGroupId];
    }
    
    // check if the keychain access group is available
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrAccount: @"NonExistentKey",
        (__bridge id)kSecAttrService: @"NonExistentService",
        (__bridge id)kSecAttrAccessGroup: accessGroup,
        (__bridge id)kSecReturnData: @NO
    };
    
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, NULL);
    if(status == errSecMissingEntitlement) {
        NSLog(@"[LC] failed to access keychain access group %@", accessGroup);
        return;
    }
    
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, SecItemAdd, new_SecItemAdd, nil);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, SecItemCopyMatching, new_SecItemCopyMatching, nil);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, SecItemUpdate, new_SecItemUpdate, nil);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, SecItemDelete, new_SecItemDelete, nil);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, SecKeyCreateRandomKey, new_SecKeyCreateRandomKey, nil);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, SecKeyCreateWithData, new_SecKeyCreateWithData, nil);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, SecKeyGeneratePair, new_SecKeyGeneratePair, nil);
}
