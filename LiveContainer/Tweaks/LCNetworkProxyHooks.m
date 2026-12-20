//
//  LCNetworkProxyHooks.m
//  LiveContainerShared
//
//  Per-container proxy enforcement across 3 layers (JIT-less compatible):
//   1. iOS 17+ NWProxyConfig builder for WKWebsiteDataStore.proxyConfigurations
//   2. NSURLSessionConfiguration proxy dictionary injection (CFNetwork)
//   3. BSD socket connect() SOCKS5 / HTTP CONNECT tunnel for native stacks
//

@import Foundation;
@import ObjectiveC;
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#import "../../litehook/src/litehook.h"
#import "../utils.h"
#import "Tweaks.h"

#pragma mark - iOS 17+ NWProxyConfig Builder (dynamic, zero hard link)

static BOOL lc_should_sinkhole_killswitch(LCPrivacyRuntimeConfig *cfg) {
    return cfg.enabled && cfg.proxyEnabled && cfg.blockWithoutProxy && !cfg.hasActiveProxyEndpoint;
}

id LCCreateNWProxyConfigIfAvailable(void) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    BOOL killSwitch = lc_should_sinkhole_killswitch(cfg);
    if (!cfg.hasActiveProxyEndpoint && !killSwitch) return nil;

    if (@available(iOS 17.0, *)) {
        void *nwHandle = dlopen("/System/Library/Frameworks/Network.framework/Network", RTLD_LAZY);
        if (!nwHandle) return nil;

        typedef void *(*fn_endpoint_create_host)(const char *hostname, const char *port);
        typedef void *(*fn_proxy_create_socksv5)(void *endpoint);
        typedef void *(*fn_proxy_create_http_connect)(void *endpoint, void *tls_options);
        typedef void (*fn_proxy_set_user_pass)(void *config, const char *username, const char *password);

        fn_endpoint_create_host p_endpoint_create = (fn_endpoint_create_host)dlsym(nwHandle, "nw_endpoint_create_host");
        fn_proxy_create_socksv5 p_create_socks5 = (fn_proxy_create_socksv5)dlsym(nwHandle, "nw_proxy_config_create_socksv5");
        fn_proxy_create_http_connect p_create_http = (fn_proxy_create_http_connect)dlsym(nwHandle, "nw_proxy_config_create_http_connect");
        fn_proxy_set_user_pass p_set_auth = (fn_proxy_set_user_pass)dlsym(nwHandle, "nw_proxy_config_set_username_and_password");

        if (!p_endpoint_create) return nil;

        const char *hostCStr = killSwitch ? "127.0.0.1" : cfg.proxyHost.UTF8String;
        char portBuf[16];
        snprintf(portBuf, sizeof(portBuf), "%ld", (long)(killSwitch ? 9 : cfg.proxyPort));
        void *rawEndpoint = p_endpoint_create(hostCStr, portBuf);
        if (!rawEndpoint) return nil;
        id endpoint = CFBridgingRelease(rawEndpoint);

        void *rawProxyCfg = NULL;
        if (!killSwitch && [cfg.proxyType isEqualToString:@"http"]) {
            if (p_create_http) {
                rawProxyCfg = p_create_http((__bridge void *)endpoint, NULL);
            }
        } else {
            if (p_create_socks5) {
                rawProxyCfg = p_create_socks5((__bridge void *)endpoint);
            }
        }

        if (!rawProxyCfg) return nil;
        id proxyCfg = CFBridgingRelease(rawProxyCfg);

        if (!killSwitch && p_set_auth && cfg.proxyUsername.length > 0) {
            p_set_auth((__bridge void *)proxyCfg,
                       cfg.proxyUsername.UTF8String,
                       (cfg.proxyPassword ?: @"").UTF8String);
        }
        return proxyCfg;
    }
    return nil;
}

#pragma mark - NSURLSessionConfiguration Proxy Injection

static NSDictionary *lc_build_cfnetwork_proxy_dict(void) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (lc_should_sinkhole_killswitch(cfg)) {
        return @{
            @"SOCKSEnable": @YES,
            @"SOCKSProxy": @"127.0.0.1",
            @"SOCKSPort": @(9),
        };
    }
    if (!cfg.hasActiveProxyEndpoint) return nil;

    NSMutableDictionary *dict = [NSMutableDictionary dictionary];
    if ([cfg.proxyType isEqualToString:@"http"]) {
        dict[@"HTTPEnable"] = @YES;
        dict[@"HTTPProxy"] = cfg.proxyHost;
        dict[@"HTTPPort"] = @(cfg.proxyPort);
        dict[@"HTTPSEnable"] = @YES;
        dict[@"HTTPSProxy"] = cfg.proxyHost;
        dict[@"HTTPSPort"] = @(cfg.proxyPort);
        if (cfg.proxyUsername.length > 0) {
            dict[@"HTTPProxyUsername"] = cfg.proxyUsername;
            dict[@"HTTPProxyPassword"] = cfg.proxyPassword ?: @"";
        }
    } else {
        dict[@"SOCKSEnable"] = @YES;
        dict[@"SOCKSProxy"] = cfg.proxyHost;
        dict[@"SOCKSPort"] = @(cfg.proxyPort);
        if (cfg.proxyUsername.length > 0) {
            dict[@"SOCKSUser"] = cfg.proxyUsername;
            dict[@"SOCKSPass"] = cfg.proxyPassword ?: @"";
        }
    }
    return dict;
}

@implementation NSURLSessionConfiguration (LCPrivacyProxy)

+ (NSURLSessionConfiguration *)lcpriv_defaultSessionConfiguration {
    NSURLSessionConfiguration *config = [self lcpriv_defaultSessionConfiguration];
    NSDictionary *proxyDict = lc_build_cfnetwork_proxy_dict();
    if (proxyDict) {
        config.connectionProxyDictionary = proxyDict;
    }
    return config;
}

+ (NSURLSessionConfiguration *)lcpriv_ephemeralSessionConfiguration {
    NSURLSessionConfiguration *config = [self lcpriv_ephemeralSessionConfiguration];
    NSDictionary *proxyDict = lc_build_cfnetwork_proxy_dict();
    if (proxyDict) {
        config.connectionProxyDictionary = proxyDict;
    }
    return config;
}

+ (NSURLSessionConfiguration *)lcpriv_backgroundSessionConfigurationWithIdentifier:(NSString *)identifier {
    NSURLSessionConfiguration *config = [self lcpriv_backgroundSessionConfigurationWithIdentifier:identifier];
    NSDictionary *proxyDict = lc_build_cfnetwork_proxy_dict();
    if (proxyDict) {
        config.connectionProxyDictionary = proxyDict;
    }
    return config;
}

- (NSDictionary *)lcpriv_connectionProxyDictionary {
    NSDictionary *proxyDict = lc_build_cfnetwork_proxy_dict();
    if (proxyDict) {
        return proxyDict;
    }
    return [self lcpriv_connectionProxyDictionary];
}

- (void)lcpriv_setConnectionProxyDictionary:(NSDictionary *)dict {
    NSDictionary *proxyDict = lc_build_cfnetwork_proxy_dict();
    if (proxyDict) {
        [self lcpriv_setConnectionProxyDictionary:proxyDict];
        return;
    }
    [self lcpriv_setConnectionProxyDictionary:dict];
}

@end

#pragma mark - iOS 17+ Network.framework (nw_connection_create) Proxy Hook

static void *(*orig_nw_connection_create)(void *endpoint, void *parameters) = NULL;
static void *(*p_nw_privacy_context_create)(const char *description) = NULL;
static void (*p_nw_privacy_context_add_proxy)(void *privacy_context, void *proxy_config) = NULL;
static void (*p_nw_parameters_set_privacy_context)(void *parameters, void *privacy_context) = NULL;

static void *hook_nw_connection_create(void *endpoint, void *parameters) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if ((cfg.hasActiveProxyEndpoint || lc_should_sinkhole_killswitch(cfg)) && parameters &&
        p_nw_privacy_context_create && p_nw_privacy_context_add_proxy && p_nw_parameters_set_privacy_context) {
        static id gNWPrivacyCtx = nil;
        static dispatch_once_t onceToken;
        dispatch_once(&onceToken, ^{
            id nwProxy = LCCreateNWProxyConfigIfAvailable();
            if (nwProxy) {
                void *rawCtx = p_nw_privacy_context_create("com.lc.container.proxy");
                if (rawCtx) {
                    id ctx = CFBridgingRelease(rawCtx);
                    p_nw_privacy_context_add_proxy((__bridge void *)ctx, (__bridge void *)nwProxy);
                    gNWPrivacyCtx = ctx;
                }
            }
        });
        if (gNWPrivacyCtx) {
            p_nw_parameters_set_privacy_context(parameters, (__bridge void *)gNWPrivacyCtx);
        }
    }
    return orig_nw_connection_create ? orig_nw_connection_create(endpoint, parameters) : NULL;
}

#pragma mark - BSD Socket connect() Tunneling (SOCKS5 & HTTP CONNECT)

static int (*orig_connect)(int, const struct sockaddr *, socklen_t) = connect;

static bool lc_is_bypass_address(const struct sockaddr *addr) {
    if (!addr) return true;
    if (addr->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        uint32_t ip = ntohl(sin->sin_addr.s_addr);
        // 127.0.0.0/8 (loopback), 0.0.0.0/8, 169.254.0.0/16 (link-local)
        if ((ip & 0xFF000000U) == 0x7F000000U) return true;
        if ((ip & 0xFF000000U) == 0x00000000U) return true;
        if ((ip & 0xFFFF0000U) == 0xA9FE0000U) return true;
        return false;
    } else if (addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        if (IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr) ||
            IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr) ||
            IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr)) {
            return true;
        }
        return false;
    }
    // Bypass AF_UNIX, AF_SYSTEM, etc.
    return true;
}

static ssize_t lc_send_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return (ssize_t)sent;
}

static ssize_t lc_recv_all(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        got += (size_t)n;
    }
    return (ssize_t)got;
}

static bool lc_socks5_handshake(int fd, const struct sockaddr *target, LCPrivacyRuntimeConfig *cfg) {
    BOOL hasAuth = cfg.proxyUsername.length > 0;
    uint8_t greeting[4] = {0x05, hasAuth ? (uint8_t)2 : (uint8_t)1, 0x00, 0x02};
    size_t greetLen = hasAuth ? 4 : 3;
    if (lc_send_all(fd, greeting, greetLen) < 0) return false;

    uint8_t choice[2] = {0};
    if (lc_recv_all(fd, choice, 2) < 0 || choice[0] != 0x05) return false;

    if (choice[1] == 0x02) {
        if (!hasAuth) return false;
        const char *u = cfg.proxyUsername.UTF8String;
        const char *p = (cfg.proxyPassword ?: @"").UTF8String;
        size_t ulen = strlen(u);
        size_t plen = strlen(p);
        if (ulen > 255 || plen > 255) return false;

        uint8_t authReq[515];
        size_t idx = 0;
        authReq[idx++] = 0x01;
        authReq[idx++] = (uint8_t)ulen;
        memcpy(authReq + idx, u, ulen); idx += ulen;
        authReq[idx++] = (uint8_t)plen;
        memcpy(authReq + idx, p, plen); idx += plen;
        if (lc_send_all(fd, authReq, idx) < 0) return false;

        uint8_t authResp[2] = {0};
        if (lc_recv_all(fd, authResp, 2) < 0 || authResp[1] != 0x00) return false;
    } else if (choice[1] != 0x00) {
        return false;
    }

    uint8_t req[22] = {0};
    size_t reqLen = 0;
    req[0] = 0x05; // VER
    req[1] = 0x01; // CMD = CONNECT
    req[2] = 0x00; // RSV

    if (target->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)target;
        req[3] = 0x01; // IPv4
        memcpy(req + 4, &sin->sin_addr, 4);
        memcpy(req + 8, &sin->sin_port, 2);
        reqLen = 10;
    } else if (target->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)target;
        req[3] = 0x04; // IPv6
        memcpy(req + 4, &sin6->sin6_addr, 16);
        memcpy(req + 20, &sin6->sin6_port, 2);
        reqLen = 22;
    } else {
        return false;
    }

    if (lc_send_all(fd, req, reqLen) < 0) return false;

    uint8_t respHdr[4] = {0};
    if (lc_recv_all(fd, respHdr, 4) < 0 || respHdr[0] != 0x05 || respHdr[1] != 0x00) {
        return false;
    }

    // Drain BND.ADDR + BND.PORT
    uint8_t discard[260];
    if (respHdr[3] == 0x01) {
        if (lc_recv_all(fd, discard, 6) < 0) return false;
    } else if (respHdr[3] == 0x04) {
        if (lc_recv_all(fd, discard, 18) < 0) return false;
    } else if (respHdr[3] == 0x03) {
        uint8_t dlen = 0;
        if (lc_recv_all(fd, &dlen, 1) < 0) return false;
        if (lc_recv_all(fd, discard, (size_t)dlen + 2) < 0) return false;
    } else {
        return false;
    }
    return true;
}

static bool lc_http_connect_handshake(int fd, const struct sockaddr *target, LCPrivacyRuntimeConfig *cfg) {
    char ipBuf[INET6_ADDRSTRLEN] = {0};
    uint16_t port = 0;
    NSString *hostPort = nil;

    if (target->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)target;
        inet_ntop(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf));
        port = ntohs(sin->sin_port);
        hostPort = [NSString stringWithFormat:@"%s:%u", ipBuf, (unsigned)port];
    } else if (target->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)target;
        inet_ntop(AF_INET6, &sin6->sin6_addr, ipBuf, sizeof(ipBuf));
        port = ntohs(sin6->sin6_port);
        hostPort = [NSString stringWithFormat:@"[%s]:%u", ipBuf, (unsigned)port];
    } else {
        return false;
    }

    NSMutableString *reqStr = [NSMutableString stringWithFormat:@"CONNECT %@ HTTP/1.1\r\nHost: %@\r\n", hostPort, hostPort];
    if (cfg.proxyUsername.length > 0) {
        NSString *cred = [NSString stringWithFormat:@"%@:%@", cfg.proxyUsername, cfg.proxyPassword ?: @""];
        NSString *b64 = [[cred dataUsingEncoding:NSUTF8StringEncoding] base64EncodedStringWithOptions:0];
        [reqStr appendFormat:@"Proxy-Authorization: Basic %@\r\n", b64];
    }
    [reqStr appendString:@"\r\n"];

    NSData *reqData = [reqStr dataUsingEncoding:NSUTF8StringEncoding];
    if (lc_send_all(fd, reqData.bytes, reqData.length) < 0) return false;

    char resp[1024];
    size_t total = 0;
    bool foundEnd = false;
    while (total < sizeof(resp) - 1) {
        ssize_t n = recv(fd, resp + total, 1, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        total += (size_t)n;
        resp[total] = '\0';
        if (total >= 4 && strstr(resp, "\r\n\r\n") != NULL) {
            foundEnd = true;
            break;
        }
    }
    if (!foundEnd) return false;
    // Expect "HTTP/1.x 200"
    return (strstr(resp, " 200 ") != NULL || strstr(resp, " 200\r") != NULL);
}

static __thread bool gInProxyConnect = false;

static int hook_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (gInProxyConnect || !cfg.enabled || !cfg.proxyEnabled || lc_is_bypass_address(addr)) {
        return orig_connect(fd, addr, addrlen);
    }

    // Only tunnel TCP stream sockets
    int sockType = 0;
    socklen_t optLen = sizeof(sockType);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &sockType, &optLen) != 0 || sockType != SOCK_STREAM) {
        return orig_connect(fd, addr, addrlen);
    }

    if (!cfg.hasActiveProxyEndpoint) {
        if (cfg.blockWithoutProxy) {
            errno = EHOSTUNREACH;
            return -1;
        }
        return orig_connect(fd, addr, addrlen);
    }

    gInProxyConnect = true;

    struct addrinfo hints = {0};
    hints.ai_family = addr->sa_family;
    hints.ai_socktype = SOCK_STREAM;
    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%ld", (long)cfg.proxyPort);

    struct addrinfo *res = NULL;
    int gaiErr = getaddrinfo(cfg.proxyHost.UTF8String, portStr, &hints, &res);
    if (gaiErr != 0 || !res) {
        // Fallback to any family if socket matches
        hints.ai_family = AF_UNSPEC;
        gaiErr = getaddrinfo(cfg.proxyHost.UTF8String, portStr, &hints, &res);
    }

    if (gaiErr != 0 || !res) {
        gInProxyConnect = false;
        errno = EHOSTUNREACH;
        return -1;
    }

    // Pick first address matching socket's address family (or IPv4-mapped IPv6 if AF_INET6 socket + IPv4 proxy)
    struct sockaddr_storage proxyAddrStorage;
    memset(&proxyAddrStorage, 0, sizeof(proxyAddrStorage));
    const struct sockaddr *proxySockAddr = NULL;
    socklen_t proxySockLen = 0;

    for (struct addrinfo *p = res; p; p = p->ai_next) {
        if (p->ai_family == addr->sa_family) {
            memcpy(&proxyAddrStorage, p->ai_addr, p->ai_addrlen);
            proxySockAddr = (const struct sockaddr *)&proxyAddrStorage;
            proxySockLen = p->ai_addrlen;
            break;
        }
    }
    if (!proxySockAddr && addr->sa_family == AF_INET6) {
        for (struct addrinfo *p = res; p; p = p->ai_next) {
            if (p->ai_family == AF_INET) {
                int v6only = 0;
                setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
                const struct sockaddr_in *sin4 = (const struct sockaddr_in *)p->ai_addr;
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&proxyAddrStorage;
                sin6->sin6_family = AF_INET6;
                sin6->sin6_port = sin4->sin_port;
                sin6->sin6_addr.s6_addr[10] = 0xFF;
                sin6->sin6_addr.s6_addr[11] = 0xFF;
                memcpy(&sin6->sin6_addr.s6_addr[12], &sin4->sin_addr, 4);
                proxySockAddr = (const struct sockaddr *)sin6;
                proxySockLen = sizeof(struct sockaddr_in6);
                break;
            }
        }
    }
    freeaddrinfo(res);

    if (!proxySockAddr) {
        gInProxyConnect = false;
        errno = EAFNOSUPPORT;
        return -1;
    }

    // Save non-blocking state and timeouts
    int origFlags = fcntl(fd, F_GETFL, 0);
    bool wasNonBlocking = (origFlags >= 0) && ((origFlags & O_NONBLOCK) != 0);
    if (wasNonBlocking) {
        fcntl(fd, F_SETFL, origFlags & ~O_NONBLOCK);
    }

    struct timeval origRcvTo = {0}, origSndTo = {0};
    socklen_t tvLen = sizeof(struct timeval);
    bool hadRcvTo = (getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &origRcvTo, &tvLen) == 0);
    tvLen = sizeof(struct timeval);
    bool hadSndTo = (getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &origSndTo, &tvLen) == 0);

    struct timeval handshakeTo = { .tv_sec = 8, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &handshakeTo, sizeof(handshakeTo));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &handshakeTo, sizeof(handshakeTo));

    int cRet = orig_connect(fd, proxySockAddr, proxySockLen);

    bool ok = false;
    if (cRet == 0) {
        if ([cfg.proxyType isEqualToString:@"http"]) {
            ok = lc_http_connect_handshake(fd, addr, cfg);
        } else {
            ok = lc_socks5_handshake(fd, addr, cfg);
        }
    }

    if (hadRcvTo) setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &origRcvTo, sizeof(origRcvTo));
    if (hadSndTo) setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &origSndTo, sizeof(origSndTo));
    if (wasNonBlocking) {
        fcntl(fd, F_SETFL, origFlags);
    }

    gInProxyConnect = false;

    if (!ok) {
        errno = ECONNREFUSED;
        return -1;
    }
    return 0;
}

#pragma mark - Initialization

void LCNetworkProxyHooksInit(void) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled || !cfg.proxyEnabled) return;

    if (cfg.hasActiveProxyEndpoint || lc_should_sinkhole_killswitch(cfg)) {
        swizzleClassMethod(NSURLSessionConfiguration.class,
                           @selector(defaultSessionConfiguration),
                           @selector(lcpriv_defaultSessionConfiguration));
        swizzleClassMethod(NSURLSessionConfiguration.class,
                           @selector(ephemeralSessionConfiguration),
                           @selector(lcpriv_ephemeralSessionConfiguration));
        swizzleClassMethod(NSURLSessionConfiguration.class,
                           @selector(backgroundSessionConfigurationWithIdentifier:),
                           @selector(lcpriv_backgroundSessionConfigurationWithIdentifier:));

        // NSURLSessionConfiguration is a class cluster (__NSCFURLSessionConfiguration)
        Class concreteCfgCls = [NSURLSessionConfiguration.defaultSessionConfiguration class];
        Class targetCls = concreteCfgCls ?: NSURLSessionConfiguration.class;
        if (class_getInstanceMethod(targetCls, @selector(connectionProxyDictionary))) {
            Method mHookGet = class_getInstanceMethod(NSURLSessionConfiguration.class, @selector(lcpriv_connectionProxyDictionary));
            if (targetCls != NSURLSessionConfiguration.class && mHookGet) {
                class_addMethod(targetCls, @selector(lcpriv_connectionProxyDictionary), method_getImplementation(mHookGet), method_getTypeEncoding(mHookGet));
            }
            swizzle(targetCls, @selector(connectionProxyDictionary), @selector(lcpriv_connectionProxyDictionary));
        }
        if (class_getInstanceMethod(targetCls, @selector(setConnectionProxyDictionary:))) {
            Method mHookSet = class_getInstanceMethod(NSURLSessionConfiguration.class, @selector(lcpriv_setConnectionProxyDictionary:));
            if (targetCls != NSURLSessionConfiguration.class && mHookSet) {
                class_addMethod(targetCls, @selector(lcpriv_setConnectionProxyDictionary:), method_getImplementation(mHookSet), method_getTypeEncoding(mHookSet));
            }
            swizzle(targetCls, @selector(setConnectionProxyDictionary:), @selector(lcpriv_setConnectionProxyDictionary:));
        }

        // iOS 17+ Network.framework (nw_connection_create) proxy injection with remote DNS
        if (@available(iOS 17.0, *)) {
            void *nwHandle = dlopen("/System/Library/Frameworks/Network.framework/Network", RTLD_LAZY);
            if (nwHandle) {
                orig_nw_connection_create = dlsym(nwHandle, "nw_connection_create");
                p_nw_privacy_context_create = dlsym(nwHandle, "nw_privacy_context_create");
                p_nw_privacy_context_add_proxy = dlsym(nwHandle, "nw_privacy_context_add_proxy");
                p_nw_parameters_set_privacy_context = dlsym(nwHandle, "nw_parameters_set_privacy_context");
                if (orig_nw_connection_create && p_nw_privacy_context_create &&
                    p_nw_privacy_context_add_proxy && p_nw_parameters_set_privacy_context) {
                    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, orig_nw_connection_create, hook_nw_connection_create, nil);
                }
            }
        }
    }

    if (cfg.hasActiveProxyEndpoint || cfg.blockWithoutProxy) {
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, connect, hook_connect, nil);
    }
}
