//
//  LCNetworkProxyHooks.m
//  LiveContainerShared
//
//  Per-container proxy enforcement across 3 layers (JIT-less compatible):
//   1. iOS 17+ NWProxyConfig builder (fail-closed) for WKWebsiteDataStore & NSURLSessionConfiguration
//   2. NSURLSessionConfiguration proxy dictionary + Accept-Language parity (CFNetwork)
//   3. BSD socket connect() SOCKS5/HTTP CONNECT tunnel + UDP/QUIC leak blocker
//

@import Foundation;
@import ObjectiveC;
#include <objc/message.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <os/lock.h>
#include <string.h>
#include <time.h>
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
        typedef void (*fn_proxy_set_failover_allowed)(void *config, bool failover_allowed);

        fn_endpoint_create_host p_endpoint_create = (fn_endpoint_create_host)dlsym(nwHandle, "nw_endpoint_create_host");
        fn_proxy_create_socksv5 p_create_socks5 = (fn_proxy_create_socksv5)dlsym(nwHandle, "nw_proxy_config_create_socksv5");
        fn_proxy_create_http_connect p_create_http = (fn_proxy_create_http_connect)dlsym(nwHandle, "nw_proxy_config_create_http_connect");
        fn_proxy_set_user_pass p_set_auth = (fn_proxy_set_user_pass)dlsym(nwHandle, "nw_proxy_config_set_username_and_password");
        fn_proxy_set_failover_allowed p_set_failover_allowed = (fn_proxy_set_failover_allowed)dlsym(nwHandle, "nw_proxy_config_set_failover_allowed");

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
        // Explicitly disallow failover to direct IP if proxy is unreachable (fail-closed)
        if (p_set_failover_allowed) {
            p_set_failover_allowed((__bridge void *)proxyCfg, false);
        }
        return proxyCfg;
    }
    return nil;
}

#pragma mark - NSURLSessionConfiguration Proxy & Accept-Language Injection

static NSString *lc_cfnetwork_key(const char *symbolName, NSString *fallback) {
    static void *cfHandle = NULL;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        cfHandle = dlopen("/System/Library/Frameworks/CFNetwork.framework/CFNetwork", RTLD_LAZY);
    });
    if (cfHandle) {
        CFStringRef *sym = (CFStringRef *)dlsym(cfHandle, symbolName);
        if (sym && *sym) {
            return (__bridge NSString *)(*sym);
        }
    }
    return fallback;
}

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
            NSString *userKey = lc_cfnetwork_key("kCFProxyUsernameKey", @"kCFProxyUsernameKey");
            NSString *passKey = lc_cfnetwork_key("kCFProxyPasswordKey", @"kCFProxyPasswordKey");
            dict[userKey] = cfg.proxyUsername;
            dict[passKey] = cfg.proxyPassword ?: @"";
        }
    } else {
        dict[@"SOCKSEnable"] = @YES;
        dict[@"SOCKSProxy"] = cfg.proxyHost;
        dict[@"SOCKSPort"] = @(cfg.proxyPort);
        if (cfg.proxyUsername.length > 0) {
            NSString *userKey = lc_cfnetwork_key("kCFStreamPropertySOCKSUser", @"kCFStreamPropertySOCKSUser");
            NSString *passKey = lc_cfnetwork_key("kCFStreamPropertySOCKSPassword", @"kCFStreamPropertySOCKSPassword");
            dict[userKey] = cfg.proxyUsername;
            dict[passKey] = cfg.proxyPassword ?: @"";
        }
    }
    return dict;
}

static NSString *lc_build_accept_language_header(LCPrivacyRuntimeConfig *cfg) {
    if (!cfg.enabled || !cfg.spoofLocaleAndTimezone || cfg.languageCode.length == 0) return nil;
    NSString *lang = cfg.languageCode;
    NSString *base = [lang componentsSeparatedByString:@"-"].firstObject;
    if (base.length > 0 && ![base isEqualToString:lang]) {
        return [NSString stringWithFormat:@"%@,%@;q=0.9", lang, base];
    }
    return lang;
}

static void lc_apply_session_config_hooks(NSURLSessionConfiguration *config) {
    if (!config) return;
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled) return;

    NSDictionary *proxyDict = lc_build_cfnetwork_proxy_dict();
    if (proxyDict) {
        config.connectionProxyDictionary = proxyDict;
        if (@available(iOS 17.0, *)) {
            SEL setProxyCfgsSel = NSSelectorFromString(@"setProxyConfigurations:");
            if ([config respondsToSelector:setProxyCfgsSel]) {
                id nwProxy = LCCreateNWProxyConfigIfAvailable();
                if (nwProxy) {
                    ((void (*)(id, SEL, id))objc_msgSend)(config, setProxyCfgsSel, @[nwProxy]);
                }
            }
        }
    }

    NSString *acceptLang = lc_build_accept_language_header(cfg);
    if (acceptLang.length > 0) {
        NSMutableDictionary *headers = config.HTTPAdditionalHeaders ? [config.HTTPAdditionalHeaders mutableCopy] : [NSMutableDictionary dictionary];
        if (!headers[@"Accept-Language"] && !headers[@"accept-language"]) {
            headers[@"Accept-Language"] = acceptLang;
            config.HTTPAdditionalHeaders = [headers copy];
        }
    }
}

@implementation NSURLSessionConfiguration (LCPrivacyProxy)

+ (NSURLSessionConfiguration *)lcpriv_defaultSessionConfiguration {
    NSURLSessionConfiguration *config = [self lcpriv_defaultSessionConfiguration];
    lc_apply_session_config_hooks(config);
    return config;
}

+ (NSURLSessionConfiguration *)lcpriv_ephemeralSessionConfiguration {
    NSURLSessionConfiguration *config = [self lcpriv_ephemeralSessionConfiguration];
    lc_apply_session_config_hooks(config);
    return config;
}

+ (NSURLSessionConfiguration *)lcpriv_backgroundSessionConfigurationWithIdentifier:(NSString *)identifier {
    NSURLSessionConfiguration *config = [self lcpriv_backgroundSessionConfigurationWithIdentifier:identifier];
    lc_apply_session_config_hooks(config);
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

- (void)lcpriv_setProxyConfigurations:(NSArray *)configs {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (cfg.hasActiveProxyEndpoint || lc_should_sinkhole_killswitch(cfg)) {
        id nwProxy = LCCreateNWProxyConfigIfAvailable();
        if (nwProxy) {
            [self lcpriv_setProxyConfigurations:@[nwProxy]];
            return;
        }
    }
    [self lcpriv_setProxyConfigurations:configs];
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

#pragma mark - BSD Socket connect() Tunneling & UDP Leak Blocker

static int (*orig_connect)(int, const struct sockaddr *, socklen_t) = connect;
static ssize_t (*orig_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t) = sendto;
static ssize_t (*orig_sendmsg)(int, const struct msghdr *, int) = sendmsg;

static bool lc_is_bypass_ipv4(uint32_t ipHostOrder) {
    // 127.0.0.0/8 (loopback), 0.0.0.0/8, 169.254.0.0/16 (link-local)
    if ((ipHostOrder & 0xFF000000U) == 0x7F000000U) return true;
    if ((ipHostOrder & 0xFF000000U) == 0x00000000U) return true;
    if ((ipHostOrder & 0xFFFF0000U) == 0xA9FE0000U) return true;
    return false;
}

static bool lc_is_bypass_address(const struct sockaddr *addr) {
    if (!addr) return true;
    if (addr->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        return lc_is_bypass_ipv4(ntohl(sin->sin_addr.s_addr));
    } else if (addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        if (IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr) ||
            IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr) ||
            IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr)) {
            return true;
        }
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            uint32_t mapped = 0;
            memcpy(&mapped, &sin6->sin6_addr.s6_addr[12], 4);
            return lc_is_bypass_ipv4(ntohl(mapped));
        }
        return false;
    }
    // Bypass AF_UNIX, AF_SYSTEM, etc.
    return true;
}

static bool lc_should_block_udp(LCPrivacyRuntimeConfig *cfg, const struct sockaddr *dest) {
    if (!cfg.enabled || !cfg.proxyEnabled) return false;
    if (!cfg.hasActiveProxyEndpoint && !cfg.blockWithoutProxy) return false;
    if (!dest || lc_is_bypass_address(dest)) return false;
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

// Cached proxy DNS resolution (60s TTL) to avoid per-socket blocking getaddrinfo()
static os_unfair_lock gProxyDnsLock = OS_UNFAIR_LOCK_INIT;
static bool gProxyHasV4 = false;
static bool gProxyHasV6 = false;
static struct sockaddr_in gProxyAddrV4;
static struct sockaddr_in6 gProxyAddrV6;
static time_t gProxyDnsExpiry = 0;

static bool lc_resolve_proxy_address(LCPrivacyRuntimeConfig *cfg, int targetFamily,
                                     int fd, struct sockaddr_storage *outAddr, socklen_t *outLen) {
    time_t now = time(NULL);
    bool haveV4 = false, haveV6 = false;
    struct sockaddr_in v4 = {0};
    struct sockaddr_in6 v6 = {0};

    os_unfair_lock_lock(&gProxyDnsLock);
    bool valid = (gProxyDnsExpiry > now) && (gProxyHasV4 || gProxyHasV6);
    if (valid) {
        haveV4 = gProxyHasV4;
        haveV6 = gProxyHasV6;
        v4 = gProxyAddrV4;
        v6 = gProxyAddrV6;
    }
    os_unfair_lock_unlock(&gProxyDnsLock);

    if (!valid) {
        struct addrinfo hints = {0};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        char portStr[16];
        snprintf(portStr, sizeof(portStr), "%ld", (long)cfg.proxyPort);

        struct addrinfo *res = NULL;
        if (getaddrinfo(cfg.proxyHost.UTF8String, portStr, &hints, &res) != 0 || !res) {
            return false;
        }
        for (struct addrinfo *p = res; p; p = p->ai_next) {
            if (p->ai_family == AF_INET && !haveV4 && p->ai_addrlen >= sizeof(struct sockaddr_in)) {
                memcpy(&v4, p->ai_addr, sizeof(struct sockaddr_in));
                haveV4 = true;
            } else if (p->ai_family == AF_INET6 && !haveV6 && p->ai_addrlen >= sizeof(struct sockaddr_in6)) {
                memcpy(&v6, p->ai_addr, sizeof(struct sockaddr_in6));
                haveV6 = true;
            }
        }
        freeaddrinfo(res);
        if (!haveV4 && !haveV6) return false;

        os_unfair_lock_lock(&gProxyDnsLock);
        gProxyHasV4 = haveV4;
        gProxyHasV6 = haveV6;
        gProxyAddrV4 = v4;
        gProxyAddrV6 = v6;
        gProxyDnsExpiry = now + 60;
        os_unfair_lock_unlock(&gProxyDnsLock);
    }

    memset(outAddr, 0, sizeof(*outAddr));
    if (targetFamily == AF_INET && haveV4) {
        memcpy(outAddr, &v4, sizeof(v4));
        *outLen = sizeof(v4);
        return true;
    }
    if (targetFamily == AF_INET6 && haveV6) {
        memcpy(outAddr, &v6, sizeof(v6));
        *outLen = sizeof(v6);
        return true;
    }
    if (targetFamily == AF_INET6 && haveV4) {
        int v6only = 0;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)outAddr;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = v4.sin_port;
        sin6->sin6_addr.s6_addr[10] = 0xFF;
        sin6->sin6_addr.s6_addr[11] = 0xFF;
        memcpy(&sin6->sin6_addr.s6_addr[12], &v4.sin_addr, 4);
        *outLen = sizeof(struct sockaddr_in6);
        return true;
    }
    return false;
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

    // Read response headers without consuming post-header tunnel payload using MSG_PEEK
    char resp[2048];
    size_t consumed = 0;
    bool foundEnd = false;
    while (consumed < sizeof(resp) - 1) {
        char peekBuf[2048];
        ssize_t n = recv(fd, peekBuf, sizeof(resp) - 1 - consumed, MSG_PEEK);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        memcpy(resp + consumed, peekBuf, (size_t)n);
        resp[consumed + (size_t)n] = '\0';
        char *endPtr = strstr(resp, "\r\n\r\n");
        if (endPtr) {
            size_t headerTotal = (size_t)(endPtr - resp) + 4;
            size_t toDrain = headerTotal - consumed;
            if (lc_recv_all(fd, (uint8_t *)(resp + consumed), toDrain) < 0) return false;
            resp[headerTotal] = '\0';
            foundEnd = true;
            break;
        }
        if (lc_recv_all(fd, (uint8_t *)(resp + consumed), (size_t)n) < 0) return false;
        consumed += (size_t)n;
    }
    if (!foundEnd) return false;

    // Strictly validate ONLY the HTTP status line (e.g. "HTTP/1.1 200 Connection Established\r\n")
    char *lineEnd = strstr(resp, "\r\n");
    if (!lineEnd) return false;
    *lineEnd = '\0';
    if (strncmp(resp, "HTTP/", 5) != 0) return false;
    char *sp = strchr(resp, ' ');
    if (!sp) return false;
    while (*sp == ' ') sp++;
    return (strncmp(sp, "200", 3) == 0 && (sp[3] == ' ' || sp[3] == '\0'));
}

static __thread bool gInProxyConnect = false;

static ssize_t hook_sendto(int fd, const void *buf, size_t len, int flags,
                           const struct sockaddr *dest_addr, socklen_t addrlen) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!gInProxyConnect && lc_should_block_udp(cfg, dest_addr)) {
        int sockType = 0;
        socklen_t optLen = sizeof(sockType);
        if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &sockType, &optLen) == 0 && sockType == SOCK_DGRAM) {
            errno = EHOSTUNREACH;
            return -1;
        }
    }
    return orig_sendto(fd, buf, len, flags, dest_addr, addrlen);
}

static ssize_t hook_sendmsg(int fd, const struct msghdr *msg, int flags) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!gInProxyConnect && msg && msg->msg_name &&
        lc_should_block_udp(cfg, (const struct sockaddr *)msg->msg_name)) {
        int sockType = 0;
        socklen_t optLen = sizeof(sockType);
        if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &sockType, &optLen) == 0 && sockType == SOCK_DGRAM) {
            errno = EHOSTUNREACH;
            return -1;
        }
    }
    return orig_sendmsg(fd, msg, flags);
}

static int hook_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (gInProxyConnect || !cfg.enabled || !cfg.proxyEnabled || lc_is_bypass_address(addr)) {
        return orig_connect(fd, addr, addrlen);
    }

    int sockType = 0;
    socklen_t optLen = sizeof(sockType);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &sockType, &optLen) != 0) {
        return orig_connect(fd, addr, addrlen);
    }

    // Block non-loopback UDP (QUIC / HTTP3 / STUN / raw DNS) when proxy or kill-switch is active
    if (sockType == SOCK_DGRAM) {
        if (cfg.hasActiveProxyEndpoint || cfg.blockWithoutProxy) {
            errno = EHOSTUNREACH;
            return -1;
        }
        return orig_connect(fd, addr, addrlen);
    }

    if (sockType != SOCK_STREAM) {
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

    struct sockaddr_storage proxyAddrStorage;
    socklen_t proxySockLen = 0;
    if (!lc_resolve_proxy_address(cfg, addr->sa_family, fd, &proxyAddrStorage, &proxySockLen)) {
        gInProxyConnect = false;
        errno = EHOSTUNREACH;
        return -1;
    }

    // Avoid double-proxying if caller (e.g. CFNetwork) is connecting directly to the configured proxy endpoint
    bool isDirectToProxy = false;
    if (addr->sa_family == AF_INET && proxyAddrStorage.ss_family == AF_INET) {
        const struct sockaddr_in *t4 = (const struct sockaddr_in *)addr;
        const struct sockaddr_in *p4 = (const struct sockaddr_in *)&proxyAddrStorage;
        isDirectToProxy = (t4->sin_port == p4->sin_port &&
                           t4->sin_addr.s_addr == p4->sin_addr.s_addr);
    } else if (addr->sa_family == AF_INET6 && proxyAddrStorage.ss_family == AF_INET6) {
        const struct sockaddr_in6 *t6 = (const struct sockaddr_in6 *)addr;
        const struct sockaddr_in6 *p6 = (const struct sockaddr_in6 *)&proxyAddrStorage;
        isDirectToProxy = (t6->sin6_port == p6->sin6_port &&
                           memcmp(&t6->sin6_addr, &p6->sin6_addr, sizeof(struct in6_addr)) == 0);
    }
    if (isDirectToProxy) {
        int directRet = orig_connect(fd, addr, addrlen);
        gInProxyConnect = false;
        return directRet;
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

    struct timeval handshakeTo = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &handshakeTo, sizeof(handshakeTo));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &handshakeTo, sizeof(handshakeTo));

    int cRet = orig_connect(fd, (const struct sockaddr *)&proxyAddrStorage, proxySockLen);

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

static void lc_swizzle_method_once(Class targetCls, SEL origSel, SEL hookSel, NSMutableSet<NSValue *> *seenMethods) {
    Method mOrig = class_getInstanceMethod(targetCls, origSel);
    if (!mOrig) return;
    NSValue *mKey = [NSValue valueWithPointer:mOrig];
    if ([seenMethods containsObject:mKey]) return;
    [seenMethods addObject:mKey];

    Method mHook = class_getInstanceMethod(NSURLSessionConfiguration.class, hookSel);
    if (!mHook) return;
    // Add hookSel directly onto targetCls (ignoring inherited superclass implementation)
    // so exchanging targetCls's own origSel never mutates NSURLSessionConfiguration's method.
    if (targetCls != NSURLSessionConfiguration.class) {
        class_addMethod(targetCls, hookSel, method_getImplementation(mHook), method_getTypeEncoding(mHook));
    }
    Method targetHook = class_getInstanceMethod(targetCls, hookSel);
    if (targetHook && mOrig != targetHook) {
        method_exchangeImplementations(mOrig, targetHook);
    }
}

static void lc_swizzle_session_config_class(Class targetCls, NSMutableSet<NSValue *> *seenMethods) {
    if (!targetCls) return;
    lc_swizzle_method_once(targetCls, @selector(connectionProxyDictionary), @selector(lcpriv_connectionProxyDictionary), seenMethods);
    lc_swizzle_method_once(targetCls, @selector(setConnectionProxyDictionary:), @selector(lcpriv_setConnectionProxyDictionary:), seenMethods);
    if (@available(iOS 17.0, *)) {
        SEL setProxyCfgsSel = NSSelectorFromString(@"setProxyConfigurations:");
        lc_swizzle_method_once(targetCls, setProxyCfgsSel, @selector(lcpriv_setProxyConfigurations:), seenMethods);
    }
}

void LCNetworkProxyHooksInit(void) {
    LCPrivacyRuntimeConfig *cfg = [LCPrivacyRuntimeConfig shared];
    if (!cfg.enabled) return;

    BOOL needsProxy = cfg.proxyEnabled && (cfg.hasActiveProxyEndpoint || lc_should_sinkhole_killswitch(cfg));
    BOOL needsSessionHooks = needsProxy || cfg.spoofLocaleAndTimezone;

    if (needsSessionHooks) {
        swizzleClassMethod(NSURLSessionConfiguration.class,
                           @selector(defaultSessionConfiguration),
                           @selector(lcpriv_defaultSessionConfiguration));
        swizzleClassMethod(NSURLSessionConfiguration.class,
                           @selector(ephemeralSessionConfiguration),
                           @selector(lcpriv_ephemeralSessionConfiguration));
        swizzleClassMethod(NSURLSessionConfiguration.class,
                           @selector(backgroundSessionConfigurationWithIdentifier:),
                           @selector(lcpriv_backgroundSessionConfigurationWithIdentifier:));
    }

    if (needsProxy) {
        // NSURLSessionConfiguration is a class cluster (__NSCFURLSessionConfiguration)
        NSMutableSet<NSValue *> *seenMethods = [NSMutableSet set];
        Class defaultCls = [NSURLSessionConfiguration.defaultSessionConfiguration class];
        Class ephemeralCls = [NSURLSessionConfiguration.ephemeralSessionConfiguration class];
        lc_swizzle_session_config_class(defaultCls ?: NSURLSessionConfiguration.class, seenMethods);
        if (ephemeralCls && ephemeralCls != defaultCls) {
            lc_swizzle_session_config_class(ephemeralCls, seenMethods);
        }

        // iOS 17+ Network.framework (nw_connection_create) proxy injection with remote DNS + fail-closed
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

    if (cfg.proxyEnabled && (cfg.hasActiveProxyEndpoint || cfg.blockWithoutProxy)) {
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, connect, hook_connect, nil);
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, sendto, hook_sendto, nil);
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, sendmsg, hook_sendmsg, nil);
    }
}
