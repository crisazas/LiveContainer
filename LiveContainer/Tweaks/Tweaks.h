//
//  Tweaks.h
//  LiveContainer
//
//  Created by s s on 2025/2/7.
//

void swizzle(Class class, SEL originalAction, SEL swizzledAction);
bool performHookDyldApi(const char* functionName, uint32_t adrpOffset, void** origFunction, void* hookFunction);

void NUDGuestHooksInit(void);
void SecItemGuestHooksInit(void);
void DyldHooksInit(bool hideLiveContainer, bool hookDlopen, uint32_t spoofSDKVersion);
void NSFMGuestHooksInit(void);
void NSFMGuestExtensionHooksInit(NSString *parentContainerPath);
void NSURLSCGuestHooksInit(void);
void initDead10ccFix(void);
void IDFVHookInit(NSUUID* uuid);
void NSExtensionGuestHooksInit(NSURL *appURL, NSURL *containerURL);
void GuestExtensionHooksInit(void);

// Privacy, Anti-Detect, Proxy & Stealth Hooks
@interface LCPrivacyRuntimeConfig : NSObject
@property (nonatomic, assign) BOOL enabled;
@property (nonatomic, copy) NSString *containerFolderName;

// Device & Hardware
@property (nonatomic, assign) BOOL spoofDeviceProfile;
@property (nonatomic, copy) NSString *devicePresetId;      // e.g. "iPhone16,1"
@property (nonatomic, copy) NSString *deviceDisplayName;   // e.g. "iPhone 15 Pro"
@property (nonatomic, copy) NSString *hwModel;             // e.g. "D83AP"
@property (nonatomic, copy) NSString *socId;               // e.g. "T8130"
@property (nonatomic, copy) NSString *gpuName;             // e.g. "Apple A17 Pro GPU"
@property (nonatomic, assign) NSInteger cpuCount;
@property (nonatomic, assign) uint64_t memoryBytes;
@property (nonatomic, assign) NSInteger screenWidth;
@property (nonatomic, assign) NSInteger screenHeight;
@property (nonatomic, assign) NSInteger screenScale;
@property (nonatomic, copy) NSString *deviceName;          // e.g. "iPhone"
@property (nonatomic, copy) NSString *systemVersion;       // e.g. "18.3.1"
@property (nonatomic, copy) NSString *buildVersion;        // e.g. "22D72"
@property (nonatomic, copy) NSString *darwinRelease;       // e.g. "24.3.0"
@property (nonatomic, copy) NSString *xnuVersionString;    // full Darwin Kernel Version string
@property (nonatomic, assign) BOOL spoofMetalGPU;
@property (nonatomic, assign) BOOL spoofMobileGestalt;
@property (nonatomic, assign) BOOL spoofSysctlAndUname;

// Identifiers & Tracking
@property (nonatomic, assign) BOOL spoofIDFV;
@property (nonatomic, copy) NSString *spoofedIDFV;
@property (nonatomic, assign) BOOL spoofIDFA;
@property (nonatomic, copy) NSString *idfaMode;            // "zero", "spoofed", "passthrough"
@property (nonatomic, copy) NSString *spoofedIDFA;
@property (nonatomic, assign) BOOL denyATTTracking;

// Locale & Timezone
@property (nonatomic, assign) BOOL spoofLocaleAndTimezone;
@property (nonatomic, copy) NSString *timezoneIdentifier;
@property (nonatomic, copy) NSString *localeIdentifier;
@property (nonatomic, copy) NSString *languageCode;

// Privacy Firewall
@property (nonatomic, assign) BOOL isolatePasteboard;
@property (nonatomic, assign) BOOL spoofLocation;
@property (nonatomic, assign) double fakeLatitude;
@property (nonatomic, assign) double fakeLongitude;
@property (nonatomic, assign) BOOL firewallTCC;
@property (nonatomic, assign) BOOL tccFakeAuthorized;

// WebKit Isolation & Proxy
@property (nonatomic, assign) BOOL isolateWebDataStore;
@property (nonatomic, copy) NSString *webDataStoreUUID;
@property (nonatomic, assign) BOOL proxyEnabled;
@property (nonatomic, copy) NSString *proxyType;           // "socks5" or "http"
@property (nonatomic, copy) NSString *proxyHost;
@property (nonatomic, assign) NSInteger proxyPort;
@property (nonatomic, copy) NSString *proxyUsername;
@property (nonatomic, copy) NSString *proxyPassword;
@property (nonatomic, assign) BOOL blockWithoutProxy;
@property (nonatomic, readonly) BOOL hasActiveProxyEndpoint;

// WKWebView Anti-Fingerprint
@property (nonatomic, assign) BOOL antiFingerprintWebView;
@property (nonatomic, assign) BOOL blockWebRTCLeak;
@property (nonatomic, assign) uint64_t fingerprintSeed;

// Stealth Hardening
@property (nonatomic, assign) BOOL stealthHideLiveContainer;
@property (nonatomic, assign) BOOL stealthProcessAndPaths;
@property (nonatomic, assign) BOOL spoofEntitlementsAndSigning;

+ (instancetype)shared;
- (NSString *)effectiveUserAgent;
@end

void LCPrivacyConfigInit(NSString *containerFolderName, NSDictionary *containerInfo);
void LCDeviceSpoofHooksInit(void);
void LCDeviceSpoofApplyLateClassHooks(void);
void LCPrivacyFirewallHooksInit(void);
void LCPrivacyFirewallApplyLateClassHooks(void);
void LCNetworkProxyHooksInit(void);
id LCCreateNWProxyConfigIfAvailable(void);
void LCWebViewPrivacyHooksInit(void);
void LCWebViewPrivacyApplyLateClassHooks(void);
void LCStealthHooksInit(NSString *guestBundlePath, NSString *guestHomePath);
bool LCStealthHandleSysctlProc(int *name, u_int namelen, void *oldp, size_t *oldlenp);
void LCPrivacyApplyAllLateClassHooks(void);

@interface NSBundle(LiveContainer)
- (instancetype)initWithPathForMainBundle:(NSString *)path;
@end


extern uint32_t appMainImageIndex;
extern void* appExecutableHandle;
extern bool tweakLoaderLoaded;
void* getGuestAppHeader(void);
void* getDSCAddr(void);
void* getCachedSymbol(NSString* symbolName, struct mach_header_64* header);
void saveCachedSymbol(NSString* symbolName, struct mach_header_64* header, uint64_t offset);
void* dlopen_nolock(const char *path, int mode);
void bypass_linkedit_checks(void (^block)(void));

static void hook_do_nothing(void) {}
