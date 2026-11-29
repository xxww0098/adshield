#import "AdShieldMacBridge.h"

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <dlfcn.h>
#import <string.h>

static const uint32_t kAdShieldCsRuntimeFlag = 0x00010000;
static NSString *const kAdShieldSysExtBundleId = @"com.adshield.app.network-extension";
static NSString *const kAdShieldSysExtMachSuffix = @"com.adshield.app.netext";

// NEVPNStatus numeric constants from Apple's NetworkExtension SDK headers.
static const NSInteger kAdShieldVpnStatusConnecting = 2;
static const NSInteger kAdShieldVpnStatusConnected = 3;

// XPC protocol matching `AdShieldNetExtXpcProtocol` in `AdShieldTransparentProxyProvider.swift`.
@protocol AdShieldNetExtXpcProtocol <NSObject>
- (void)pingWithReply:(void (^)(BOOL ready, NSString *state))reply;
- (void)applyConfigJson:(NSString *)cfgJson
            hostCtxJson:(NSString *)hostCtxJson
                  reply:(void (^)(BOOL ok, NSString *_Nullable errMsg))reply;
- (void)reloadSnapshotAtPath:(NSString *)stagedPath
                       reply:(void (^)(BOOL ok, NSString *_Nullable errMsg))reply;
- (void)stopProtectionWithReply:(void (^)(BOOL ok))reply;
@end

// Runtime protocol declarations for dynamically loaded NetworkExtension.framework &
// SystemExtensions.framework classes so `build.rs` does not need extra hard framework links.
@protocol AdShieldNEVPNConnectionLike <NSObject>
@property(readonly) NSInteger status;
- (BOOL)startVPNTunnelAndReturnError:(NSError *_Nullable *_Nullable)error;
- (void)stopVPNTunnel;
@end

@protocol AdShieldNETunnelProviderProtocolLike <NSObject>
@property(copy, nullable) NSString *providerBundleIdentifier;
@property(copy, nullable) NSString *serverAddress;
@end

@protocol AdShieldNETransparentProxyManagerLike <NSObject>
@property(getter=isEnabled) BOOL enabled;
@property(copy, nullable) NSString *localizedDescription;
@property(strong, nullable) id<AdShieldNETunnelProviderProtocolLike> protocolConfiguration;
@property(readonly) id<AdShieldNEVPNConnectionLike> connection;
+ (void)loadAllFromPreferencesWithCompletionHandler:
    (void (^)(NSArray<id<AdShieldNETransparentProxyManagerLike>> *_Nullable managers,
              NSError *_Nullable error))completionHandler;
- (void)saveToPreferencesWithCompletionHandler:(void (^)(NSError *_Nullable error))completionHandler;
- (void)loadFromPreferencesWithCompletionHandler:(void (^)(NSError *_Nullable error))completionHandler;
@end

@protocol AdShieldOSSystemExtensionRequestLike <NSObject>
@property(weak, nullable) id delegate;
+ (instancetype)activationRequestForExtension:(NSString *)identifier
                                        queue:(dispatch_queue_t)queue;
@end

@protocol AdShieldOSSystemExtensionManagerLike <NSObject>
+ (instancetype)sharedManager;
- (void)submitRequest:(id<AdShieldOSSystemExtensionRequestLike>)request;
@end

@interface AdShieldSysExtActivationDelegate : NSObject
@property(nonatomic, strong) dispatch_semaphore_t doneSem;
@property(nonatomic, assign) int resultCode;
@property(nonatomic, copy, nullable) NSString *errorMessage;
@end

@implementation AdShieldSysExtActivationDelegate
- (NSInteger)request:(id)request
    actionForReplacingExtension:(id)existing
                  withExtension:(id)ext {
    (void)request;
    (void)existing;
    (void)ext;
    // OSSystemExtensionReplacementActionReplace = 1
    return 1;
}

- (void)requestNeedsUserApproval:(id)request {
    (void)request;
    self.resultCode = 1;
    self.errorMessage = @"System Extension requires user approval in System Settings -> Privacy & Security";
    dispatch_semaphore_signal(self.doneSem);
}

- (void)request:(id)request didFinishWithResult:(NSInteger)result {
    (void)request;
    // OSSystemExtensionRequestCompleted = 0, WillCompleteAfterReboot = 1
    self.resultCode = (result == 0) ? 0 : 1;
    if (result != 0) {
        self.errorMessage = @"System Extension activation will complete after reboot";
    }
    dispatch_semaphore_signal(self.doneSem);
}

- (void)request:(id)request didFailWithError:(NSError *)error {
    (void)request;
    self.resultCode = -1;
    self.errorMessage = error.localizedDescription ?: @"System Extension activation failed";
    dispatch_semaphore_signal(self.doneSem);
}
@end

static void adshieldWriteError(char *err_buf, size_t err_cap, NSString *msg) {
    if (err_buf == NULL || err_cap == 0) {
        return;
    }
    const char *utf8 = (msg != nil) ? [msg UTF8String] : "";
    if (utf8 == NULL) {
        utf8 = "";
    }
    size_t len = strnlen(utf8, err_cap - 1);
    memcpy(err_buf, utf8, len);
    err_buf[len] = '\0';
}

static NSString *_Nullable adshieldCopyVerifiedTeamId(void) {
    NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
    if (![bundlePath isEqualToString:@"/Applications/AdShield.app"]) {
        return nil;
    }

    NSString *sysextBundle = [bundlePath
        stringByAppendingPathComponent:
            @"Contents/Library/SystemExtensions/com.adshield.app.network-extension.systemextension"];
    NSString *sysextExec = [sysextBundle
        stringByAppendingPathComponent:@"Contents/MacOS/com.adshield.app.network-extension"];
    BOOL isDir = NO;
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:sysextBundle isDirectory:&isDir] || !isDir) {
        return nil;
    }
    if (![fm isExecutableFileAtPath:sysextExec]) {
        return nil;
    }

    SecCodeRef selfCode = NULL;
    OSStatus status = SecCodeCopySelf(kSecCSDefaultFlags, &selfCode);
    if (status != errSecSuccess || selfCode == NULL) {
        return nil;
    }

    CFDictionaryRef infoDict = NULL;
    status = SecCodeCopySigningInformation(
        (SecStaticCodeRef)selfCode,
        kSecCSSigningInformation | kSecCSDynamicInformation,
        &infoDict
    );
    CFRelease(selfCode);
    if (status != errSecSuccess || infoDict == NULL) {
        return nil;
    }

    NSDictionary *info = (__bridge_transfer NSDictionary *)infoDict;
    NSString *teamId = info[(__bridge NSString *)kSecCodeInfoTeamIdentifier];
    NSNumber *flagsNum = info[(__bridge NSString *)kSecCodeInfoFlags];
    uint32_t flags = flagsNum != nil ? [flagsNum unsignedIntValue] : 0;

    bool hasTeam = [teamId isKindOfClass:[NSString class]] && [teamId length] > 0;
    bool hasHardenedRuntime = (flags & kAdShieldCsRuntimeFlag) != 0;
    return (hasTeam && hasHardenedRuntime) ? teamId : nil;
}

static Class _Nullable adshieldLoadNetworkExtensionClass(NSString *className) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dlopen("/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension", RTLD_LAZY);
    });
    return NSClassFromString(className);
}

static Class _Nullable adshieldLoadSystemExtensionsClass(NSString *className) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dlopen("/System/Library/Frameworks/SystemExtensions.framework/SystemExtensions", RTLD_LAZY);
    });
    return NSClassFromString(className);
}

static NSString *adshieldMachServiceName(NSString *teamId) {
    return [NSString stringWithFormat:@"%@.%@", teamId, kAdShieldSysExtMachSuffix];
}

static bool adshieldIsTransparentProxyActive(void) {
    Class mgrClass = adshieldLoadNetworkExtensionClass(@"NETransparentProxyManager");
    if (mgrClass == Nil ||
        ![mgrClass respondsToSelector:@selector(loadAllFromPreferencesWithCompletionHandler:)]) {
        return false;
    }

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block bool active = false;

    [(id)mgrClass loadAllFromPreferencesWithCompletionHandler:^(
                      NSArray<id<AdShieldNETransparentProxyManagerLike>> *managers,
                      NSError *error) {
        if (error == nil && managers != nil) {
            for (id<AdShieldNETransparentProxyManagerLike> mgr in managers) {
                id<AdShieldNETunnelProviderProtocolLike> proto = mgr.protocolConfiguration;
                if ([proto.providerBundleIdentifier isEqualToString:kAdShieldSysExtBundleId] &&
                    mgr.enabled) {
                    NSInteger st = mgr.connection.status;
                    if (st == kAdShieldVpnStatusConnected || st == kAdShieldVpnStatusConnecting) {
                        active = true;
                        break;
                    }
                }
            }
        }
        dispatch_semaphore_signal(sem);
    }];

    dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500 * NSEC_PER_MSEC));
    if (dispatch_semaphore_wait(sem, timeout) != 0) {
        return false;
    }
    return active;
}

static bool adshieldPingNetExtXpc(NSString *teamId) {
    NSXPCConnection *conn = [[NSXPCConnection alloc]
        initWithMachServiceName:adshieldMachServiceName(teamId)
                        options:NSXPCConnectionPrivileged];
    conn.remoteObjectInterface =
        [NSXPCInterface interfaceWithProtocol:@protocol(AdShieldNetExtXpcProtocol)];

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block bool ok = false;

    id<AdShieldNetExtXpcProtocol> proxy = [conn remoteObjectProxyWithErrorHandler:^(NSError *err) {
        (void)err;
        ok = false;
        dispatch_semaphore_signal(sem);
    }];
    [conn resume];

    [proxy pingWithReply:^(BOOL ready, NSString *state) {
        (void)state;
        ok = (ready == YES);
        dispatch_semaphore_signal(sem);
    }];

    dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500 * NSEC_PER_MSEC));
    long waited = dispatch_semaphore_wait(sem, timeout);
    [conn invalidate];
    return waited == 0 && ok;
}

bool adshield_macos_probe_tier1_signing(void) {
    @autoreleasepool {
        return adshieldCopyVerifiedTeamId() != nil;
    }
}

bool adshield_macos_probe_tier1_active(void) {
    @autoreleasepool {
        NSString *teamId = adshieldCopyVerifiedTeamId();
        if (teamId == nil) {
            return false;
        }
        if (!adshieldIsTransparentProxyActive()) {
            return false;
        }
        return adshieldPingNetExtXpc(teamId);
    }
}

int adshield_macos_request_sysext_activation(char *err_buf, size_t err_cap) {
    @autoreleasepool {
        NSString *teamId = adshieldCopyVerifiedTeamId();
        if (teamId == nil) {
            adshieldWriteError(
                err_buf,
                err_cap,
                @"System Extension activation requires Developer ID signed /Applications/AdShield.app"
            );
            return -1;
        }

        Class reqClass = adshieldLoadSystemExtensionsClass(@"OSSystemExtensionRequest");
        Class mgrClass = adshieldLoadSystemExtensionsClass(@"OSSystemExtensionManager");
        if (reqClass == Nil || mgrClass == Nil) {
            adshieldWriteError(err_buf, err_cap, @"SystemExtensions.framework unavailable");
            return -1;
        }

        dispatch_queue_t q = dispatch_queue_create("com.adshield.app.sysext.activate", DISPATCH_QUEUE_SERIAL);
        id<AdShieldOSSystemExtensionRequestLike> req =
            [(id)reqClass activationRequestForExtension:kAdShieldSysExtBundleId queue:q];
        AdShieldSysExtActivationDelegate *delegate = [[AdShieldSysExtActivationDelegate alloc] init];
        delegate.doneSem = dispatch_semaphore_create(0);
        delegate.resultCode = -1;
        req.delegate = delegate;

        id<AdShieldOSSystemExtensionManagerLike> mgr = [(id)mgrClass sharedManager];
        [mgr submitRequest:req];

        dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC));
        if (dispatch_semaphore_wait(delegate.doneSem, timeout) != 0) {
            adshieldWriteError(err_buf, err_cap, @"Timed out waiting for System Extension activation");
            return -1;
        }
        if (delegate.errorMessage != nil) {
            adshieldWriteError(err_buf, err_cap, delegate.errorMessage);
        }
        return delegate.resultCode;
    }
}

int adshield_macos_configure_transparent_proxy(bool enable, char *err_buf, size_t err_cap) {
    @autoreleasepool {
        NSString *teamId = adshieldCopyVerifiedTeamId();
        if (teamId == nil) {
            adshieldWriteError(
                err_buf,
                err_cap,
                @"Transparent proxy requires Developer ID signed /Applications/AdShield.app"
            );
            return -1;
        }

        Class mgrClass = adshieldLoadNetworkExtensionClass(@"NETransparentProxyManager");
        Class protoClass = adshieldLoadNetworkExtensionClass(@"NETunnelProviderProtocol");
        if (mgrClass == Nil || protoClass == Nil) {
            adshieldWriteError(err_buf, err_cap, @"NetworkExtension.framework unavailable");
            return -1;
        }

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block int rc = -1;
        __block NSString *errStr = nil;

        [(id)mgrClass loadAllFromPreferencesWithCompletionHandler:^(
                          NSArray<id<AdShieldNETransparentProxyManagerLike>> *managers,
                          NSError *loadErr) {
            if (loadErr != nil) {
                errStr = loadErr.localizedDescription;
                dispatch_semaphore_signal(sem);
                return;
            }

            id<AdShieldNETransparentProxyManagerLike> target = nil;
            for (id<AdShieldNETransparentProxyManagerLike> mgr in managers) {
                if ([mgr.protocolConfiguration.providerBundleIdentifier
                        isEqualToString:kAdShieldSysExtBundleId]) {
                    target = mgr;
                    break;
                }
            }
            if (target == nil) {
                target = [[mgrClass alloc] init];
                id<AdShieldNETunnelProviderProtocolLike> proto = [[protoClass alloc] init];
                proto.providerBundleIdentifier = kAdShieldSysExtBundleId;
                proto.serverAddress = @"127.0.0.1";
                target.protocolConfiguration = proto;
                target.localizedDescription = @"AdShield Transparent Proxy";
            }

            target.enabled = enable ? YES : NO;
            [target saveToPreferencesWithCompletionHandler:^(NSError *saveErr) {
                if (saveErr != nil) {
                    errStr = saveErr.localizedDescription;
                    dispatch_semaphore_signal(sem);
                    return;
                }
                [target loadFromPreferencesWithCompletionHandler:^(NSError *reloadErr) {
                    if (reloadErr != nil) {
                        errStr = reloadErr.localizedDescription;
                        dispatch_semaphore_signal(sem);
                        return;
                    }
                    if (enable) {
                        NSError *startErr = nil;
                        if ([target.connection startVPNTunnelAndReturnError:&startErr]) {
                            rc = 0;
                        } else {
                            errStr = startErr.localizedDescription ?: @"Failed starting transparent proxy tunnel";
                        }
                    } else {
                        [target.connection stopVPNTunnel];
                        rc = 0;
                    }
                    dispatch_semaphore_signal(sem);
                }];
            }];
        }];

        dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC));
        if (dispatch_semaphore_wait(sem, timeout) != 0) {
            adshieldWriteError(err_buf, err_cap, @"Timed out configuring NETransparentProxyManager");
            return -1;
        }
        if (rc != 0 && errStr != nil) {
            adshieldWriteError(err_buf, err_cap, errStr);
        }
        return rc;
    }
}

int adshield_macos_xpc_apply_config(
    const char *cfg_json,
    const char *host_ctx_json,
    char *err_buf,
    size_t err_cap
) {
    if (cfg_json == NULL) {
        adshieldWriteError(err_buf, err_cap, @"Missing config JSON");
        return -1;
    }
    @autoreleasepool {
        NSString *teamId = adshieldCopyVerifiedTeamId();
        if (teamId == nil) {
            adshieldWriteError(err_buf, err_cap, @"Tier 1 XPC unavailable in unsigned build");
            return -1;
        }

        NSString *cfgStr = [NSString stringWithUTF8String:cfg_json] ?: @"{}";
        NSString *hostStr =
            (host_ctx_json != NULL) ? ([NSString stringWithUTF8String:host_ctx_json] ?: @"") : @"";

        NSXPCConnection *conn = [[NSXPCConnection alloc]
            initWithMachServiceName:adshieldMachServiceName(teamId)
                            options:NSXPCConnectionPrivileged];
        conn.remoteObjectInterface =
            [NSXPCInterface interfaceWithProtocol:@protocol(AdShieldNetExtXpcProtocol)];

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block int rc = -1;
        __block NSString *errStr = nil;

        id<AdShieldNetExtXpcProtocol> proxy = [conn remoteObjectProxyWithErrorHandler:^(NSError *err) {
            errStr = err.localizedDescription ?: @"XPC connection failed";
            dispatch_semaphore_signal(sem);
        }];
        [conn resume];

        [proxy applyConfigJson:cfgStr
                   hostCtxJson:hostStr
                         reply:^(BOOL ok, NSString *msg) {
            rc = ok ? 0 : -1;
            errStr = msg;
            dispatch_semaphore_signal(sem);
        }];

        dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC));
        long waited = dispatch_semaphore_wait(sem, timeout);
        [conn invalidate];

        if (waited != 0) {
            adshieldWriteError(err_buf, err_cap, @"Timed out applying config over SysExt XPC");
            return -1;
        }
        if (rc != 0 && errStr != nil) {
            adshieldWriteError(err_buf, err_cap, errStr);
        }
        return rc;
    }
}

int adshield_macos_xpc_reload_snapshot(
    const char *staged_path_utf8,
    char *err_buf,
    size_t err_cap
) {
    if (staged_path_utf8 == NULL) {
        adshieldWriteError(err_buf, err_cap, @"Missing staged snapshot path");
        return -1;
    }
    @autoreleasepool {
        NSString *teamId = adshieldCopyVerifiedTeamId();
        if (teamId == nil) {
            adshieldWriteError(err_buf, err_cap, @"Tier 1 XPC unavailable in unsigned build");
            return -1;
        }

        NSString *pathStr = [NSString stringWithUTF8String:staged_path_utf8] ?: @"";
        NSXPCConnection *conn = [[NSXPCConnection alloc]
            initWithMachServiceName:adshieldMachServiceName(teamId)
                            options:NSXPCConnectionPrivileged];
        conn.remoteObjectInterface =
            [NSXPCInterface interfaceWithProtocol:@protocol(AdShieldNetExtXpcProtocol)];

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block int rc = -1;
        __block NSString *errStr = nil;

        id<AdShieldNetExtXpcProtocol> proxy = [conn remoteObjectProxyWithErrorHandler:^(NSError *err) {
            errStr = err.localizedDescription ?: @"XPC connection failed";
            dispatch_semaphore_signal(sem);
        }];
        [conn resume];

        [proxy reloadSnapshotAtPath:pathStr
                              reply:^(BOOL ok, NSString *msg) {
            rc = ok ? 0 : -1;
            errStr = msg;
            dispatch_semaphore_signal(sem);
        }];

        dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC));
        long waited = dispatch_semaphore_wait(sem, timeout);
        [conn invalidate];

        if (waited != 0) {
            adshieldWriteError(err_buf, err_cap, @"Timed out reloading snapshot over SysExt XPC");
            return -1;
        }
        if (rc != 0 && errStr != nil) {
            adshieldWriteError(err_buf, err_cap, errStr);
        }
        return rc;
    }
}

int adshield_macos_xpc_stop_protection(char *err_buf, size_t err_cap) {
    @autoreleasepool {
        NSString *teamId = adshieldCopyVerifiedTeamId();
        if (teamId == nil) {
            return 0;
        }

        NSXPCConnection *conn = [[NSXPCConnection alloc]
            initWithMachServiceName:adshieldMachServiceName(teamId)
                            options:NSXPCConnectionPrivileged];
        conn.remoteObjectInterface =
            [NSXPCInterface interfaceWithProtocol:@protocol(AdShieldNetExtXpcProtocol)];

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block BOOL xpcOk = NO;
        id<AdShieldNetExtXpcProtocol> proxy = [conn remoteObjectProxyWithErrorHandler:^(NSError *err) {
            (void)err;
            dispatch_semaphore_signal(sem);
        }];
        [conn resume];
        [proxy stopProtectionWithReply:^(BOOL ok) {
            xpcOk = ok;
            dispatch_semaphore_signal(sem);
        }];
        dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC));
        (void)dispatch_semaphore_wait(sem, timeout);
        [conn invalidate];

        int stopRc = adshield_macos_configure_transparent_proxy(false, err_buf, err_cap);
        return (xpcOk || stopRc == 0) ? 0 : -1;
    }
}

size_t adshield_macos_copy_system_dns_json(char *out_buf, size_t out_cap) {
    if (out_buf == NULL || out_cap < 3) {
        return 0;
    }
    @autoreleasepool {
        SCDynamicStoreRef store =
            SCDynamicStoreCreate(NULL, CFSTR("com.adshield.app.bridge"), NULL, NULL);
        if (store == NULL) {
            return 0;
        }
        CFPropertyListRef dnsPlist =
            SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/DNS"));
        CFRelease(store);
        if (dnsPlist == NULL) {
            return 0;
        }

        NSDictionary *dnsDict = (__bridge_transfer NSDictionary *)dnsPlist;
        NSArray *servers = dnsDict[@"ServerAddresses"];
        NSMutableArray<NSString *> *filtered = [NSMutableArray array];
        if ([servers isKindOfClass:[NSArray class]]) {
            for (id item in servers) {
                if (![item isKindOfClass:[NSString class]]) {
                    continue;
                }
                NSString *addr = (NSString *)item;
                if ([addr hasPrefix:@"127."] || [addr isEqualToString:@"::1"]) {
                    continue;
                }
                [filtered addObject:addr];
            }
        }

        NSData *jsonData = [NSJSONSerialization dataWithJSONObject:filtered options:0 error:nil];
        if (jsonData == nil || [jsonData length] + 1 > out_cap) {
            return 0;
        }
        memcpy(out_buf, [jsonData bytes], [jsonData length]);
        out_buf[[jsonData length]] = '\0';
        return [jsonData length];
    }
}
