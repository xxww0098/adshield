#import <Foundation/Foundation.h>
#import <Security/Authorization.h>
#import <SystemConfiguration/SystemConfiguration.h>

typedef struct {
    SCPreferencesRef prefs;
    AuthorizationRef authorization;
} ProxySession;

// The caller keeps this session from the ownership check through the final commit.
void *adshield_proxy_preferences_open(bool write, const char *file) {
    AuthorizationRef auth = NULL;
    if (write && !file && AuthorizationCreate(NULL, NULL, 0, &auth) != errAuthorizationSuccess)
        return NULL;
    CFStringRef identifier = file ? (__bridge CFStringRef)@(file) : NULL;
    SCPreferencesRef prefs = auth
        ? SCPreferencesCreateWithAuthorization(NULL, CFSTR("AdShield"), identifier, auth)
        : SCPreferencesCreate(NULL, CFSTR("AdShield"), identifier);
    ProxySession *session = malloc(sizeof(*session));
    if (!prefs || !session || (write && !SCPreferencesLock(prefs, true))) {
        if (prefs) CFRelease(prefs);
        if (auth) AuthorizationFree(auth, 0);
        free(session);
        return NULL;
    }
    if (write) SCPreferencesSynchronize(prefs);
    *session = (ProxySession){ prefs, auth };
    return session;
}

void adshield_proxy_preferences_close(ProxySession *session, bool locked) {
    if (locked) SCPreferencesUnlock(session->prefs);
    CFRelease(session->prefs);
    if (session->authorization) AuthorizationFree(session->authorization, 0);
    free(session);
}

static NSDictionary *proxyConfiguration(SCPreferencesRef prefs, NSString *path) {
    NSString *parent = [path stringByDeletingLastPathComponent];
    NSDictionary *service = (__bridge NSDictionary *)SCPreferencesPathGetValue(prefs, (__bridge CFStringRef)parent);
    if (!service) return nil;
    if (!service[@"Proxies"]) return @{};
    return (__bridge NSDictionary *)SCPreferencesPathGetValue(prefs, (__bridge CFStringRef)path);
}

static NSDictionary *proxyFields(NSDictionary *config) {
    NSArray *keys = @[@"HTTPEnable", @"HTTPProxy", @"HTTPPort", @"HTTPSEnable", @"HTTPSProxy",
                      @"HTTPSPort", @"SOCKSEnable", @"SOCKSProxy", @"SOCKSPort", @"ExceptionsList",
                      @"ProxyAutoConfigEnable", @"ProxyAutoDiscoveryEnable"];
    NSMutableDictionary *fields = [NSMutableDictionary dictionary];
    for (NSString *key in keys) if (config[key]) fields[key] = config[key];
    return fields;
}

static char *copyJSON(id object) {
    if (![NSJSONSerialization isValidJSONObject:object]) return NULL;
    NSData *json = [NSJSONSerialization dataWithJSONObject:object options:0 error:NULL];
    return json ? strndup(json.bytes, json.length) : NULL;
}

char *adshield_proxy_services(ProxySession *handle) {
    SCPreferencesRef session = handle->prefs;
    @autoreleasepool {
        SCNetworkSetRef current = SCNetworkSetCopyCurrent(session);
        if (!current) return NULL;
        NSArray *members = CFBridgingRelease(SCNetworkSetCopyServices(current));
        CFRelease(current);
        NSArray *all = CFBridgingRelease(SCNetworkServiceCopyAll(session));
        SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("AdShield"), NULL, NULL);
        if (!store || !all || !members) {
            if (store) CFRelease(store);
            return NULL;
        }
        NSMutableArray *rows = [NSMutableArray array];
        NSMutableSet *memberIDs = [NSMutableSet set];
        for (id member in members)
            [memberIDs addObject:(__bridge NSString *)SCNetworkServiceGetServiceID((__bridge SCNetworkServiceRef)member)];
        for (id obj in all) {
            SCNetworkServiceRef service = (__bridge SCNetworkServiceRef)obj;
            NSString *sid = (__bridge NSString *)SCNetworkServiceGetServiceID(service);
            NSString *name = (__bridge NSString *)SCNetworkServiceGetName(service);
            NSString *path = [NSString stringWithFormat:@"/NetworkServices/%@/Proxies", sid];
            NSDictionary *config = proxyConfiguration(session, path);
            if (!config) { CFRelease(store); return NULL; }
            BOOL active = NO;
            if ([memberIDs containsObject:sid] && SCNetworkServiceGetEnabled(service) && !config[@"__INACTIVE__"]) {
                for (NSString *family in @[@"IPv4", @"IPv6"]) {
                    NSString *key = [NSString stringWithFormat:@"State:/Network/Service/%@/%@", sid, family];
                    NSDictionary *state = CFBridgingRelease(SCDynamicStoreCopyValue(store, (__bridge CFStringRef)key));
                    if ([state[@"Addresses"] count]) { active = YES; break; }
                }
            }
            [rows addObject:@{@"id": sid, @"name": name ?: sid, @"active": @(active), @"fields": proxyFields(config)}];
        }
        CFRelease(store);
        return copyJSON(rows);
    }
}

bool adshield_proxy_commit(ProxySession *handle, const char *json) {
    SCPreferencesRef session = handle->prefs;
    @autoreleasepool {
        NSData *data = [NSData dataWithBytes:json length:strlen(json)];
        NSDictionary *patches = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
        if (![patches isKindOfClass:NSDictionary.class]) return false;
        for (NSString *sid in patches) {
            NSString *path = [NSString stringWithFormat:@"/NetworkServices/%@/Proxies", sid];
            CFStringRef key = (__bridge CFStringRef)path;
            NSDictionary *original = proxyConfiguration(session, path);
            if (!original) return false;
            NSMutableDictionary *next = [original mutableCopy];
            for (NSString *field in patches[sid]) {
                id value = patches[sid][field];
                if (value == NSNull.null) [next removeObjectForKey:field];
                else next[field] = value;
            }
            if (!SCPreferencesPathSetValue(session, key, (__bridge CFDictionaryRef)next)) return false;
        }
        return (!patches.count || SCPreferencesCommitChanges(session)) && SCPreferencesApplyChanges(session);
    }
}

// Dynamic-store callbacks only wake the read-only observer on the app runtime.
static void proxyChanged(SCDynamicStoreRef store, CFArrayRef keys, void *info) {
    (void)store;
    (void)keys;
    ((void (*)(void))info)();
}

void *adshield_proxy_watch(void (*changed)(void)) {
    @autoreleasepool {
        SCDynamicStoreContext context = {0, (void *)changed, NULL, NULL, NULL};
        SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("AdShield status"), proxyChanged, &context);
        if (!store) return NULL;
        NSArray *patterns = @[@"(State|Setup):/Network/(Global|Service/[^/]+)/(Proxies|IPv4|IPv6)", @"Setup:/"];
        if (!SCDynamicStoreSetNotificationKeys(store, NULL, (__bridge CFArrayRef)patterns)
            || !SCDynamicStoreSetDispatchQueue(store, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0))) {
            CFRelease(store);
            return NULL;
        }
        return (void *)store;
    }
}

void adshield_proxy_unwatch(SCDynamicStoreRef store) {
    SCDynamicStoreSetDispatchQueue(store, NULL);
    CFRelease(store);
}

char *adshield_effective_proxies(void) {
    @autoreleasepool {
        NSDictionary *fields = CFBridgingRelease(SCDynamicStoreCopyProxies(NULL));
        if (!fields) return NULL;
        NSMutableDictionary *result = [proxyFields(fields) mutableCopy];
        id scoped = fields[@"__SCOPED__"];
        if ([scoped isKindOfClass:NSDictionary.class]) {
            NSMutableDictionary *scopedOut = [NSMutableDictionary dictionary];
            for (id key in scoped) {
                if (![key isKindOfClass:NSString.class]) continue;
                id value = scoped[key];
                if ([value isKindOfClass:NSDictionary.class]) {
                    scopedOut[key] = proxyFields(value);
                }
            }
            if (scopedOut.count) result[@"__SCOPED__"] = scopedOut;
        }
        return copyJSON(result);
    }
}
