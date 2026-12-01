// Use a private preferences file. The privileged branch also verifies configd's actual lock.
#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <assert.h>
#include <unistd.h>

extern void *adshield_proxy_preferences_open(bool write, const char *file);
extern void adshield_proxy_preferences_close(void *session, bool locked);
extern bool adshield_proxy_commit(void *session, const char *json);

extern void *adshield_proxy_watch(void (*changed)(void));
extern void adshield_proxy_unwatch(void *store);
extern char *adshield_effective_proxies(void);
static void observed(void) {}

int main(void) {
    @autoreleasepool {
        void *observer = adshield_proxy_watch(observed);
        assert(observer);
        adshield_proxy_unwatch(observer);
        char *effective = adshield_effective_proxies();
        if (effective) {
            NSData *effectiveData = [NSData dataWithBytes:effective length:strlen(effective)];
            id parsed = [NSJSONSerialization JSONObjectWithData:effectiveData options:0 error:NULL];
            assert([parsed isKindOfClass:NSDictionary.class]);
            free(effective);
        }
        NSString *dir = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
        assert([NSFileManager.defaultManager createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:NULL]);
        NSString *file = [dir stringByAppendingPathComponent:@"preferences.plist"];
        NSDictionary *original = @{@"NetworkServices": @{
            @"wifi": @{@"Proxies": @{@"HTTPEnable": @0, @"untouched": @"keep"}},
            @"lan": @{@"Proxies": @{@"HTTPSPort": @7890}},
            @"broken": @{@"Proxies": @"unreadable"}
        }};
        assert([original writeToFile:file atomically:YES]);
        bool locked = geteuid() == 0;
        void *prefs = adshield_proxy_preferences_open(locked, file.fileSystemRepresentation);
        assert(prefs);
        // A missing service in a batch must leave every service on disk unchanged.
        assert(!adshield_proxy_commit(prefs, "{\"wifi\":{\"HTTPEnable\":1},\"missing\":{\"HTTPEnable\":1}}"));
        assert(!adshield_proxy_commit(prefs, "{\"broken\":{\"ExceptionsList\":[]}}"));
        adshield_proxy_preferences_close(prefs, locked);
        assert([[NSDictionary dictionaryWithContentsOfFile:file] isEqual:original]);

        if (locked) {
            prefs = adshield_proxy_preferences_open(true, file.fileSystemRepresentation);
            assert(prefs);
            SCPreferencesRef vpn = SCPreferencesCreate(NULL, CFSTR("Test VPN"), (__bridge CFStringRef)file);
            assert(vpn && !SCPreferencesLock(vpn, false));
            assert(adshield_proxy_commit(prefs, "{\"wifi\":{\"HTTPEnable\":1},\"lan\":{\"HTTPSPort\":null}}"));
            adshield_proxy_preferences_close(prefs, true);
            assert(SCPreferencesLock(vpn, false));
            SCPreferencesUnlock(vpn);
            CFRelease(vpn);
            NSDictionary *services = [NSDictionary dictionaryWithContentsOfFile:file][@"NetworkServices"];
            assert([services[@"wifi"][@"Proxies"][@"HTTPEnable"] intValue] == 1);
            assert([services[@"wifi"][@"Proxies"][@"untouched"] isEqual:@"keep"]);
            assert(services[@"lan"][@"Proxies"][@"HTTPSPort"] == nil);
            puts("Exclusive lock and two-service commit passed on private preferences");
        }
        assert([NSFileManager.defaultManager removeItemAtPath:dir error:NULL]);
        puts("Failed batch discarded on private preferences");
    }
}
