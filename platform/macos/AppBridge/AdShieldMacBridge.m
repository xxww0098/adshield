#import "AdShieldMacBridge.h"

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <string.h>

static const uint32_t kAdShieldCsRuntimeFlag = 0x00010000;

bool adshield_macos_probe_tier1_signing(void) {
    @autoreleasepool {
        NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
        if (![bundlePath isEqualToString:@"/Applications/AdShield.app"]) {
            return false;
        }

        NSString *sysextDir =
            [bundlePath stringByAppendingPathComponent:@"Contents/Library/SystemExtensions"];
        BOOL isDir = NO;
        if (![[NSFileManager defaultManager] fileExistsAtPath:sysextDir isDirectory:&isDir] || !isDir) {
            return false;
        }

        SecCodeRef selfCode = NULL;
        OSStatus status = SecCodeCopySelf(kSecCSDefaultFlags, &selfCode);
        if (status != errSecSuccess || selfCode == NULL) {
            return false;
        }

        CFDictionaryRef infoDict = NULL;
        status = SecCodeCopySigningInformation(
            (SecStaticCodeRef)selfCode,
            kSecCSSigningInformation | kSecCSDynamicInformation,
            &infoDict
        );
        CFRelease(selfCode);
        if (status != errSecSuccess || infoDict == NULL) {
            return false;
        }

        NSDictionary *info = (__bridge_transfer NSDictionary *)infoDict;
        NSString *teamId = info[(__bridge NSString *)kSecCodeInfoTeamIdentifier];
        NSNumber *flagsNum = info[(__bridge NSString *)kSecCodeInfoFlags];
        uint32_t flags = flagsNum != nil ? [flagsNum unsignedIntValue] : 0;

        bool hasTeam = [teamId isKindOfClass:[NSString class]] && [teamId length] > 0;
        bool hasHardenedRuntime = (flags & kAdShieldCsRuntimeFlag) != 0;
        return hasTeam && hasHardenedRuntime;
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
