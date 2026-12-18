/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#import <UIKit/UIKit.h>
#include <sys/utsname.h>
#include "kernel_image.h"
#include <dlfcn.h>
#include <sys/mman.h>

extern void check_boot(const char *, const char *, unsigned, const char *);

@interface Check : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation Check
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)options
{
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [UIViewController new];
    self.window.rootViewController.view.backgroundColor = UIColor.systemBackgroundColor;
    [self.window makeKeyAndVisible];
    struct utsname u;
    uname(&u);
    setbuf(stdout, NULL);
    printf("START model=%s os=%s page=%d capacity=%llu flags=%llu\n", u.machine,
           UIDevice.currentDevice.systemVersion.UTF8String, getpagesize(),
           UK_IMAGE_CAPACITY, UK_IMAGE_FLAGS);
    app.idleTimerDisabled = YES;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSBundle *bundle = NSBundle.mainBundle;
        NSString *path = [bundle.privateFrameworksPath stringByAppendingPathComponent:@"Kernel.framework/Kernel"];
        size_t pad = 16384UL * atoi(getenv("PAD") ?: "0");
        if (pad && mmap((void *)0x7000000000UL, pad, PROT_NONE, MAP_ANON | MAP_PRIVATE,
                        -1, 0) == MAP_FAILED)
            exit(2);
        if (!dlopen(path.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL)) {
            fprintf(stderr, "Kernel dlopen failed %s\n", dlerror());
            exit(2);
        }
        puts("LOADED Kernel");
        NSString *initrd = [bundle pathForResource:@"base" ofType:@"cpio"];
        if (getenv("RESET")) {
            unsigned sizes[] = {512, 256, 512, 4096, 256};
            for (unsigned i = 0; i < 5; ++i)
                check_boot(path.fileSystemRepresentation, initrd.fileSystemRepresentation,
                           sizes[i], "abi");
        } else {
            check_boot(path.fileSystemRepresentation, initrd.fileSystemRepresentation,
                       atoi(getenv("RAM_MIB") ?: "256"), getenv("CHECK") ?: "abi");
        }
        puts("RESULT 0");
        exit(0);
    });
    return YES;
}
@end

int main(int argc, char **argv)
{
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(Check.class));
    }
}
