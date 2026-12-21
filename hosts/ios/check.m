/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#import <UIKit/UIKit.h>
#include <sys/utsname.h>
#include "kernel_image.h"
#include "uk_runtime_abi.h"
#include <dlfcn.h>
#include <sys/mman.h>

extern void check_boot(const char *, const char *, unsigned, const char *);
extern void check_irq(const char *, const char *, uint32_t);
extern void check_stop(const char *, const char *, uint32_t);

static dispatch_semaphore_t background, foreground;

void check_socket_resume(void)
{
    if (!background)
        return;
    puts("SWITCH socket");
    if (dispatch_semaphore_wait(background, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC)) ||
        dispatch_semaphore_wait(foreground, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC)))
        exit(2);
    puts("RESUMED socket");
}

@interface Check : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@property(nonatomic) UIBackgroundTaskIdentifier task;
@end

@implementation Check
- (void)applicationDidEnterBackground:(UIApplication *)app
{
    if (background) {
        self.task = [app beginBackgroundTaskWithName:@"TCP round trip"
                                   expirationHandler:^{ exit(2); }];
        if (self.task == UIBackgroundTaskInvalid)
            exit(2);
        puts("BACKGROUND socket");
        dispatch_semaphore_signal(background);
    }
}

- (void)applicationWillEnterForeground:(UIApplication *)app
{
    if (foreground) {
        [app endBackgroundTask:self.task];
        puts("FOREGROUND socket");
        dispatch_semaphore_signal(foreground);
    }
}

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
    if (getenv("SOCKET_RESUME")) {
        background = dispatch_semaphore_create(0);
        foreground = dispatch_semaphore_create(0);
    }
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
        if (!strcmp(getenv("CHECK") ?: "", "irq")) {
            check_irq(path.fileSystemRepresentation, initrd.fileSystemRepresentation,
                      1 + (UK_IMAGE_FLAGS & UK_IMG_FLAG_SMP));
        } else if (!strcmp(getenv("CHECK") ?: "", "stop")) {
            check_stop(path.fileSystemRepresentation, initrd.fileSystemRepresentation,
                       1 + (UK_IMAGE_FLAGS & UK_IMG_FLAG_SMP));
        } else if (getenv("RESET")) {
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
