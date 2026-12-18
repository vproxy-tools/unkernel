/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#import <UIKit/UIKit.h>
#include <sys/utsname.h>
#include "kernel_image.h"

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
    return YES;
}
@end

int main(int argc, char **argv)
{
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(Check.class));
    }
}
