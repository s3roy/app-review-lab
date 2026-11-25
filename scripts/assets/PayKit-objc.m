#import <UIKit/UIKit.h>
#import <AVFoundation/AVFoundation.h>
#include <mach/mach_time.h>
void touchAPIs(void) {
  NSLog(@"%@ %@", [AVCaptureDevice class], NSFileSystemFreeSize);
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  NSLog(@"%@", [UIWebView class]);
  NSLog(@"%llu %f", mach_absolute_time(), [[NSProcessInfo processInfo] systemUptime]);
}
