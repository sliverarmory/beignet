#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>

static BOOL classLoaded = NO;

@interface BeignetMarker : NSObject
+ (NSString*)marker;
@end

@implementation BeignetMarker
+ (void)load {
  // Initializers may re-enter dyld; they must run on the regular stack.
  void* library = dlopen("/usr/lib/libz.dylib", RTLD_NOW | RTLD_LOCAL);
  if (library) {
    classLoaded = YES;
    dlclose(library);
  }
}
+ (NSString*)marker {
  return @"ok";
}
@end

__attribute__((visibility("default"))) void StartW(void) {
  @autoreleasepool {
    // This requires both image registration and Objective-C initialization.
    if (!classLoaded) {
      return;
    }
    NSString* marker = [BeignetMarker marker];
    int fd = open("/tmp/beignet_test_marker", O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd >= 0) {
      (void)write(fd, marker.UTF8String, marker.length);
      (void)close(fd);
    }
  }
}
