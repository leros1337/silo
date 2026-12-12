//go:build darwin && cgo

package away

/*
#cgo LDFLAGS: -framework IOKit -framework CoreFoundation
#include <IOKit/IOKitLib.h>
#include <CoreFoundation/CoreFoundation.h>

// hidIdleNanos reads IOHIDSystem's HIDIdleTime: nanoseconds since the last
// keyboard, mouse or trackpad event. Returns -1 when it cannot be read.
static long long hidIdleNanos(void) {
	io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching("IOHIDSystem"));
	if (!svc) return -1;
	long long ns = -1;
	CFTypeRef v = IORegistryEntryCreateCFProperty(svc, CFSTR("HIDIdleTime"), kCFAllocatorDefault, 0);
	if (v) {
		if (CFGetTypeID(v) == CFNumberGetTypeID()) {
			if (!CFNumberGetValue((CFNumberRef)v, kCFNumberSInt64Type, &ns)) ns = -1;
		} else if (CFGetTypeID(v) == CFDataGetTypeID() && CFDataGetLength((CFDataRef)v) == sizeof(ns)) {
			CFDataGetBytes((CFDataRef)v, CFRangeMake(0, sizeof(ns)), (UInt8 *)&ns);
		}
		CFRelease(v);
	}
	IOObjectRelease(svc);
	return ns;
}
*/
import "C"

import (
	"errors"
	"time"
)

func idle() (time.Duration, error) {
	ns := C.hidIdleNanos()
	if ns < 0 {
		return 0, errors.New("IOHIDSystem HIDIdleTime unavailable")
	}
	return time.Duration(ns), nil
}
