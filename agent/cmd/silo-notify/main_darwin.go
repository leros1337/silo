// Command silo-notify is the executable of Silo Agent.app. silo-agent runs it
// to show a notification through UNUserNotificationCenter, which only works
// from inside an app bundle; that gives the notifications Silo's name and icon
// and their own entry in System Settings › Notifications.
//
//	silo-notify post --id ID --title TITLE --body BODY
//	silo-notify status   # prints authorized, denied, provisional or notDetermined
//
// A later post with the same --id replaces the earlier notification.
package main

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -mmacosx-version-min=12.0
#cgo LDFLAGS: -framework Foundation -framework UserNotifications -mmacosx-version-min=12.0
#include <stdlib.h>
#import <Foundation/Foundation.h>
#import <UserNotifications/UserNotifications.h>

// waitSeconds bounds every wait for the notification service.
static const int64_t waitSeconds = 5;

static BOOL waitFor(dispatch_semaphore_t s) {
	return dispatch_semaphore_wait(s, dispatch_time(DISPATCH_TIME_NOW, waitSeconds * NSEC_PER_SEC)) == 0;
}

// siloStatus returns 0 not determined, 1 denied, 2 authorized, 3 provisional,
// -1 no answer.
static int siloStatus(void) {
	UNUserNotificationCenter *c = [UNUserNotificationCenter currentNotificationCenter];
	dispatch_semaphore_t s = dispatch_semaphore_create(0);
	__block int st = -1;
	[c getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *set) {
		switch (set.authorizationStatus) {
		case UNAuthorizationStatusDenied: st = 1; break;
		case UNAuthorizationStatusAuthorized: st = 2; break;
		case UNAuthorizationStatusProvisional: st = 3; break;
		default: st = 0;
		}
		dispatch_semaphore_signal(s);
	}];
	waitFor(s);
	return st;
}

// siloPost asks for permission the first time (macOS shows its own prompt),
// then shows the notification. Returns 0 on success, 1 not allowed, 2 error.
static int siloPost(const char *ident, const char *title, const char *body) {
	UNUserNotificationCenter *c = [UNUserNotificationCenter currentNotificationCenter];
	dispatch_semaphore_t s = dispatch_semaphore_create(0);
	__block BOOL granted = NO;
	[c requestAuthorizationWithOptions:(UNAuthorizationOptionAlert | UNAuthorizationOptionSound)
	                 completionHandler:^(BOOL ok, NSError *err) {
		granted = ok;
		dispatch_semaphore_signal(s);
	}];
	if (!waitFor(s) || !granted) {
		return 1;
	}
	UNMutableNotificationContent *content = [UNMutableNotificationContent new];
	content.title = [NSString stringWithUTF8String:title];
	content.body = [NSString stringWithUTF8String:body];
	content.threadIdentifier = @"silo";
	UNNotificationRequest *req = [UNNotificationRequest requestWithIdentifier:[NSString stringWithUTF8String:ident]
	                                                                  content:content
	                                                                  trigger:nil];
	__block int rc = 2;
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	[c addNotificationRequest:req withCompletionHandler:^(NSError *err) {
		rc = err == nil ? 0 : 2;
		dispatch_semaphore_signal(done);
	}];
	waitFor(done);
	return rc;
}
*/
import "C"

import (
	"flag"
	"fmt"
	"os"
	"unsafe"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "status":
		names := map[C.int]string{0: "notDetermined", 1: "denied", 2: "authorized", 3: "provisional"}
		st, ok := names[C.siloStatus()]
		if !ok {
			fmt.Fprintln(os.Stderr, "silo-notify: the notification service did not answer")
			os.Exit(2)
		}
		fmt.Println(st)
	case "post":
		fs := flag.NewFlagSet("post", flag.ExitOnError)
		id := fs.String("id", "", "notification id (a later post with the same id replaces it)")
		title := fs.String("title", "", "title")
		body := fs.String("body", "", "body")
		_ = fs.Parse(os.Args[2:])
		if *id == "" || *title == "" {
			usage()
		}
		cid, ctitle, cbody := C.CString(*id), C.CString(*title), C.CString(*body)
		defer C.free(unsafe.Pointer(cid))
		defer C.free(unsafe.Pointer(ctitle))
		defer C.free(unsafe.Pointer(cbody))
		switch C.siloPost(cid, ctitle, cbody) {
		case 0:
		case 1:
			fmt.Fprintln(os.Stderr, "silo-notify: notifications are off for Silo Agent (System Settings › Notifications)")
			os.Exit(1)
		default:
			fmt.Fprintln(os.Stderr, "silo-notify: the notification could not be shown")
			os.Exit(2)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: silo-notify post --id ID --title TITLE [--body BODY] | silo-notify status")
	os.Exit(2)
}
