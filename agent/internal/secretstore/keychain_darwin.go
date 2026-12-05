//go:build darwin && cgo

package secretstore

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <string.h>
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>

static CFMutableDictionaryRef silo_query(const char *service, const char *account) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFStringRef s = CFStringCreateWithCString(NULL, service, kCFStringEncodingUTF8);
	CFStringRef a = CFStringCreateWithCString(NULL, account, kCFStringEncodingUTF8);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, s);
	CFDictionarySetValue(q, kSecAttrAccount, a);
	CFDictionarySetValue(q, kSecAttrSynchronizable, kCFBooleanFalse);
	CFRelease(s);
	CFRelease(a);
	return q;
}

// silo_load copies the item's data into a malloc'd buffer the caller frees.
static OSStatus silo_load(const char *service, const char *account, void **out, CFIndex *out_len) {
	CFMutableDictionaryRef q = silo_query(service, account);
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
	CFTypeRef res = NULL;
	OSStatus st = SecItemCopyMatching(q, &res);
	CFRelease(q);
	if (st != errSecSuccess) {
		return st;
	}
	if (res == NULL || CFGetTypeID(res) != CFDataGetTypeID()) {
		if (res != NULL) CFRelease(res);
		return errSecDecode;
	}
	CFIndex n = CFDataGetLength((CFDataRef)res);
	void *buf = malloc(n > 0 ? (size_t)n : 1);
	if (buf == NULL) {
		CFRelease(res);
		return errSecAllocate;
	}
	memcpy(buf, CFDataGetBytePtr((CFDataRef)res), (size_t)n);
	CFRelease(res);
	*out = buf;
	*out_len = n;
	return errSecSuccess;
}

// silo_save updates the item's data, or adds a new item if there is none.
static OSStatus silo_save(const char *service, const char *account, const char *label,
                          const void *data, CFIndex len) {
	CFDataRef d = CFDataCreate(NULL, (const UInt8 *)data, len);
	if (d == NULL) return errSecAllocate;
	CFMutableDictionaryRef q = silo_query(service, account);
	CFMutableDictionaryRef upd = CFDictionaryCreateMutable(NULL, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(upd, kSecValueData, d);
	OSStatus st = SecItemUpdate(q, upd);
	CFRelease(upd);
	if (st == errSecItemNotFound) {
		CFStringRef l = CFStringCreateWithCString(NULL, label, kCFStringEncodingUTF8);
		CFDictionarySetValue(q, kSecValueData, d);
		CFDictionarySetValue(q, kSecAttrLabel, l);
		CFDictionarySetValue(q, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
		st = SecItemAdd(q, NULL);
		CFRelease(l);
	}
	CFRelease(q);
	CFRelease(d);
	return st;
}

static OSStatus silo_delete(const char *service, const char *account) {
	CFMutableDictionaryRef q = silo_query(service, account);
	OSStatus st = SecItemDelete(q);
	CFRelease(q);
	return st;
}

// silo_errmsg returns a malloc'd UTF-8 description of st (or NULL).
static char *silo_errmsg(OSStatus st) {
	CFStringRef s = SecCopyErrorMessageString(st, NULL);
	if (s == NULL) return NULL;
	CFIndex max = CFStringGetMaximumSizeForEncoding(CFStringGetLength(s), kCFStringEncodingUTF8) + 1;
	char *buf = malloc((size_t)max);
	if (buf != NULL && !CFStringGetCString(s, buf, max, kCFStringEncodingUTF8)) {
		free(buf);
		buf = NULL;
	}
	CFRelease(s);
	return buf;
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// KeychainSupported reports whether this build can use the macOS Keychain.
const KeychainSupported = true

// Keychain stores the blob as a generic password item in the login keychain
// (not synchronizable, accessible after first unlock, this device only).
type Keychain struct {
	Service string
	Account string
}

func newKeychain(service, account string) Backend {
	return &Keychain{Service: service, Account: account}
}

func (k *Keychain) Name() string { return "keychain" }
func (k *Keychain) Location() string {
	return fmt.Sprintf("macOS Keychain (service %s, account %s)", k.Service, k.Account)
}

func keychainError(op string, st C.OSStatus) error {
	msg := ""
	if c := C.silo_errmsg(st); c != nil {
		msg = C.GoString(c)
		C.free(unsafe.Pointer(c))
	}
	return fmt.Errorf("secretstore: keychain %s: OSStatus %d %s", op, int(st), msg)
}

func (k *Keychain) Load() ([]byte, error) {
	svc, acct := C.CString(k.Service), C.CString(k.Account)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	var out unsafe.Pointer
	var n C.CFIndex
	st := C.silo_load(svc, acct, &out, &n)
	if st == C.errSecItemNotFound {
		return nil, ErrNotFound
	}
	if st != C.errSecSuccess {
		return nil, keychainError("read", st)
	}
	data := C.GoBytes(out, C.int(n))
	C.memset(out, 0, C.size_t(n)) // scrub the C copy of the secret
	C.free(out)
	return data, nil
}

func (k *Keychain) Save(data []byte) error {
	svc, acct, label := C.CString(k.Service), C.CString(k.Account), C.CString(keychainLabel)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	defer C.free(unsafe.Pointer(label))
	var p unsafe.Pointer
	if len(data) > 0 {
		p = unsafe.Pointer(&data[0])
	}
	if st := C.silo_save(svc, acct, label, p, C.CFIndex(len(data))); st != C.errSecSuccess {
		return keychainError("write", st)
	}
	return nil
}

func (k *Keychain) Delete() error {
	svc, acct := C.CString(k.Service), C.CString(k.Account)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	if st := C.silo_delete(svc, acct); st != C.errSecSuccess && st != C.errSecItemNotFound {
		return keychainError("delete", st)
	}
	return nil
}
