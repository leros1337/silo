package secretstore

import (
	"errors"
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/leros1337/silo/agent/internal/fsutil"
)

// DPAPI stores the blob encrypted with CryptProtectData (current-user scope)
// in a file written atomically.
type DPAPI struct{ Path string }

func newDPAPI(path string) Backend { return &DPAPI{Path: path} }

func (d *DPAPI) Name() string     { return "dpapi" }
func (d *DPAPI) Location() string { return "DPAPI (current user) " + d.Path }

func (d *DPAPI) Load() ([]byte, error) {
	sealed, err := os.ReadFile(d.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return dpapiUnprotect(sealed)
}

func (d *DPAPI) Save(data []byte) error {
	sealed, err := dpapiProtect(data)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(d.Path, sealed, 0o600)
}

func (d *DPAPI) Delete() error {
	if err := os.Remove(d.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

// takeBlob copies a LocalAlloc'd DATA_BLOB out, optionally zeroes it, and
// frees it with LocalFree.
func takeBlob(out *windows.DataBlob, scrub bool) []byte {
	if out.Data == nil {
		return []byte{}
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	src := unsafe.Slice(out.Data, out.Size)
	res := make([]byte, len(src))
	copy(res, src)
	if scrub {
		clear(src)
	}
	return res
}

func dpapiProtect(plain []byte) ([]byte, error) {
	entropy := []byte(dpapiEntropy)
	var out windows.DataBlob
	err := windows.CryptProtectData(blob(plain), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	if err != nil {
		return nil, errors.Join(errors.New("secretstore: CryptProtectData"), err)
	}
	return takeBlob(&out, false), nil
}

func dpapiUnprotect(sealed []byte) ([]byte, error) {
	entropy := []byte(dpapiEntropy)
	var out windows.DataBlob
	err := windows.CryptUnprotectData(blob(sealed), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	if err != nil {
		return nil, errors.Join(errors.New("secretstore: CryptUnprotectData"), err)
	}
	return takeBlob(&out, true), nil
}
