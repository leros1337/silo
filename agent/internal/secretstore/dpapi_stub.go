//go:build !windows

package secretstore

func newDPAPI(string) Backend { return nil }
