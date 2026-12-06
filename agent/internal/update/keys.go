package update

// releaseKeys are the base64 raw ed25519 public keys allowed to sign a
// release's checksums.txt. `silo-agent update` refuses every release while
// this list is empty.
//
// Create a key pair once (keep the private half out of the repo):
//
//	go run ./agent/cmd/silo-release-sign genkey
//
// put the printed private key into the GitHub `release` environment secret
// SILO_RELEASE_SIGNING_KEY and the public key here. To rotate, add the new
// key, release once signed with the old key, then drop the old one.
var releaseKeys = []string{
	"cal1LmO816tUqr7OPnGU19ZBWTMmNh8WnhXrnGOfo6U=", // 2026-12-06, 1Password "Silo release signing key (ed25519)"
}
