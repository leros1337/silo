// Command silo-release-sign creates the release signing key and signs a
// release's checksums.txt (ed25519). `silo-agent update` verifies that
// signature with the public keys in internal/update/keys.go.
//
//	silo-release-sign genkey                 print a new key pair
//	silo-release-sign sign FILE              write FILE.sig (key in $SILO_RELEASE_SIGNING_KEY)
//	silo-release-sign verify [--key PUB] FILE  check FILE.sig (default: the keys built into silo-agent)
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/leros1337/silo/agent/internal/update"
)

const usage = "usage: silo-release-sign genkey | sign FILE | verify [--key PUBKEY] FILE"

func main() { os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr)) }

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if err := dispatch(args, getenv, stdout); err != nil {
		fmt.Fprintln(stderr, "silo-release-sign:", err)
		return 1
	}
	return 0
}

func dispatch(args []string, getenv func(string) string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "genkey":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "private: %s\npublic:  %s\n\n", base64.StdEncoding.EncodeToString(priv.Seed()), base64.StdEncoding.EncodeToString(pub))
		fmt.Fprintln(stdout, "Store the private key as the GitHub `release` environment secret SILO_RELEASE_SIGNING_KEY")
		fmt.Fprintln(stdout, "(and offline), and add the public key to agent/internal/update/keys.go.")
		return nil
	case "sign":
		if len(args) != 2 {
			return errors.New(usage)
		}
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(getenv("SILO_RELEASE_SIGNING_KEY")))
		if err != nil || len(seed) != ed25519.SeedSize {
			return errors.New("SILO_RELEASE_SIGNING_KEY must hold the base64 private key from `genkey`")
		}
		data, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), data)
		return os.WriteFile(args[1]+".sig", []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644)
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		key := fs.String("key", "", "base64 public key (default: the keys in internal/update/keys.go)")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 {
			return errors.New(usage)
		}
		keys, err := update.TrustedKeys()
		if *key != "" {
			keys, err = update.ParsePublicKeys([]string{*key})
		}
		if err != nil {
			return err
		}
		data, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return err
		}
		sig, err := os.ReadFile(fs.Arg(0) + ".sig")
		if err != nil {
			return err
		}
		if err := update.VerifySignature(data, sig, keys); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "OK")
		return nil
	}
	return errors.New(usage)
}
