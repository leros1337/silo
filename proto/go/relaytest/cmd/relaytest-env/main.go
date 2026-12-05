// Command relaytest-env prints the configuration a relay needs before the
// conformance suite (proto/go/relaytest, TestExternal) can run against it.
//
//	go run ./relaytest/cmd/relaytest-env -format worker > ../relay/.dev.vars
//	go run ./relaytest/cmd/relaytest-env -format relayd > relayd-conformance.env
//
// The APNs key it prints is a fixed test key that only the suite's mock
// APNs accepts.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/leros1337/silo/proto/go/relaytest"
)

func main() {
	format := flag.String("format", "worker", "worker (.dev.vars for wrangler dev) or relayd (RELAYD_* env file)")
	addr := flag.String("apns-addr", relaytest.DefaultAPNsAddr, "address the suite's mock APNs listens on (SILO_CONFORMANCE_APNS_ADDR)")
	private := flag.Bool("private", false, "also print the private-mode allowlist")
	flag.Parse()

	key := strings.ReplaceAll(strings.TrimSpace(string(relaytest.APNsKeyPEM())), "\n", `\n`)
	ids := relaytest.AllowedDesktopIDs()
	apnsURL := "http://" + *addr
	switch *format {
	case "worker":
		fmt.Println("# relaytest fixtures (conformance only)")
		fmt.Printf("APNS_KEY_P8=\"%s\"\n", key)
		fmt.Printf("APNS_KEY_ID=%s\nAPNS_TEAM_ID=%s\nAPNS_TOPIC=%s\nAPNS_HOST=%s\n",
			relaytest.APNsKeyID, relaytest.APNsTeamID, relaytest.DefaultTopic, apnsURL)
		fmt.Println("LIMIT_UNAUTH_IP=off\nLIMIT_REGISTER_IP=off")
		if *private {
			b, _ := json.Marshal(ids)
			fmt.Printf("DESKTOPS=%s\n", b)
		}
	case "relayd":
		fmt.Println("# relaytest fixtures (conformance only)")
		fmt.Println("RELAYD_PUSH=direct\nRELAYD_LIMIT_UNAUTH_IP=off\nRELAYD_LIMIT_REGISTER_IP=off")
		fmt.Printf("RELAYD_APNS_KEY=\"%s\"\n", key)
		fmt.Printf("RELAYD_APNS_KEY_ID=%s\nRELAYD_APNS_TEAM_ID=%s\nRELAYD_APNS_TOPICS=%s\nRELAYD_APNS_URL=%s\n",
			relaytest.APNsKeyID, relaytest.APNsTeamID, relaytest.DefaultTopic, apnsURL)
		if *private {
			fmt.Printf("RELAYD_MODE=private\nRELAYD_ALLOWED_DESKTOPS=%s\n", strings.Join(ids, ","))
		}
	default:
		fmt.Fprintln(os.Stderr, "relaytest-env: -format must be worker or relayd")
		os.Exit(2)
	}
}
