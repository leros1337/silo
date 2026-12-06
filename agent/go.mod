module github.com/leros1337/silo/agent

go 1.27.4

require (
	github.com/Microsoft/go-winio v0.6.2
	github.com/coder/websocket v1.8.15
	github.com/leros1337/silo/proto/go v0.0.0
	github.com/mdp/qrterminal/v3 v3.2.1
	golang.org/x/crypto v0.60.0
	golang.org/x/image v0.48.0
	golang.org/x/sys v0.50.0
	golang.org/x/term v0.48.0
	rsc.io/qr v0.2.0
)

replace github.com/leros1337/silo/proto/go => ../proto/go
