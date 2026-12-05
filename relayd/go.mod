module github.com/leros1337/silo/relayd

go 1.27.4

require (
	github.com/BurntSushi/toml v1.6.0
	github.com/coder/websocket v1.8.15
	github.com/leros1337/silo/proto/go v0.0.0
	go.etcd.io/bbolt v1.4.3
	golang.org/x/crypto v0.60.0
)

require (
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace github.com/leros1337/silo/proto/go => ../proto/go
