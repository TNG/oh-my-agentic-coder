module github.com/TNG/oh-my-agentic-coder/scripts/microvm-spike/vzboot

go 1.26.0

require (
	github.com/Code-Hex/vz/v3 v3.8.0
	golang.org/x/sys v0.49.0
)

require (
	github.com/Code-Hex/go-infinity-channel v1.0.0 // indirect
	github.com/TNG/oh-my-agentic-coder v0.0.0-00010101000000-000000000000
	golang.org/x/mod v0.22.0 // indirect
)

replace github.com/TNG/oh-my-agentic-coder => ../../..
