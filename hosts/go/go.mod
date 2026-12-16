module unkernel-host

go 1.26.0

require (
	github.com/quic-go/quic-go v0.66.0
	github.com/quic-go/webtransport-go v0.14.0
	go.uber.org/goleak v1.3.0
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
	unkernel-transport v0.0.0
)

require (
	github.com/dunglas/httpsfv v1.1.1 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

replace unkernel-transport => ../../transport
