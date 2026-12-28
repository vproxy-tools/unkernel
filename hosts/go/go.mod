module unkernel-host

go 1.26.0

require (
	github.com/hugelgupf/p9 v0.5.1
	github.com/klauspost/compress v1.18.3
	github.com/miekg/dns v1.1.73
	github.com/opencontainers/go-digest v1.0.0
	github.com/opencontainers/image-spec v1.1.1
	github.com/quic-go/quic-go v0.66.0
	github.com/quic-go/webtransport-go v0.14.0
	go.uber.org/goleak v1.3.0
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
	gvisor.dev/gvisor v0.0.0-20260413194555-9680d69bf798
	oras.land/oras-go/v2 v2.6.0
	unkernel-transport v0.0.0
)

require (
	github.com/dunglas/httpsfv v1.1.1 // indirect
	github.com/google/btree v1.1.2 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/u-root/uio v0.0.0-20240209044354-b3d14b93376a // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/exp v0.0.0-20231219180239-dc181d75b848 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.12.0 // indirect
)

replace unkernel-transport => ../../transport
