.PHONY: rea test iso iso-docker verify
rea:
	CGO_ENABLED=0 go build -trimpath -ldflags "-X github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/analyzer.Version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev)" -o rea ./cmd/rea
test:
	go vet ./... && go test ./...
iso:            ## precisa de root em Debian/Ubuntu
	sudo -E iso/build.sh
iso-docker:
	iso/build-docker.sh
verify:         ## make verify ISO=out/arquivo.iso
	REA=./rea iso/verify.sh $(ISO)
