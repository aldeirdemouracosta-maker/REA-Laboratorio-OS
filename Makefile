.PHONY: rea test iso iso-docker verify
rea:
	CGO_ENABLED=0 go build -trimpath -o rea ./cmd/rea
test:
	go vet ./... && go test ./...
iso:            ## precisa de root em Debian/Ubuntu
	sudo -E iso/build.sh
iso-docker:
	iso/build-docker.sh
verify:         ## make verify ISO=out/arquivo.iso
	REA=./rea iso/verify.sh $(ISO)
