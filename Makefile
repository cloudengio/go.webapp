.PHONY: build test pr regression

SUBMODULES = $(wildcard */)

build:
	multimod build

test:
	multimod test

lint:
	multimod lint

govuln:
	multimod govuln

deps:
	multimod update
	go work sync
	multimod tidy

pr:
	go install cloudeng.io/go/cmd/goannotate@latest \
		cloudeng.io/go/cmd/gousage@latest \
		cloudeng.io/go/cmd/gomarkdown@latest
	go install golang.org/x/tools/cmd/goimports@latest
	multimod --config=.multimod.yaml usage annotate markdown

# Run external proxy regression tests; requires curl, wget, openssl (-proxy),
# proxychains4, and python3 in PATH or $(WEBPROXY_REGRESSION_PREFIX)/bin.
regression:
	WEBPROXY_REGRESSION=require go test -race -count=1 ./webproxy/regression/...
