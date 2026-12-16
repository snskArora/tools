# Builds haulpass and every plugin here from the same haulpass checkout, so the .so files load.
HAULPASS ?= ../../haulpass
OUT      ?= $(HOME)/.local/lib/haulpass
PLUGINS  := $(sort $(patsubst %/,%,$(dir $(wildcard */*.go))))

.PHONY: all host plugins test list
all: test host plugins

host:
	cd $(HAULPASS) && CGO_ENABLED=1 go build -o haulpass ./cmd/haulpass

plugins:
	mkdir -p $(OUT)
	for p in $(PLUGINS); do CGO_ENABLED=1 go build -buildmode=plugin -o $(OUT)/$$p.so ./$$p && echo "built $(OUT)/$$p.so" || exit 1; done

test:
	go vet ./... && go test ./...

list:
	@echo $(PLUGINS)
