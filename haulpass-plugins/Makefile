# Builds every plugin here as a program. Any haulpass can run them: they share only the plugin protocol with it.
OUT     ?= $(HOME)/.local/lib/haulpass
PLUGINS := $(sort $(patsubst %/,%,$(dir $(wildcard */*.go))))

.PHONY: all plugins test list
all: test plugins

plugins:
	mkdir -p $(OUT)
	for p in $(PLUGINS); do CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o $(OUT)/$$p ./$$p && echo "built $(OUT)/$$p" || exit 1; done

test:
	go vet ./... && go test ./...

list:
	@echo $(PLUGINS)
