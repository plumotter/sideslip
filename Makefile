PYTHON ?= python3
PAYLOAD ?=
OUT ?= build/libnettle-8.dll

.PHONY: artifact docker clean

artifact:
ifeq ($(strip $(PAYLOAD)),)
	@echo "usage: make artifact PAYLOAD=<payload-file> [OUT=<out.dll>]" >&2
	@exit 2
else
	bash build.sh $(PAYLOAD) $(OUT)
endif

docker:
	docker build -t sideslip .

clean:
	rm -rf build
	find . -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
