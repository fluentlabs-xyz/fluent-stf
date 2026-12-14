ROOT := ../..
CARGO ?= cargo +stable
SAMPLES ?= 3
THREADS ?= 8
OUTPUT ?= $(abspath $(ROOT)/artifacts/stf-bench/run-$(shell date -u +%Y%m%dT%H%M%SZ))

.PHONY: test generate build-native build-sp1 build-guest bench bench-execute bench-native

test:
	cd $(ROOT) && $(CARGO) test --locked -p fluent-stf-benchmarks -p rsp-client-executor -p rsp-mpt

generate:
	cd $(ROOT) && $(CARGO) run --locked -p fluent-stf-benchmarks --features generate --bin generate-stf-fixtures

build-native:
	cd $(ROOT) && $(CARGO) build --release --locked -p fluent-stf-benchmarks --bin stf-native-bench

build-sp1:
	cd $(ROOT) && $(CARGO) build --release --locked -p fluent-stf-benchmarks --features sp1 --bin stf-sp1-bench

build-guest:
	cd sp1 && cargo prove build --locked --output-directory ../../../artifacts/stf-bench --elf-name stf.elf

bench: build-native build-sp1 build-guest
	python3 run.py --samples $(SAMPLES) --threads $(THREADS) --output $(OUTPUT)

bench-execute: build-native build-sp1 build-guest
	python3 run.py --execute-only --samples $(SAMPLES) --threads $(THREADS) --output $(OUTPUT)

bench-native: build-native
	python3 run.py --native-only --samples $(SAMPLES) --threads $(THREADS) --output $(OUTPUT)
