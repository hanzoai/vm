.DEFAULT_GOAL := build
.PHONY: build test clean

build:
	cargo build --release --locked -p hanzo-vm

test:
	cargo test --locked

clean:
	cargo clean
