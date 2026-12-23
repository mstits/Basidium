# Basidium — Rust build (v3.0.0-alpha.0; version() pins 2.6.1 until cutover stamp)
#
# The C toolchain is gone: every module of basidium.c/flood.c/nccl.c/tco.c/
# profiles.c/nic_stats.c/report.c/diff.c/tui.c now lives in src/*.rs, the C
# shell suite (tests/run-all.sh) is superseded by `cargo test` plus the
# golden-fixture harness, and the C binary is no longer the oracle — the
# golden fixtures verify the Rust binary under --contract rust.

TARGET  := target/debug/basidium
RELEASE := target/release/basidium

all: $(TARGET)

$(TARGET):
	cargo build

release:
	cargo build --release

# Built-in validation suite (14 checks, byte-identical to the C port).
selftest: $(TARGET)
	./$(TARGET) --selftest

check: $(TARGET)
	./$(TARGET) --selftest
	./$(TARGET) --dry-run -M arp -n 100
	./$(TARGET) --dry-run -M pfc -n 100
	./$(TARGET) --dry-run -M igmp -n 100
	./$(TARGET) --dry-run --scenario examples/ci-smoke.tco
	@for f in examples/*.tco; do ./$(TARGET) --validate "$$f" || exit 1; done
	@echo "All checks passed."

# Unit + integration tests (the C suite's coverage lives here: flags, error
# paths, packet builders via pcap-out, RNG determinism, profile loader, diff
# regression detection, NCCL subprocess + --stop-on-degradation via stubs,
# pcap read/write round-trips, exit contracts).  Does not need sudo or a NIC.
test:
	cargo test

# Golden-fixture contract check (offline; see tests/golden/README.md).
# The fixtures were captured from the C oracle (v2.6.1) and are now verified
# against the Rust binary alone.
golden: $(TARGET)
	python3 tests/golden/generate.py --verify --bin $(TARGET) --contract rust

# Full gate: format check, tests, clippy pedantic, build, golden contract.
check-all: test golden
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings

PREFIX  ?= /usr/local

install: $(RELEASE)
	cargo build --release
	install -d $(DESTDIR)$(PREFIX)/sbin
	install -m 755 $(RELEASE) $(DESTDIR)$(PREFIX)/sbin/basidium
	install -d $(DESTDIR)$(PREFIX)/share/man/man8
	install -m 644 basidium.8 $(DESTDIR)$(PREFIX)/share/man/man8/basidium.8
	install -d $(DESTDIR)$(PREFIX)/share/basidium/examples
	install -m 644 examples/*.tco $(DESTDIR)$(PREFIX)/share/basidium/examples/
	install -d $(DESTDIR)$(PREFIX)/share/bash-completion/completions
	install -m 644 contrib/basidium.bash \
		$(DESTDIR)$(PREFIX)/share/bash-completion/completions/basidium

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/sbin/basidium
	rm -f $(DESTDIR)$(PREFIX)/share/man/man8/basidium.8
	rm -rf $(DESTDIR)$(PREFIX)/share/basidium
	rm -f $(DESTDIR)$(PREFIX)/share/bash-completion/completions/basidium

clean:
	cargo clean
	rm -f basidium-*.json *.pcap

.PHONY: all release selftest check test golden check-all install uninstall clean
