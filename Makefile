# Basidium build. Thin wrapper around cargo.
#
# The C toolchain is gone: every module of basidium.c/flood.c/nccl.c/tco.c/
# profiles.c/nic_stats.c/report.c/diff.c/tui.c now lives in src/*.rs, the C
# shell suite (tests/run-all.sh) is superseded by `cargo test` plus the
# golden-fixture harness, and the C binary is no longer the oracle — the
# golden fixtures verify the Rust binary under --contract rust.

TARGET  := target/debug/basidium
RELEASE := target/release/basidium

all: $(TARGET)

# Both binaries are phony: cargo decides what is stale, not make.
$(TARGET):
	cargo build

$(RELEASE):
	cargo build --release

release: $(RELEASE)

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

# Flag-precedence differential against the C v2.6.1 oracle.  The oracle
# is built on demand from git history (the cutover deleted the C code):
#   git worktree add /tmp/basidium-c e8090ec && make -C /tmp/basidium-c
# Override C_ORACLE to point elsewhere.  Offline only (no -i anywhere).
C_ORACLE ?= /tmp/basidium-c/basidium
precedence: $(TARGET)
	@test -x $(C_ORACLE) || { echo "C oracle not built: git worktree add /tmp/basidium-c e8090ec && make -C /tmp/basidium-c" >&2; exit 1; }
	python3 tests/golden/precedence_diff.py --c-bin $(C_ORACLE) --rust-bin $(TARGET)

# Full gate: format check, tests, clippy pedantic, build, golden contract.
check-all: test golden
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings

PREFIX  ?= /usr/local

install: $(RELEASE)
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

.PHONY: all release selftest check test golden precedence check-all install \
        uninstall clean $(TARGET) $(RELEASE)
