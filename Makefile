.PHONY: check test build fmt clippy deny

check: fmt clippy deny

fmt:
	cargo fmt --all -- --check

clippy:
	cargo clippy --locked --workspace --all-targets -- -D warnings

deny:
	@if command -v cargo-deny >/dev/null 2>&1; then \
		cargo deny --locked check; \
	else \
		echo "cargo-deny not installed locally (enforced in CI)"; \
	fi

test:
	@if command -v cargo-nextest >/dev/null 2>&1; then \
		cargo nextest run --locked --workspace --no-tests=fail; \
	else \
		cargo test --locked --workspace; \
	fi
	cargo test --locked --workspace --doc

build:
	cargo build --locked --release -p hedge-cli
