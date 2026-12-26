# Development tasks for open-nexus. Run `just` to list them.

# List the available recipes
default:
    @just --list

# Build the debug binary (target/debug/onx)
build:
    cargo build --workspace

# Build the optimized binary (target/release/onx)
release:
    cargo build --workspace --release

# Run onx with arguments, e.g. `just run packets stats tests/data/http.pcap`
run *args:
    cargo run --release -- {{args}}

# Format the code
fmt:
    cargo fmt --all

# Check formatting without changing files
fmt-check:
    cargo fmt --all --check

# Run clippy on every target; warnings are errors
lint:
    cargo clippy --workspace --all-targets -- -D warnings

# Run the tests
test:
    cargo test --workspace

# Build the API documentation; warnings (e.g. broken links) are errors
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# Build the API documentation and open it in a browser
doc-open:
    cargo doc --workspace --no-deps --open

# Everything a commit must pass: formatting, lints, tests and documentation
check: fmt-check lint test doc
