.PHONY: test build demo serve replay clippy fmt gui-check clean

# The one command the specification asks for: runs the complete hackathon suite.
test:
	cargo test --workspace
	cargo clippy --workspace --all-targets -- -D warnings
	cargo run -q -p gp-cli -- replay --scenario happy     --seed 20260808
	cargo run -q -p gp-cli -- replay --scenario malicious --seed 20260808
	cargo run -q -p gp-cli -- replay --scenario cancel    --seed 20260808

# Render-check the browser frontend against real traces. Needs node and a free
# port; skipped by `make test` because node is not a build dependency.
gui-check:
	cargo build --release -p gp-cli
	./target/release/gp serve --port 8795 & echo $$! > .gui.pid
	sleep 2
	node tools/gui-check.mjs 8795; status=$$?; kill `cat .gui.pid`; rm -f .gui.pid; exit $$status

build:
	cargo build --release

demo:
	cargo run -q -p gp-cli -- demo --scenario happy

serve:
	cargo run --release -p gp-cli -- serve

replay:
	cargo run -q -p gp-cli -- replay --scenario malicious --seed 20260808

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

fmt:
	cargo fmt --all

clean:
	cargo clean
	rm -rf gp-store
