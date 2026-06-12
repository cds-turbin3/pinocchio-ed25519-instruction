# Test chores for the ed25519-instruction dogfood. `just --list` shows them.
# The testsvm suite (tests/testsvm.rs) runs the TestSVM vocabulary on litesvm
# with the precompiles feature: the engine is the oracle, the crate is the
# parser. No build step: this is a host library, nothing deploys.

# Show the recipe list by default.
default:
    @just --list

# Run the testsvm suite, output to stdout. Single-threaded so printed
# output never interleaves across tests.
t:
    RUST_LOG=warn cargo test --test testsvm -- --nocapture --test-threads=1

# Security findings suite (Report-narrated), on the shipped default (`perf`
# on): shows the missing-guard abort and the structural-trust reads.
sec:
    RUST_LOG=warn cargo test --test security -- --nocapture --test-threads=1

# The same findings with `perf` off: the bounds checks the default removes.
sec-safe:
    RUST_LOG=warn cargo test --no-default-features --test security -- --nocapture --test-threads=1

# Same run, captured to snapshot.md (a fenced block under a heading), so a
# run's output can be diffed against the last one.
tt:
    #!/usr/bin/env bash
    set -euo pipefail
    {
      echo "# testsvm dogfood snapshot"
      echo
      echo '```text'
      # stderr (cargo chatter) stays out; the harness timing line is masked.
      # Deterministic actors leave bytes that reproduce run over run.
      RUST_LOG=warn cargo test --test testsvm -- --nocapture --test-threads=1 2>/dev/null \
        | sed -E 's/finished in [0-9.]+s/finished in [t]/'
      echo '```'
    } > snapshot.md
    echo "wrote snapshot.md"
