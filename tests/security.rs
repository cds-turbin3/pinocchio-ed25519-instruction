//! The unsafe-parsing seam, examined in the reporting framework's vocabulary.
//!
//! This crate parses ed25519-program instruction data with raw pointer casts
//! over a packed layout (`from_raw_parts` straight from an attacker-controlled
//! count, `transmute` over `data[0]`), and every bounds check that guards it is
//! `#[cfg(not(feature = "perf"))]`. `perf` is a DEFAULT feature, so the shipped
//! configuration ships with those checks compiled out.
//!
//! Each test below is a finding told as a `Report`: it names the threat,
//! shows the crafted input, and asserts the parser's behavior, so the emitted
//! `target/md-reports/<slug>.md` is a byte-stable artifact another auditor can
//! reproduce and diff. That is the point of the exercise: not that the bugs
//! exist, but that the observability vocabulary lets a developer see the seam
//! and an auditor verify the claim.
//!
//! Run both sides of the seam:
//!   just sec        (default: `perf` on, the shipped config)
//!   just sec-safe   (`perf` off: the bounds checks the default removes)

use litesvm_utils::Report;
use pinocchio_ed25519_instruction::{Ed25519Instruction, Ed25519SignatureOffsets};

const OFFSETS_BASE: usize = 2; // num_signatures(1) + padding(1)

fn put_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

/// Lay one `Ed25519SignatureOffsets` into `buf` at `base`, little-endian and
/// packed, exactly as the program reads it off the wire. Field order matches
/// the struct (taking each field by value: a reference into a packed struct
/// would itself be unsound).
fn lay_offsets(buf: &mut [u8], base: usize, o: Ed25519SignatureOffsets) {
    put_u16(buf, base, o.signature_offset);
    put_u16(buf, base + 2, o.signature_instruction_index);
    put_u16(buf, base + 4, o.public_key_offset);
    put_u16(buf, base + 6, o.public_key_instruction_index);
    put_u16(buf, base + 8, o.message_data_offset);
    put_u16(buf, base + 10, o.message_data_size);
    put_u16(buf, base + 12, o.message_instruction_index);
}

const LOCAL: u16 = u16::MAX; // the sentinel for "data lives in this instruction"

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn head_hex(b: &[u8; 32]) -> String {
    hex(&b[..4])
}

/// One signature whose `public_key_offset` points wherever the author says.
/// Buffer is long enough that the parse is well-formed in BOTH builds (no UB),
/// which is what makes this finding safe to demonstrate as a passing test.
fn craft(public_key_offset: u16) -> [u8; 200] {
    let mut buf = [0u8; 200];
    buf[0] = 1; // num_signatures
    lay_offsets(
        &mut buf,
        OFFSETS_BASE,
        Ed25519SignatureOffsets {
            signature_offset: 0,
            signature_instruction_index: LOCAL,
            public_key_offset,
            public_key_instruction_index: LOCAL,
            message_data_offset: 0,
            message_data_size: 0,
            message_instruction_index: LOCAL,
        },
    );
    for b in &mut buf[100..132] {
        *b = 0xBB; // a legitimate-looking pubkey region
    }
    for b in &mut buf[150..182] {
        *b = 0xAA; // an arbitrary author-chosen region
    }
    buf
}

/// FINDING (Medium): the parser is purely structural. It trusts the offsets and
/// validates nothing about them, so `get_signer` returns whatever bytes the
/// author pointed at. A one-field edit silently changes who the parser reports
/// as the signer, with no error. Safe ONLY on data the ed25519 precompile
/// already verified; nothing in the type enforces that precondition.
#[test]
fn the_reported_signer_is_whatever_the_offset_points_at() {
    let mut md = Report::new(
        "ed25519 parser: the signer is whatever the offset points at",
        "The parser performs no semantic validation of its offsets. Two \
         instructions identical but for one u16 (public_key_offset) make \
         get_signer report two different signers, both 'successfully'. A \
         consumer that trusts get_signer for authorization, on data the \
         precompile did not verify, is trusting an attacker-chosen slice.",
    );

    let honest = *Ed25519Instruction::try_from(&craft(100)[..])
        .expect("well-formed length")
        .get_signer(0)
        .expect("in-bounds offset");
    let tampered = *Ed25519Instruction::try_from(&craft(150)[..])
        .expect("well-formed length")
        .get_signer(0)
        .expect("in-bounds offset");

    md.step("Same instruction, public_key_offset edited 100 -> 150");
    md.transition(
        "reported signer (first 4 bytes, hex)",
        head_hex(&honest),
        head_hex(&tampered),
        head_hex(&tampered),
        "one u16 edit re-points the signer; the parse succeeds either way, so \
         only the precompile (not this parser) stands between the offset and \
         the answer",
    );
    md.check("honest parse returns the legitimate region", hex(&[0xBBu8; 32]), hex(&honest));
    md.check("tampered parse returns the author's region", hex(&[0xAAu8; 32]), hex(&tampered));
}

/// FINDING (Low): `Ed25519Instruction::get_signer` rejects an offset that
/// references another instruction (`public_key_instruction_index != u16::MAX`),
/// but the public `Ed25519SignatureOffsets::get_signer` has no such check.
/// Called directly it reads from whatever slice it is handed, dropping a guard
/// a consumer might assume is universal.
#[test]
fn offset_level_getters_drop_the_local_only_guard() {
    let mut md = Report::new(
        "ed25519 parser: offset-level getters skip the local-data guard",
        "The instruction-level getter enforces 'local data only'; the \
         offset-level getter on the public Ed25519SignatureOffsets does not. \
         The guard a reader sees in one place is absent in the other.",
    );

    const CROSS_IX: u16 = 7; // not u16::MAX: points at a different instruction

    let mut buf = [0u8; 64];
    buf[0] = 1;
    lay_offsets(
        &mut buf,
        OFFSETS_BASE,
        Ed25519SignatureOffsets {
            signature_offset: 0,
            signature_instruction_index: LOCAL,
            public_key_offset: 32,
            public_key_instruction_index: CROSS_IX,
            message_data_offset: 0,
            message_data_size: 0,
            message_instruction_index: LOCAL,
        },
    );
    let parsed = Ed25519Instruction::try_from(&buf[..]).expect("well-formed length");
    md.check(
        "instruction-level get_signer rejects a cross-instruction offset",
        true,
        parsed.get_signer(0).is_err(),
    );

    let off = Ed25519SignatureOffsets {
        signature_offset: 0,
        signature_instruction_index: LOCAL,
        public_key_offset: 0,
        public_key_instruction_index: CROSS_IX,
        message_data_offset: 0,
        message_data_size: 0,
        message_instruction_index: LOCAL,
    };
    let data = [0u8; 40];
    md.check(
        "offset-level get_signer returns data despite the same offset",
        true,
        off.get_signer(&data).is_ok(),
    );
}

/// FINDING (High), checked side: without `perf`, `try_from` validates length
/// before it builds the offsets slice, and rejects these malformed inputs.
/// These guards are exactly what the default configuration compiles out.
#[cfg(not(feature = "perf"))]
#[test]
fn checked_build_rejects_malformed_instructions() {
    let mut md = Report::new(
        "ed25519 parser: the bounds checks (present only without `perf`)",
        "Without the `perf` feature, try_from checks length before the unsafe \
         from_raw_parts. Each input below is rejected. NOTE: `perf` is a \
         DEFAULT feature, so in the shipped crate these same inputs are NOT \
         rejected; see the companion finding for what happens then.",
    );

    let empty: &[u8] = &[];
    let truncated: &[u8] = &[3, 0]; // claims 3 sigs (needs 44 bytes), carries 2
    let oversized: &[u8] = &[255, 0]; // claims 255 sigs (needs 3572 bytes)

    md.check("empty input rejected", true, Ed25519Instruction::try_from(empty).is_err());
    md.check(
        "truncated (claims 3, carries 2) rejected",
        true,
        Ed25519Instruction::try_from(truncated).is_err(),
    );
    md.check(
        "oversized (claims 255) rejected",
        true,
        Ed25519Instruction::try_from(oversized).is_err(),
    );
}

/// FINDING (High), default side: with `perf` on (the shipped config) every
/// length check is gone. Empty input indexes `data[0]` on an empty slice and
/// aborts (a defined panic, shown here via the report's `expect_panic`). WORSE,
/// and deliberately NOT executed because running it is undefined behavior:
/// truncated data with a large `num_signatures` builds an `offsets` slice over
/// memory the buffer does not own (an out-of-bounds read). The checked build
/// above rejects exactly these inputs.
#[cfg(feature = "perf")]
#[test]
#[should_panic]
fn default_build_has_no_bounds_guard() {
    let mut md = Report::new(
        "ed25519 parser: `perf` (default) removes the bounds checks",
        "The shipped configuration skips every length check. Empty input \
         aborts (shown). Truncated input with a large num_signatures is an \
         out-of-bounds read (UB), so it is described here, not run: a test \
         must not invoke UB. The checked build rejects both cleanly.",
    );
    md.expect_panic("perf build: data[0] on an empty slice; no length guard precedes it");
    md.step("try_from(&[]) on the default build");
    let _ = Ed25519Instruction::try_from(&[][..]); // aborts here
    md.check("unreachable after the abort", true, false);
}
