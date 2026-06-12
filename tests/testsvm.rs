//! The engine as oracle for the parser.
//!
//! This crate deserializes ed25519-program instructions; it never verifies
//! them. The suite has litesvm (precompiles enabled, via litesvm-utils's
//! `precompiles` passthrough) establish ground truth: the runtime accepts a
//! real signature and rejects a forged one, and the parser must read back
//! exactly the bytes the runtime judged.
//!
//! Naming finding, pinned by the first test: the crate's program-id constant
//! is called `SECP256R1_PROGRAM_ID` (a copy-paste from the secp256r1 sibling
//! crate) but its BYTES are Ed25519SigVerify111111111111111111111111111 —
//! the id the engine actually runs this instruction under.

use litesvm_utils::{LiteSVM, LiteSvmBackend, TestSVM};
use pinocchio_ed25519_instruction::{Ed25519Instruction, SECP256R1_PROGRAM_ID};
use solana_ed25519_program::new_ed25519_instruction_with_signature;
use solana_keypair::Keypair;
use solana_signer::Signer;

const MESSAGE: &[u8] = b"testsvm: the engine is the oracle";

/// A precompile-enabled engine and a funded, deterministic signer. The same
/// keypair pays fees and signs the ed25519 payload; deterministic actors keep
/// the snapshot byte-stable.
fn world() -> (LiteSvmBackend, Keypair) {
    let mut svm = LiteSvmBackend::new(LiteSVM::new());
    let payer = svm.actor("payer", 1_000_000_000);
    (svm, payer)
}

#[test]
fn the_runtime_accepts_what_the_parser_reads() {
    let (mut svm, payer) = world();

    let signature = payer.sign_message(MESSAGE);
    let sig_bytes: [u8; 64] = signature.as_ref().try_into().unwrap();
    let ix =
        new_ed25519_instruction_with_signature(MESSAGE, &sig_bytes, payer.pubkey().as_array());

    // The constant equals the program id of the instruction the engine is
    // about to accept, whatever the constant's name claims.
    assert_eq!(SECP256R1_PROGRAM_ID, ix.program_id.to_bytes());

    let data = ix.data.clone();
    let tx = svm.send(&[ix], &[&payer]);
    assert!(
        tx.error.is_none(),
        "the engine must accept a real signature: {:?}",
        tx.error
    );
    println!("\n{}\n", tx.pretty_cpi_tree());

    // What the runtime verified is exactly what the parser reads back.
    let parsed = Ed25519Instruction::try_from(&data[..]).expect("canonical wire format parses");
    assert_eq!(parsed.num_signatures(), 1);
    assert_eq!(parsed.get_signer(0).unwrap(), payer.pubkey().as_array());
    assert_eq!(parsed.get_message_data(0).unwrap(), MESSAGE);
    assert_eq!(parsed.get_signature(0).unwrap()[..], sig_bytes[..]);
}

#[test]
fn a_forgery_fails_verification_yet_still_parses() {
    let (mut svm, payer) = world();

    let signature = payer.sign_message(MESSAGE);
    let mut sig_bytes: [u8; 64] = signature.as_ref().try_into().unwrap();
    sig_bytes[0] ^= 0x01; // the forgery
    let ix =
        new_ed25519_instruction_with_signature(MESSAGE, &sig_bytes, payer.pubkey().as_array());
    let data = ix.data.clone();

    let tx = svm.send(&[ix], &[&payer]);
    let err = tx.error.expect("the engine must reject a forged signature");
    println!("\nrejection: {err}\n");
    // Custom(2) is PrecompileError::InvalidSignature; precompile errors are a
    // third naming category (not a program's custom error, not a builtin
    // InstructionError message), which the error-name vocabulary does not
    // cover today.
    assert!(
        err.contains("Custom(2)"),
        "expected the precompile's InvalidSignature, got: {err}"
    );

    // The parser is not a verifier: the forged bytes deserialize cleanly and
    // read back intact. A consuming program must gate on the runtime's
    // verification (the instruction's presence in the transaction, via the
    // instructions sysvar), never on parse success.
    let parsed = Ed25519Instruction::try_from(&data[..]).expect("forged bytes still parse");
    assert_eq!(parsed.get_signature(0).unwrap()[..], sig_bytes[..]);
    assert_eq!(parsed.get_message_data(0).unwrap(), MESSAGE);
}
