//! Runnable Tier 2 library example demonstrating a complete `DualBraid` v1.1 (`0x0101`, `B = 128 B`)
//! session lifecycle: pre-key bundle creation, `PQXDH`-aligned mutual `X25519` + dual-PQ handshake,
//! `PendingSession::confirm_with_replay_registry`, bidirectional messaging, and `Argon2id` encrypted
//! snapshot export/import roundtrip.
//!
//! RESEARCH PROTOTYPE NOTICE: `DualBraid` v1.1 is a research and engineering prototype. Do not deploy
//! for production secrets prior to formal proof completion, WebAssembly parity verification, and
//! independent external cryptographic audit.

#![deny(warnings, unsafe_code, missing_docs)]

use dualbraid_core::{
    ConfirmedSession, HeaderBudget, IdentityKeyPair, RespSeenEkRegistry, ResponderPreKeyPrivate,
    SignedPreKeyPair, ValidatedSuiteId, accept_handshake, initiate_handshake,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let suite_id = ValidatedSuiteId::HQC256;
    let budget = HeaderBudget::B128;

    // 1. Generate Initiator and Responder long-term identities and Responder pre-key bundle.
    let ik_initiator = IdentityKeyPair::generate()?;
    let ik_responder = IdentityKeyPair::generate()?;
    let spk_responder = SignedPreKeyPair::generate()?;
    let (bundle, prekey_priv) =
        ResponderPreKeyPrivate::generate_bundle(suite_id, budget, &ik_responder, &spk_responder)?;

    // 2. Initiate mutual PQXDH + ML-KEM-1024 + HQC-256 handshake.
    let offered_bytes = b"dualbraid-v1.1-offer:0x0101,0x0102";
    let (pending_initiator, init_msg) = initiate_handshake(
        &ik_initiator,
        &bundle,
        offered_bytes,
        b"hello from initiator",
    )?;

    // 3. Responder accepts into volatile PendingSession and confirms with post-CTX replay registry.
    let pending_responder = accept_handshake(
        &ik_responder,
        &spk_responder,
        &prekey_priv,
        &bundle,
        &init_msg,
    )?;
    let mut replay_registry = RespSeenEkRegistry::new();
    let (mut responder, initial_plaintext) = pending_responder
        .confirm_with_replay_registry(&init_msg.initial_frame, &mut replay_registry)?;
    assert_eq!(initial_plaintext.as_slice(), b"hello from initiator");
    assert_eq!(replay_registry.len(), 1);

    // 4. Responder sends confirmation reply so Initiator transitions PendingSession -> ConfirmedSession.
    let (confirm_reply_frame, _) = responder.send(b"handshake confirmed by responder")?;
    let (mut initiator, confirm_plaintext) = pending_initiator.confirm(&confirm_reply_frame)?;
    assert_eq!(
        confirm_plaintext.as_slice(),
        b"handshake confirmed by responder"
    );

    // 5. Exchange bidirectional messages under bounded RAM ceilings.
    for round in 0u32..8 {
        let out_a = format!("initiator-message-{round}");
        let (frame_a, _) = initiator.send(out_a.as_bytes())?;
        let (recv_a, _) = responder.recv(&frame_a)?;
        assert_eq!(recv_a.as_slice(), out_a.as_bytes());

        let out_b = format!("responder-message-{round}");
        let (frame_b, _) = responder.send(out_b.as_bytes())?;
        let (recv_b, _) = initiator.recv(&frame_b)?;
        assert_eq!(recv_b.as_slice(), out_b.as_bytes());

        assert!(initiator.ram_usage_bytes() <= initiator.ram_cap_bytes());
        assert!(responder.ram_usage_bytes() <= responder.ram_cap_bytes());
    }

    // 6. Persist confirmed session via Argon2id + 256-bit CMT-4 CTX encrypted snapshot and restore.
    let demo_passphrase = b"dualbraid-example-passphrase-v1.1";
    let snapshot_blob = initiator.export_encrypted_snapshot(demo_passphrase)?;
    let mut restored_initiator =
        ConfirmedSession::import_encrypted_snapshot(&snapshot_blob, demo_passphrase)?;
    assert_eq!(restored_initiator.session_id(), initiator.session_id());
    assert_eq!(restored_initiator.coordinates(), initiator.coordinates());

    // 7. Verify restored session continues bidirectional messaging cleanly.
    let (post_restore_frame, _) = restored_initiator.send(b"post-restore verified payload")?;
    let (post_restore_plaintext, _) = responder.recv(&post_restore_frame)?;
    assert_eq!(
        post_restore_plaintext.as_slice(),
        b"post-restore verified payload"
    );

    println!(
        "DualBraid v1.1 example succeeded: suite=0x{:04x} budget={}B coords={:?} ram={}/{}B snapshot={}B",
        suite_id.as_u16(),
        budget.as_usize(),
        restored_initiator.coordinates(),
        restored_initiator.ram_usage_bytes(),
        restored_initiator.ram_cap_bytes(),
        snapshot_blob.len()
    );
    Ok(())
}
