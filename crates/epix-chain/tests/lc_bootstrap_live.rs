//! Live test of the ZERO-CONFIG cold boot: no pin file, nothing shipped. The
//! light client must establish trust purely from network-quorum agreement
//! among independent RPC operators, install the pin, configure the
//! checkpoint, and then follow the chain from it.
//!
//! This is the "install and it just works / off for a year and it just works"
//! path. Ignored by default (network). Run with:
//!   cargo test -p epix-chain --test lc_bootstrap_live -- --ignored --nocapture

#[tokio::test]
#[ignore = "network: hits live independent CometBFT RPCs; mutates process-global finality state"]
async fn cold_boot_with_nothing_bootstraps_from_network_quorum() {
    // Absolutely nothing installed: verification on, no pin => fails closed.
    epix_chain::set_pinned_validators(None);
    epix_chain::set_verify_finality(true);
    assert!(epix_chain::pinned_validators().is_none());

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = epix_chain::LightClientConfig::new();
    cfg.checkpoint_path = Some(dir.path().join("xid_finality_checkpoint.json"));
    cfg.auto_pin_path = Some(dir.path().join("xid_lc_pin.json"));

    let advance = epix_chain::advance_trusted_set(&cfg).await;
    println!("cold boot advance: {advance:?}");
    // A chain that does not attest validator sets yet (before its upgrade)
    // still yields the agreed set as the first pin; it just cannot be
    // followed further.
    let attests = match &advance {
        Ok(epix_chain::Advance::Advanced { validators, .. }) => {
            assert!(*validators >= 1);
            true
        }
        Err(e) if e.message.contains("does not attest validator sets yet") => false,
        other => panic!("expected a bootstrap, got {other:?}"),
    };

    // Trust is now established and durable: pin active, checkpoint configured.
    let pin = epix_chain::pinned_validators().expect("pin installed by bootstrap");
    println!(
        "pin: {} validators, height {}, signed at unix {}",
        pin.validators.len(),
        pin.pinned_at_height,
        pin.pinned_at_unix
    );
    assert_eq!(pin.chain_id, epix_chain::DEFAULT_CHAIN_ID);
    assert!(pin.total_power > 0);
    assert!(cfg.checkpoint_path.as_ref().unwrap().exists());
    assert!(cfg.auto_pin_path.as_ref().unwrap().exists());
    if !attests {
        return;
    }

    // Second cycle continues from the installed pin like any warm node.
    let height = pin.pinned_at_height;
    let again = epix_chain::advance_trusted_set(&cfg).await.expect("re-advance");
    println!("second advance: {again:?}");
    match again {
        epix_chain::Advance::Advanced { height: h2, .. } => assert!(h2 >= height),
        epix_chain::Advance::UpToDate { height: h2 } => assert!(h2 >= height),
        other => panic!("unexpected: {other:?}"),
    }
}
