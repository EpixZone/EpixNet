// These tests use public wire slots and serialized session states throughout.
// Reopening bytes on each step also covers resuming after a process restart.
fn deliver(sender: &mut Vec<u8>, receiver: &mut Vec<u8>, fill: u8) -> SealedSlot {
    let sealed = seal(sender, &payload(fill)).unwrap();
    let state = from_bytes(receiver).unwrap();
    let n = find_n(&state.triple.tags(), &sealed.tag).unwrap();
    let got = open(receiver, n, &sealed.tag, &sealed.slot).unwrap();
    assert_eq!(got.payload, payload(fill));
    *sender = sealed.session_after.clone();
    *receiver = got.session_after;
    sealed
}

#[test]
fn a_snapshot_including_the_first_braid_private_key_expires() {
    let (mut a, _, _, opened) = first_contact(&device("alice.epix", 1), &device("bob.epix", 1), 1);
    let mut b = opened.session;
    deliver(&mut b, &mut a, 2); // B has sampled and sent its first offer.
    let mut copied = from_bytes(&b).unwrap().triple.clone();

    // A passive observer copies all of B at this point. Give the observer
    // B's correct *live* classical ratchet on each step too, as a stand-in
    // for breaking every subsequent X25519 exchange. Let it follow the
    // transcript through one exposed KEM and into the next one.
    for turn in 1..=8 {
        let mut fork = from_bytes(&b).unwrap();
        fork.triple = copied;
        let state = if turn % 2 == 1 {
            let sent = deliver(&mut a, &mut b, turn);
            let n = find_n(&fork.triple.tags(), &sent.tag).unwrap();
            open(&to_bytes(&fork), n, &sent.tag, &sent.slot)
                .unwrap()
                .session_after
        } else {
            let sent = deliver(&mut b, &mut a, turn);
            // This trial state stays in the test. No fork is ever published.
            let trial = seal(&to_bytes(&fork), &payload(turn)).unwrap();
            assert_eq!(sent.tag, trial.tag);
            if turn <= 4 {
                assert_eq!(sent.slot, trial.slot);
            }
            trial.session_after
        };
        copied = from_bytes(&state).unwrap().triple.clone();
    }

    // A now sends in the second fresh epoch. The stolen routing material
    // no longer finds the message. Even providing the real header and the
    // *exact* classical message key does not restore payload access.
    let sent = seal(&a, &payload(99)).unwrap();
    let mut live = from_bytes(&b).unwrap();
    let n = find_n(&live.triple.tags(), &sent.tag).unwrap();
    assert_eq!(n, 0);
    assert!(find_n(&copied.tags(), &sent.tag).is_none());
    let hk = live.triple.header_key(n, &sent.tag).unwrap();
    let (sealed_header, body) = sent.slot.split_at(EST_HDR_BLOCK);
    let header = aead_open(&hk, &est_nonce(&sent.tag), &sent.tag, sealed_header).unwrap();
    let ec = ratchet_decrypt_key(
        &mut live,
        arr32(&header),
        u32::from_le_bytes(header[32..36].try_into().unwrap()),
        u32::from_le_bytes(header[36..40].try_into().unwrap()),
    )
    .unwrap();
    let ad = [&sent.tag[..], sealed_header].concat();
    let can_open = |pq: &[u8; 32]| {
        let (key, nonce) = mk_keynonce(&triple::hybrid(&ec, pq));
        aead_open(&key, &nonce, &ad, body).is_some()
    };
    let predicted = copied
        .tags()
        .into_iter()
        .find(|(index, _)| *index == n)
        .unwrap()
        .1;
    let guess = copied.receive(n, &predicted, &header[40..]).unwrap();
    let real = live.triple.receive(n, &sent.tag, &header[40..]).unwrap();
    assert!(!can_open(&guess.mk));
    assert!(can_open(&real.mk));
    // The peer can still open it, reply, and keep rotating.
    for i in 0..6 {
        deliver(&mut a, &mut b, 99 + i);
        deliver(&mut b, &mut a, 119 + i);
    }
    let (wire, tx, rx) = from_bytes(&b).unwrap().triple.epochs();
    assert!(wire >= 5 && tx >= 3 && rx >= 3);
}

#[test]
fn delayed_packets_cross_one_epoch_then_expire_in_both_ratchets() {
    let (mut a, _, _, opened) = first_contact(&device("alice.epix", 1), &device("bob.epix", 1), 1);
    let mut b = opened.session;
    // Lose two offers. Their retransmission in a subsequent message suffices.
    let delayed = seal(&b, &payload(4)).unwrap();
    let lost = seal(&delayed.session_after, &payload(5)).unwrap();
    b = lost.session_after.clone();
    for i in 0..3 {
        deliver(&mut b, &mut a, 10 + i);
        deliver(&mut a, &mut b, 20 + i);
    }
    let state = from_bytes(&a).unwrap();
    assert_eq!(state.triple.epochs().2, 1);
    let n = find_n(&state.triple.tags(), &delayed.tag).unwrap();
    let late = open(&a, n, &delayed.tag, &delayed.slot).unwrap();
    assert_eq!(late.payload, payload(4));
    assert_eq!(late.pending, 1);
    a = late.session_after;
    assert!(open(&a, n, &delayed.tag, &delayed.slot).is_none());
    for i in 0..3 {
        deliver(&mut b, &mut a, 30 + i);
        deliver(&mut a, &mut b, 40 + i);
    }
    let state = from_bytes(&a).unwrap();
    assert!(state.triple.epochs().2 >= 2);
    assert_eq!(state.triple.pending(), 0);
    assert!(state.skipped_mk.is_empty());
    assert!(find_n(&state.triple.tags(), &lost.tag).is_none());
    assert!(open(&a, 1, &lost.tag, &lost.slot).is_none());
}

#[test]
fn a_full_gap_across_both_ratchets_recovers_when_one_record_arrives() {
    let (mut a, _, _, opened) = first_contact(&device("alice.epix", 1), &device("bob.epix", 1), 1);
    let mut b = opened.session;
    deliver(&mut b, &mut a, 2); // header
    deliver(&mut a, &mut b, 3); // Ct1
    deliver(&mut b, &mut a, 4); // public key vector

    // Withhold a full receive window plus one record in the old epoch.
    let mut withheld = Vec::new();
    for i in 0..=MAX_SKIP {
        let sent = seal(&b, &payload(i as u8)).unwrap();
        b = sent.session_after.clone();
        withheld.push(sent);
    }
    deliver(&mut a, &mut b, 5); // Ct2
    let mut ack = seal(&b, &payload(6)).unwrap(); // new DH key and PQ epoch
    let before = from_bytes(&a).unwrap();
    let tags = before.triple.tags();
    assert!(find_n(&tags, &withheld[MAX_SKIP as usize].tag).is_none());
    let n = find_n(&tags, &ack.tag).unwrap();
    assert_eq!(n, 0);
    assert!(open(&a, n, &ack.tag, &ack.slot).is_none());

    // One old record brings the previous count within the skip limit.
    let first = &withheld[0];
    let i = find_n(&tags, &first.tag).unwrap();
    let early = open(&a, i, &first.tag, &first.slot).unwrap();
    let mut got = open(&early.session_after, n, &ack.tag, &ack.slot).unwrap();
    assert_eq!(got.payload, payload(6));
    assert_eq!(got.pending, MAX_SKIP);
    let after = from_bytes(&got.session_after).unwrap();
    assert_ne!(before.dhr_pub, after.dhr_pub);
    assert_eq!(after.triple.epochs().2, 1);
    assert_eq!(after.skipped_mk.len(), MAX_SKIP as usize);

    // Each late record consumes exactly the matching pair of skipped keys.
    for (index, late) in withheld.iter().enumerate().skip(1).rev() {
        let i = find_n(&got.next_recv_tags, &late.tag).unwrap();
        got = open(&got.session_after, i, &late.tag, &late.slot).unwrap();
        assert_eq!(got.payload, payload(index as u8));
        assert_eq!(got.pending as usize, index - 1);
        assert!(find_n(&got.next_recv_tags, &late.tag).is_none());
    }
    assert!(from_bytes(&got.session_after)
        .unwrap()
        .skipped_mk
        .is_empty());
    deliver(&mut got.session_after, &mut ack.session_after, 7);
}

#[test]
fn a_holder_of_the_header_key_cannot_replace_the_braid_frame() {
    let (a, begun, _, opened) = first_contact(&device("alice.epix", 1), &device("bob.epix", 1), 1);
    let sent = seal(&opened.session, &payload(8)).unwrap();
    let n = find_n(&begun.recv_tags, &sent.tag).unwrap();
    let hk = from_bytes(&a)
        .unwrap()
        .triple
        .header_key(n, &sent.tag)
        .unwrap();
    let nonce = est_nonce(&sent.tag);
    let mut slot = sent.slot.clone();
    let mut header = aead_open(&hk, &nonce, &sent.tag, &slot[..EST_HDR_BLOCK]).unwrap();
    // Change an otherwise unused previous-epoch length. Braid itself
    // would have no reason to reject this correctly re-sealed header.
    header[56] ^= 1;
    slot[..EST_HDR_BLOCK].copy_from_slice(&aead_seal(&hk, &nonce, &sent.tag, &header));
    assert!(open(&a, n, &sent.tag, &slot).is_none());
    assert!(open(&a, n, &sent.tag, &sent.slot).is_some());
}

#[test]
fn there_is_no_legacy_session_or_wrapping_counter_fallback() {
    let (a, _, _, _) = first_contact(&device("alice.epix", 1), &device("bob.epix", 1), 1);
    let mut blob: serde_json::Value = serde_json::from_slice(&a).unwrap();
    blob.as_object_mut().unwrap().remove("triple");
    assert!(seal(&serde_json::to_vec(&blob).unwrap(), &payload(1)).is_none());
    let mut s = from_bytes(&a).unwrap();
    s.ns = u32::MAX;
    assert!(seal(&to_bytes(&s), &payload(2)).is_none());
    let mut blob: serde_json::Value = serde_json::from_slice(&a).unwrap();
    blob["triple"]["tx"]["n"] = serde_json::json!(u32::MAX);
    assert!(seal(&serde_json::to_vec(&blob).unwrap(), &payload(3)).is_none());
}
