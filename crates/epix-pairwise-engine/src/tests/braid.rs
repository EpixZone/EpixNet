use super::*;

fn pair() -> (Braid, Braid) {
    let secret = Secret::sample().unwrap();
    (Braid::new(&secret.0, true), Braid::new(&secret.0, false))
}

fn padded(frame: &Frame) -> Vec<u8> {
    assert!(frame.data.len() <= WIDTH);
    let mut bytes = frame.data.clone();
    bytes.resize(WIDTH, 0);
    bytes
}

fn deliver(receiver: &mut Braid, frame: &Frame) -> Option<Output> {
    receiver
        .receive(frame.epoch, frame.kind, &padded(frame))
        .unwrap()
}

fn restart(state: &mut Braid) {
    *state = serde_json::from_slice(&serde_json::to_vec(state).unwrap()).unwrap();
}

fn rejected(receiver: &mut Braid, epoch: u64, kind: u8, data: &[u8]) {
    let before = serde_json::to_vec(receiver).unwrap();
    assert_eq!(receiver.receive(epoch, kind, data), None);
    assert_eq!(serde_json::to_vec(receiver).unwrap(), before);
}

fn changed(receiver: &mut Braid, frame: &Frame, offset: usize) {
    let mut data = padded(frame);
    data[offset] ^= 1;
    rejected(receiver, frame.epoch, frame.kind, &data);
}

#[test]
fn kdf_and_authenticator_known_answers() {
    // Independently generated with HMAC-SHA256 and the RFC 5869 expansion
    // loop in Python. Pin the parameter strings, epoch encoding and labels.
    let initial = std::array::from_fn(|i| i as u8);
    let auth = Auth::derive(None, &initial, 1);
    assert_eq!(
        hex::encode(auth.root.0),
        "d6be36214364a3ff4436b1cb00c27c660e6baa1705073a75744238b9d5781ea1"
    );
    assert_eq!(
        hex::encode(auth.mac.0),
        "fd8d62e6cf42050bb3c44a14b009a899e7b13b4b5a88d1b69bca71f6996a2066"
    );
    let header: Vec<u8> = (0..64).collect();
    let tag = auth.tag(HEADER_AUTH, 1, &[&header]).finalize().into_bytes();
    assert_eq!(
        hex::encode(tag),
        "1ed024954f196031125f06dfbe7d01a47a102d4397a6c53ad48d3560c6cf1f47"
    );
    let epoch = 0x0102_0304_0506_0708;
    let ss = std::array::from_fn(|i| 31 - i as u8);
    let (updated, output) = auth.advance(&ss, epoch);
    assert_eq!(
        hex::encode(output.0),
        "7b356078236c67e2216d1f917a452b554942846054df3796a0d8e593819fe785"
    );
    assert_eq!(
        hex::encode(updated.root.0),
        "5e4cde3a9403bcebca72c3bc68a28e5d740aaf463e30169f338f95532a84fcba"
    );
    let tag = updated
        .tag(CIPHERTEXT_AUTH, epoch, &[&[1; 1408], &[2; 160]])
        .finalize()
        .into_bytes();
    assert_eq!(
        hex::encode(tag),
        "5d9650ab2c044fefd212e4f613821abd4cc55e27ce8557fc72dfc3c6c2c746c5"
    );
}

#[test]
fn a_complete_braid_uses_the_fips_203_key_and_ciphertext() {
    let (mut alice, mut bob) = pair();
    let header = alice.send().unwrap();
    assert_eq!((header.kind, header.data.len()), (1, 96));
    assert!(header.output.is_none());
    let Step::Offering { seed } = &alice.step else {
        panic!()
    };
    let mut d_z = [0; 64];
    d_z[..32].copy_from_slice(&seed[0].0);
    d_z[32..].copy_from_slice(&seed[1].0);
    let pk = crate::pq::PqSecret::from_seed(&d_z).public();
    assert_eq!(&pk[1536..], &header.data[..32]);
    assert_eq!(deliver(&mut bob, &header), None);
    let ct1 = bob.send().unwrap();
    assert_eq!((ct1.kind, ct1.data.len()), (5, 1408));
    let Step::First { coins, .. } = &bob.step else {
        panic!()
    };
    let (ct, ss) = crate::pq::encaps(&pk, &coins.0).unwrap();
    assert_eq!(&ct[..1408], &ct1.data);
    let (_, key) = alice.auth.advance(&ss, 1);
    assert_eq!(ct1.output, Some((1, key.0)));
    assert_eq!(deliver(&mut alice, &ct1), None);
    let ek = alice.send().unwrap();
    assert_eq!((ek.kind, ek.data.len()), (3, 1536));
    assert_eq!(ek.data, &pk[..1536]);
    assert_eq!(deliver(&mut bob, &ek), None);
    let ct2 = bob.send().unwrap();
    assert_eq!((ct2.kind, ct2.data.len()), (6, 192));
    assert_eq!(&ct[1408..], &ct2.data[..160]);
    assert_eq!(deliver(&mut alice, &ct2), ct1.output);
    assert_eq!((alice.epoch(), bob.epoch()), (2, 1));
    let ack = alice.send().unwrap();
    assert_eq!((ack.kind, ack.epoch, ack.data.len()), (0, 2, 0));
    assert_eq!(deliver(&mut bob, &ack), None);
    assert_eq!(bob.epoch(), 2);
    assert_eq!(bob.send().unwrap().kind, HEADER);
}

fn lose_and_retry(sender: &mut Braid, kind: u8, epoch: u64) -> Frame {
    let first = sender.send().unwrap();
    assert_eq!((first.epoch, first.kind), (epoch, kind));
    assert_eq!(first.output.is_some(), kind == CT1);
    restart(sender);
    let mut retry = sender.send().unwrap();
    assert_eq!((retry.epoch, retry.kind), (epoch, kind));
    assert_eq!(retry.data, first.data);
    assert_eq!(retry.output, None);
    retry.output = first.output;
    retry
}

#[test]
fn drops_delays_restarts_and_crossed_messages_do_not_repeat_outputs() {
    let (mut a, mut b) = pair();
    let mut previous_key = None;
    for epoch in 1..=12 {
        let empty = b.send().unwrap();
        assert_eq!((empty.kind, empty.epoch), (EMPTY, epoch));
        let header = lose_and_retry(&mut a, HEADER, epoch);
        assert_eq!(deliver(&mut b, &header), None);
        restart(&mut b);
        assert_eq!(deliver(&mut b, &header), None);
        let ct1 = lose_and_retry(&mut b, CT1, epoch);
        assert_eq!(deliver(&mut a, &ct1), None);
        restart(&mut a);
        assert_eq!(deliver(&mut a, &empty), None);
        assert_eq!(deliver(&mut a, &ct1), None);
        let ek = lose_and_retry(&mut a, EK_CT1_ACK, epoch);
        assert_eq!(deliver(&mut b, &ek), None);
        restart(&mut b);
        assert_eq!(deliver(&mut b, &header), None);
        assert_eq!(deliver(&mut b, &ek), None);
        let ct2 = lose_and_retry(&mut b, CT2, epoch);
        assert_eq!(deliver(&mut a, &ct1), None);
        let key = deliver(&mut a, &ct2).unwrap();
        assert_eq!(ct1.output, Some(key));
        assert_eq!(key.0, epoch);
        assert_ne!(previous_key, Some(key.1));
        previous_key = Some(key.1);
        restart(&mut a);
        let ack = lose_and_retry(&mut a, EMPTY, epoch + 1);
        assert_eq!(deliver(&mut b, &ack), None);
        assert_eq!(deliver(&mut b, &ack), None);
        for f in [&ct1, &ct2, &empty] {
            assert_eq!(deliver(&mut a, f), None);
        }
        for f in [&header, &ek] {
            assert_eq!(deliver(&mut b, f), None);
        }
        assert_eq!((a.epoch(), b.epoch()), (epoch + 1, epoch + 1));
        std::mem::swap(&mut a, &mut b);
    }
}

#[test]
fn conflicting_frames_and_failed_authentication_leave_the_exchange_unchanged() {
    let (mut a, mut b) = pair();
    let header = a.send().unwrap();
    changed(&mut b, &header, 0);
    changed(&mut b, &header, 63);
    changed(&mut b, &header, 95);
    let (_, mut other) = pair();
    rejected(&mut other, 1, HEADER, &padded(&header));
    deliver(&mut b, &header);
    changed(&mut b, &header, 3);
    let ct1 = b.send().unwrap();
    changed(&mut b, &header, 95);
    deliver(&mut a, &ct1);
    changed(&mut a, &ct1, 0);
    rejected(&mut a, 1, CT2, &[0; WIDTH]);
    let ek = a.send().unwrap();
    changed(&mut b, &ek, 0);
    changed(&mut b, &ek, 1535);
    deliver(&mut b, &ek);
    changed(&mut b, &ek, 990);
    rejected(&mut b, 2, EMPTY, &[0; WIDTH]);
    let ct2 = b.send().unwrap();
    rejected(&mut b, 2, CT1, &[0; WIDTH]);
    rejected(&mut b, 3, EMPTY, &[0; WIDTH]);
    changed(&mut a, &ct2, 0);
    changed(&mut a, &ct2, 159);
    changed(&mut a, &ct2, 160);
    changed(&mut a, &ct2, 191);
    assert_eq!(deliver(&mut a, &ct2), ct1.output);
}

#[test]
fn corrupted_first_ciphertext_is_detected_when_the_last_piece_arrives() {
    let (mut a, mut b) = pair();
    deliver(&mut b, &a.send().unwrap());
    let mut ct1 = b.send().unwrap();
    ct1.data[0] ^= 1;
    assert_eq!(deliver(&mut a, &ct1), None);
    deliver(&mut b, &a.send().unwrap());
    let last = b.send().unwrap();
    rejected(&mut a, 1, CT2, &padded(&last));
}

#[test]
fn a_matching_hash_does_not_make_out_of_range_coefficients_valid() {
    let (a, mut b) = pair();
    let mut hdr: Vec<u8> = (0..32).collect();
    // SHA3-256 of the 1536-byte all-ff vector followed by rho = 00..1f.
    hdr.extend(
        hex::decode("ff972987a3193973b6c74208ac0fda4fb72469c65b733a2b30d207be2d21134c").unwrap(),
    );
    let tag = a.auth.tag(HEADER_AUTH, 1, &[&hdr]).finalize().into_bytes();
    hdr.extend_from_slice(&tag);
    hdr.resize(WIDTH, 0);
    assert_eq!(b.receive(1, HEADER, &hdr), Some(None));
    b.send().unwrap();
    let mut noncanonical = [0; WIDTH];
    noncanonical[..EK_LEN].fill(255);
    rejected(&mut b, 1, EK_CT1_ACK, &noncanonical);
}

#[test]
fn reject_noncanonical_lengths_padding_epochs_and_unreachable_kinds() {
    let (mut a, mut b) = pair();
    let hdr = a.send().unwrap();
    let mut data = padded(&hdr);
    rejected(&mut b, 0, HEADER, &data);
    rejected(&mut b, 2, HEADER, &data);
    rejected(&mut b, u64::MAX, HEADER, &data);
    rejected(&mut b, 1, HEADER, &data[..WIDTH - 1]);
    data.push(0);
    rejected(&mut b, 1, HEADER, &data);
    for kind in [2, 4, 7, 255] {
        assert!(unpad(kind, &[0; WIDTH]).is_none());
    }
    for (kind, mask) in [(0, 0), (1, 96), (3, 1536), (5, 1408), (6, 192)] {
        let mut data = [0; WIDTH];
        assert_eq!(unpad(kind, &data).unwrap().len(), mask);
        data[mask] = 1;
        assert!(unpad(kind, &data).is_none());
    }
    a.epoch = u64::MAX;
    assert!(a.send().is_none());
    rejected(&mut a, u64::MAX, CT1, &[0; WIDTH]);
}

#[test]
fn restored_peers_resample_after_a_shared_snapshot_and_their_forks_do_not_mix() {
    // Immediately before both parties draw new coins, duplicate *all* local
    // state. Two honest conversations after that point must diverge. This is
    // a regression check on sampling and key erasure, not a PCS proof.
    let (mut left_a, mut left_b) = pair();
    let (mut right_a, mut right_b) = (left_a.clone(), left_b.clone());
    fn round(a: &mut Braid, b: &mut Braid) -> Output {
        deliver(b, &a.send().unwrap());
        let first = b.send().unwrap();
        deliver(a, &first);
        deliver(b, &a.send().unwrap());
        let result = deliver(a, &b.send().unwrap()).unwrap();
        assert_eq!(Some(result), first.output);
        deliver(b, &a.send().unwrap());
        result
    }
    let l = round(&mut left_a, &mut left_b);
    let r = round(&mut right_a, &mut right_b);
    assert_eq!(l.0, r.0);
    assert_ne!(l.1, r.1);
    assert_ne!(left_a.auth.root.0, right_a.auth.root.0);
    assert!(matches!(left_b.step, Step::Ready));
    let hdr = right_b.send().unwrap();
    rejected(&mut left_a, 2, HEADER, &padded(&hdr));
    assert_eq!(round(&mut left_b, &mut left_a).0, 2);
}

#[test]
fn mixed_bidirectional_bursts_with_a_backlog_of_late_packets() {
    let (a, b) = pair();
    let mut peers = [a, b];
    let mut outputs = [Vec::new(), Vec::new()];
    let mut backlog = Vec::new();
    // A deterministic schedule for reproducibility. Key generation still
    // uses OS randomness, independent of the packet schedule.
    let mut schedule = 23_u32;
    let mut draw = || {
        schedule ^= schedule << 13;
        schedule ^= schedule >> 17;
        schedule ^= schedule << 5;
        schedule as usize
    };
    for _ in 0..1000 {
        let sender = draw() % 2;
        let frame = peers[sender].send().unwrap();
        if let Some(output) = frame.output {
            assert_eq!(output.0 as usize, outputs[sender].len() + 1);
            outputs[sender].push(output.1);
        }
        if draw() % 4 != 0 {
            backlog.push((1 - sender, frame));
        }
        if !backlog.is_empty() && draw() % 5 != 0 {
            let index = draw() % backlog.len();
            let (to, frame) = &backlog[index];
            if let Some(output) = deliver(&mut peers[*to], frame) {
                assert_eq!(output.0 as usize, outputs[*to].len() + 1);
                outputs[*to].push(output.1);
            }
            if draw() % 3 != 0 {
                backlog.swap_remove(index);
            }
        }
        let agreed = outputs[0].len().min(outputs[1].len());
        assert_eq!(&outputs[0][..agreed], &outputs[1][..agreed]);
        if agreed >= 10 {
            return;
        }
    }
    panic!("exchange failed to recover under the fixed schedule");
}

#[test]
fn real_steps_match_every_delivery_in_the_bounded_model() {
    use super::model::{self, Local, Part, Stage, Wire, EPOCHS};
    use std::collections::HashMap;

    fn local(b: &Braid) -> Local {
        let phase = match &b.step {
            Step::Ready => Stage::Ready,
            Step::Offering { .. } => Stage::HeaderSent,
            Step::Vector { sent: false, .. } => Stage::HaveFirst,
            Step::Vector { sent: true, .. } => Stage::VectorSent,
            Step::Listening => Stage::Waiting,
            Step::Received { .. } => Stage::HaveHeader,
            Step::First { .. } => Stage::FirstSent,
            Step::Last { sent: false, .. } => Stage::HaveVector,
            Step::Last { sent: true, .. } => Stage::LastSent,
        };
        let point = Local(b.epoch().try_into().unwrap(), phase);
        let offerer = matches!(
            phase,
            Stage::Ready | Stage::HeaderSent | Stage::HaveFirst | Stage::VectorSent
        );
        let starts = (point.0 % 2 == 1) == offerer;
        assert_eq!(b.issued(starts), Some(u64::from(point.produced())));
        assert!(b.issued(!starts).is_none());
        point
    }

    fn wire(f: &Frame) -> Wire {
        let part = match f.kind {
            0 => Part::Empty,
            1 => Part::Header,
            3 => Part::Vector,
            5 => Part::First,
            6 => Part::Last,
            _ => panic!("invalid frame type"),
        };
        Wire(f.epoch.try_into().unwrap(), part)
    }

    // Record one honest trace. Fresh randomness is sampled once for each
    // epoch. All retries of each stage must have identical bytes, and all
    // local states in the model must have a representative in this trace.
    let (mut owner, mut listener) = pair();
    let mut states = HashMap::new();
    let mut frames = HashMap::new();
    let mut outputs = HashMap::new();
    let mut record = |sender: &mut Braid, peer: &mut Braid| {
        let before = local(sender);
        states.insert(before, sender.clone());
        let f = sender.send().unwrap();
        let tag = wire(&f);
        let after = local(sender);
        assert_eq!(before.send(), (tag, after));
        states.insert(after, sender.clone());
        if let Some(key) = f.output {
            assert_eq!(key.0, f.epoch);
            assert!(outputs.insert(key.0, key).is_none());
        }
        let retry = sender.send().unwrap();
        assert!(retry.output.is_none());
        assert_eq!(wire(&retry), tag);
        assert_eq!(retry.data, f.data);
        assert_eq!(local(sender), after);
        assert_eq!(before.produced() < after.produced(), f.output.is_some());
        states.insert(local(peer), peer.clone());
        if let Some(output) = deliver(peer, &f) {
            assert_eq!(outputs.get(&f.epoch), Some(&output));
        }
        states.insert(local(peer), peer.clone());
        frames.insert(tag, f);
    };
    for _ in 1..=EPOCHS {
        record(&mut listener, &mut owner);
        record(&mut owner, &mut listener);
        record(&mut listener, &mut owner);
        record(&mut owner, &mut listener);
        record(&mut listener, &mut owner);
        record(&mut owner, &mut listener);
        std::mem::swap(&mut owner, &mut listener);
    }

    let (_, edges) = model::explore();
    assert_eq!(outputs.len(), EPOCHS as usize);
    for (from, message, expected) in edges {
        let mut actual = states[&from].clone();
        let f = &frames[&message];
        let out = deliver(&mut actual, f);
        assert_eq!(local(&actual), expected, "{from:?} received {message:?}");
        let expected_output = (expected.produced() > from.produced()).then(|| outputs[&f.epoch]);
        assert_eq!(out, expected_output);
        // Phase equality alone would miss state corruption by late frames.
        assert!(
            serde_json::to_vec(&actual).unwrap() == serde_json::to_vec(&states[&expected]).unwrap(),
            "state diverged from {from:?} after {message:?}"
        );
    }
}
