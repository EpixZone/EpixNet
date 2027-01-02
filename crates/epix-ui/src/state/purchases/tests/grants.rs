use super::*;

const SITE: &str = "epix18c9p9yndy6yrnjweq98t7yv7629xvauesc08vg9uykh7eye4adzssg3m5n";
pub(super) fn sale() -> Offer {
    let mut offer = Offer {
        id: String::new(),
        chain: "0x1670c".into(),
        contract: format!("0x{}", "11".repeat(20)),
        seller: format!("0x{}", "22".repeat(20)),
        subject: json!({"source":SITE,"scope":"video-v1","id":"first","revision":"ab".repeat(32)}),
        proof: json!({"kind":"xid","signature":"example"}),
        digest: "ef".repeat(32),
        price: "9000000000000000".into(),
        payout: format!("0x{}", "33".repeat(20)),
        single: true,
    };
    offer.id = offer.identifier().unwrap();
    offer
}

#[test]
fn paid_key_is_scoped_to_recipient_source_and_order() {
    let seed = [7; 32];
    let raw = key_bytes(&sealed::public_key(&seed)).unwrap();
    let key = [9; 32];
    let mut listing = Listing {
        offer: sale(),
        next: 0,
        deliveries: BTreeMap::new(),
    };
    listing.deliver(SITE, b"unsuitable", &key).unwrap();
    assert_eq!(listing.next, 1);
    assert!(listing.deliveries.is_empty());
    listing.deliver(SITE, &raw, &key).unwrap();
    assert_eq!(listing.next, 2);
    let bytes = STANDARD.decode(&listing.deliveries[&hash(&raw)]).unwrap();
    let context = listing.offer.context();
    let open = |s: &[u8; 32], site: &str, c: &str| {
        sealed::xid::Recipient::new(s).open(site, BOX_TARGET, c, &bytes)
    };
    assert_eq!(*open(&seed, SITE, &context).unwrap(), key);
    assert!(open(&[8; 32], SITE, &context).is_none());
    assert!(open(&seed, "elsewhere", &context).is_none());
    assert!(open(&seed, SITE, "other order").is_none());
}

#[test]
fn local_authorization_is_bound_to_owner_and_sale() {
    let offer = sale();
    let seed = [6; 32];
    let key = [12; 32];
    let packet = sealed::seal(&sealed::public_key(&seed), offer.id.as_bytes(), &key).unwrap();
    let mut approval = Permit {
        offer,
        wrapped: STANDARD.encode(packet),
    };
    assert_eq!(*approval.open(&seed).unwrap(), key);
    assert!(approval.open(&[0; 32]).is_err());
    approval.offer.id.push('0');
    assert!(approval.open(&seed).is_err());
}

#[test]
fn work_resumes_at_the_next_sale_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = XiteStorage::new(dir.path());
    for i in 1..=20 {
        store.write(&format!("0x{i:064x}.json"), b"{}").unwrap();
    }
    let first = work(&store).unwrap();
    assert_eq!(first.len(), 16);
    store.write("cursor", first[15].as_bytes()).unwrap();
    let next = work(&XiteStorage::new(dir.path())).unwrap();
    assert_eq!(next[0], format!("0x{:064x}.json", 17));
    assert_eq!(next[4], first[0]);
}

#[tokio::test]
async fn revoked_invocation_does_not_contact_rpc() {
    let app = AppState::new("revoked");
    assert_eq!(
        app.fulfill_purchases(SITE, &|| Err("revoked".into()), Instant::now())
            .await,
        Err("revoked".to_string())
    );
}

#[test]
fn pending_terms_can_only_be_retried_with_the_same_id() {
    let dir = tempfile::tempdir().unwrap();
    let store = XiteStorage::new(dir.path());
    reserve(&store, "item", "first", false).unwrap();
    reserve(&store, "item", "second", true).unwrap();
    reserve(&store, "item", "second", true).unwrap();
    assert!(reserve(&store, "item", "first", false).is_err());
    assert!(reserve(&store, "item", "first", true).is_err());
    reserve(&store, "other", "first", true).unwrap();
}

#[test]
fn slow_orders_leave_time_to_publish_partial_progress() {
    let now = Instant::now();
    assert!(has_time(now + Duration::from_secs(30)));
    assert!(!has_time(now + Duration::from_secs(6)));
    assert!(!has_time(now));
}
