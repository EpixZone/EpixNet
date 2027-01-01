use super::super::tests::sale;
use super::*;

#[test]
fn responds_only_to_pinned_terms_and_well_formed_abi() {
    let offer = sale();
    let mut reply = hex::decode(format!(
        "{}{}{:064x}{:064x}",
        address_word(&offer.seller),
        offer.terms().unwrap(),
        1,
        1
    ))
    .unwrap();
    let state = offer.snapshot(&reply).unwrap();
    assert_eq!(state.count, 1);
    assert!(state.closed);
    for offset in [12, 32, 76, 127, 159, 191] {
        reply[offset] ^= 1;
        assert!(offer.snapshot(&reply).is_err());
        reply[offset] ^= 1;
    }
    reply[223] = 2;
    assert!(offer.snapshot(&reply).is_err());
    assert!(offer.snapshot(&reply[..223]).is_err());
}

#[test]
fn requests_use_the_sales_abi_and_a_fresh_binding_for_each_revision() {
    let mut offer = sale();
    let create = offer.create_data().unwrap();
    assert_eq!(create.len(), 266);
    for (method, selector) in [
        ("create(bytes32,address,uint256,bool)", "a0104e7f"),
        ("buy(bytes32,bytes)", "9b6ec0db"),
        ("offer(bytes32)", "dec4b4b8"),
        ("order(bytes32,uint256)", "a67aa076"),
        ("purchased(bytes32,bytes32)", "ff139338"),
        ("close(bytes32)", "39c79e0c"),
    ] {
        assert_eq!(&hash(method.as_bytes())[..8], selector);
    }
    assert!(offer.buy_data(&[1; KEY_BYTES - 1]).is_err());
    let data = offer.buy_data(&[1; KEY_BYTES]).unwrap();
    assert_eq!(&data[10..74], &offer.id[2..]);
    assert_eq!(data.len(), 2634);
    offer.subject["revision"] = json!("ac".repeat(32));
    assert_ne!(offer.id, offer.identifier().unwrap());
    for bad in [
        "0",
        "-1",
        "01",
        "1.1",
        "1000000000000000000000000000000000000000",
    ] {
        offer.price = bad.to_string();
        assert!(offer.create_data().is_err());
    }
}

#[test]
fn refuses_non_local_plaintext_or_non_rpc_endpoints() {
    assert!(endpoint("http://127.0.0.1:18545").is_ok());
    assert!(endpoint("https://rpc.example.com").is_ok());
    assert!(endpoint("http://untrusted.example.com").is_err());
    assert!(endpoint("file:///tmp/socket").is_err());
    assert!(uint(&[0; 31]).is_err());
    assert!(uint(&[1; 32]).is_err());
    assert!(!bit(&[0; 32]).unwrap());
    let mut b = [0; 32];
    b[31] = 2;
    assert!(bit(&b).is_err());
}
