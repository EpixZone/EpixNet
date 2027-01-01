use super::*;

#[tokio::test]
async fn migrating_a_legacy_sale_preserves_its_cursor_and_prior_grants() {
    let sale = crate::state::purchases::tests::sale();
    let site = sale.subject["source"].as_str().unwrap();
    let recipient = "ac".repeat(32);
    let data = serde_json::to_vec(
        &json!({"first":{"offer":sale,"next":1,"deliveries":{recipient.clone():"paid"}}}),
    )
    .unwrap();
    let app = AppState::new("old sale");
    let mut ledger = Ledger {
        pages: import(&data, site).unwrap(),
        ..Ledger::default()
    };
    let mut old = ledger.listing(&app, site, "first").await.unwrap().unwrap();
    assert_eq!(old.next, 1);
    assert_eq!(old.offer.id, sale.id);
    assert!(old.deliveries.is_empty());
    assert!(import(&data, "another-xite").is_err());
    let next = "ad".repeat(32);
    old.deliveries.insert(next.clone(), "second".into());
    old.next = 2;
    ledger.record(&app, site, old).await.unwrap();
    assert_eq!(
        ledger
            .delivery(&app, site, &sale.id, &recipient)
            .await
            .unwrap(),
        Some(json!("paid"))
    );
    assert_eq!(
        ledger.delivery(&app, site, &sale.id, &next).await.unwrap(),
        Some(json!("second"))
    );
    assert_eq!(
        ledger
            .listing(&app, site, "first")
            .await
            .unwrap()
            .unwrap()
            .next,
        2
    );
    assert!(!directory(&ledger.pages).to_string().contains("paid"));
}
