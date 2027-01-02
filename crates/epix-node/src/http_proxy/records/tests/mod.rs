use super::*;
use serde_json::json;

const XITE: &str = "epix1talk58lw26c0cyrtuu8axptne2p6zf33s7xxwu";

fn answer(label: &str, records: &[(u32, &str)]) -> Answer {
    let dns = records
        .iter()
        .map(|(kind, value)| {
            json!({
                "record_type": kind, "value": value
            })
        })
        .collect::<Vec<_>>();
    let domain = serde_json::from_value(json!({
        "name": label, "tld": "epix", "owner": "", "content_root": "",
        "identities": [], "dns_records": dns,
    }))
    .unwrap();
    Answer {
        domain,
        checkpoint: (1, "same checkpoint".into()),
    }
}

#[tokio::test]
async fn only_single_epix_labels_can_reach_the_registry() {
    for host in [
        "x.epix",
        "epix1shop.epix",
        "a-9.epix",
        &format!("{}.epix", "x".repeat(63)),
    ] {
        assert!(valid_host(host), "{host}");
    }
    for host in [
        "",
        ".epix",
        "a.b.epix",
        "content.epix",
        "-a.epix",
        "x-.epix",
        "a_.epix",
        "a.epix.",
        "A.epix",
        "a.epix:80",
        "a.org",
        XITE,
        &format!("{}.epix", "a".repeat(64)),
        &format!("{XITE}q.epix"),
    ] {
        assert!(!valid_host(host), "{host}");
        assert!(follow(host, async |_| panic!("unexpected registry lookup"))
            .await
            .is_err());
    }
    let alias = format!("{XITE}.epix");
    assert!(valid_host(&alias));
    assert_eq!(resolve(&alias).await, Ok(Target::Xite));
    assert_eq!(resolve(XITE).await, Ok(Target::Xite));
}

#[test]
fn a_xite_never_falls_through_to_an_ip_or_alias() {
    for value in [XITE, "invalid", ""] {
        let mixed = answer(
            "mixed",
            &[
                (1, "192.0.2.1"),
                (28, "2001:db8::1"),
                (5, "site.example.org"),
                (65280, value),
            ],
        );
        assert_eq!(select(&mixed.domain), Ok(Target::Xite));
    }
}

#[test]
fn explicit_addresses_take_precedence_and_must_match_their_record_type() {
    let both = answer(
        "dual",
        &[
            (28, "2001:db8::1"),
            (15, "10 mail.example.org"),
            (5, "other.epix"),
            (1, "192.0.2.1"),
        ],
    );
    assert_eq!(
        select(&both.domain),
        Ok(Target::Addresses(vec![
            "192.0.2.1".parse().unwrap(),
            "2001:db8::1".parse().unwrap()
        ]))
    );
    for record in [
        (1, "::1"),
        (28, "192.0.2.1"),
        (1, "1.2.3"),
        (28, "host.example.org"),
    ] {
        assert!(select(&answer("bad", &[record, (5, "other.epix")]).domain).is_err());
    }
    assert!(select(&answer("mail", &[(15, "10 mail.example.org")]).domain).is_err());
}

#[test]
fn cname_requires_a_public_dns_name_or_valid_epix_host() {
    for value in [
        "example",
        "foo..org",
        "https://example.org",
        "a.org:8080",
        "a.org/path",
        "a.org..",
        "a.org\r\n",
        "127.0.0.1",
        "127.0x1",
        "::1",
        "a.onion.",
        "a.I2P",
        "a.local",
        "a.localhost",
        "a.internal",
        "a.home.arpa",
        "content.epix",
        "a.b.epix",
        &format!("{XITE}x.epix"),
        &format!("{}.com", "a".repeat(64)),
        &format!("{}com", "x.".repeat(126)),
    ] {
        assert!(
            select(&answer("bad", &[(5, value)]).domain).is_err(),
            "{value:?}"
        );
    }
}

#[tokio::test]
async fn alias_chain_preserves_the_original_origin_and_leaves_dns_to_transport() {
    let result = follow("first.epix", async |name| match name {
        "first" => Ok(answer(name, &[(5, "Second.Epix.")])),
        "second" => Ok(answer(name, &[(5, "Web.Example.Org.")])),
        _ => panic!("unexpected registry lookup"),
    })
    .await;
    assert_eq!(result, Ok(Target::Host("web.example.org".into())));

    let result = follow("first.epix", async |name| match name {
        "first" => Ok(answer(name, &[(5, "second.epix")])),
        "second" => Ok(answer(name, &[(28, "2001:db8::1")])),
        _ => panic!("unexpected registry lookup"),
    })
    .await;
    assert_eq!(
        result,
        Ok(Target::Addresses(vec!["2001:db8::1".parse().unwrap()]))
    );
}

#[tokio::test]
async fn aliases_cannot_switch_to_a_xite_or_combine_checkpoints() {
    for next in ["second.epix", &format!("{XITE}.epix")] {
        let result = follow("first.epix", async |name| match name {
            "first" => Ok(answer(name, &[(5, next)])),
            "second" => Ok(answer(name, &[(65280, XITE)])),
            _ => panic!("unexpected registry lookup"),
        })
        .await;
        assert_eq!(result, Err("CNAME points to a xite"));
    }
    let result = follow("first.epix", async |name| {
        if name == "first" {
            return Ok(answer(name, &[(5, "second.epix")]));
        }
        let mut changed = answer(name, &[(1, "192.0.2.1")]);
        changed.checkpoint.0 += 1;
        Ok(changed)
    })
    .await;
    assert_eq!(result, Err(UNVERIFIED));
    assert_eq!(
        follow("first.epix", async |_| Err(UNVERIFIED)).await,
        Err(UNVERIFIED)
    );
}

#[tokio::test]
async fn alias_loops_and_long_chains_are_bounded() {
    let cycle = follow("first.epix", async |name| {
        let next = if name == "first" {
            "second.epix"
        } else {
            "FIRST.epix."
        };
        Ok(answer(name, &[(5, next)]))
    })
    .await;
    assert_eq!(cycle, Err("CNAME loop"));

    let long = follow("0.epix", async |name| {
        let index = name.parse::<usize>().unwrap();
        assert!(index <= MAX_CNAME_HOPS);
        Ok(answer(name, &[(5, &format!("{}.epix", index + 1))]))
    })
    .await;
    assert_eq!(long, Err("Too many CNAMEs"));
}
