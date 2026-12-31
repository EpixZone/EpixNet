//! A typed node effect. The guest cannot specify URLs, an identity, or a write
//! destination. Only the root-signed sources of its own xite are consulted.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use epix_ui::AppState;
use epix_xite::XiteStorage;
use reqwest::Url;
use serde::Deserialize;
use serde_json::Value;

const FEED_HOSTS: &[&str] = &[
    "newtrackon.com",
    "raw.githubusercontent.com",
    "ngosang.github.io",
    "cdn.jsdelivr.net",
    "cf.trackerslist.com",
];
const MAX_SOURCES: usize = 16;
const MAX_MIRRORS: usize = 4;
const MAX_BODY: usize = 256 * 1024;
const MAX_OUTPUT: usize = 64 * 1024;
const MAX_ROOT: u64 = 1 << 20;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RefreshError {
    Denied(String),
    Failed(String),
    EffectUnknown(String),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Source {
    Simple(String),
    WithMirrors {
        url: String,
        #[serde(default)]
        mirrors: Vec<String>,
    },
}

#[derive(Deserialize)]
struct Sources {
    sources: Vec<Source>,
}

fn feed_url(s: &str) -> Option<Url> {
    if s.len() > 2048 || !s.is_ascii() || s.bytes().any(|b| b <= b' ' || b == b'\\') {
        return None;
    }
    let url = Url::parse(s).ok()?;
    (url.as_str().len() <= 2048
        && url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.fragment().is_none()
        && url.query().is_none()
        && FEED_HOSTS.contains(&url.host_str()?))
    .then_some(url)
}

fn sources(bytes: &[u8]) -> Result<Vec<Vec<Url>>, String> {
    let config: Sources =
        serde_json::from_slice(bytes).map_err(|_| "Invalid signed sources.json")?;
    if config.sources.is_empty() || config.sources.len() > MAX_SOURCES {
        return Err("Expected 1 to 16 configured tracker feeds".into());
    }
    config
        .sources
        .into_iter()
        .map(|src| {
            let (url, mirrors) = match src {
                Source::Simple(url) => (url, Vec::new()),
                Source::WithMirrors { url, mirrors } => (url, mirrors),
            };
            if mirrors.len() > MAX_MIRRORS {
                return Err("A tracker source has more than four mirrors".into());
            }
            std::iter::once(url)
                .chain(mirrors)
                .map(|s| {
                    feed_url(&s)
                        .ok_or_else(|| "Tracker feed uses an unsupported HTTPS URL".to_owned())
                })
                .collect()
        })
        .collect()
}

/// Read the same signed bytes for the consent dialog and the eventual network effect.
async fn verified_sources(
    app: &AppState,
    xite: &str,
    content: &Value,
) -> Result<Vec<Vec<Url>>, String> {
    if !epix_content::signers::verifies_publisher(xite, content, app.content(xite).await.as_ref()) {
        return Err("Tracker sources require a verified root for this xite".into());
    }
    let raw = app
        .read_xite_file_bounded(xite, "sources.json", 32 * 1024)
        .await?;
    let entry = &content["files"]["sources.json"];
    if entry["size"].as_u64() != Some(raw.len() as u64)
        || entry["sha512"] != XiteStorage::hash_bytes(&raw)
    {
        return Err("sources.json does not match the signed root".into());
    }
    sources(&raw)
}

/// Serialize the canonical request URLs in their signed primary/fallback order.
pub(crate) async fn signed_feeds(
    app: &AppState,
    xite: &str,
    content: &Value,
) -> Result<Vec<crate::service::TrackerFeed>, String> {
    let groups = verified_sources(app, xite, content).await?;
    Ok(groups
        .into_iter()
        .map(|group| {
            let mut urls = group.into_iter().map(String::from);
            crate::service::TrackerFeed {
                // Every group created by sources() starts with its primary URL.
                url: urls.next().expect("tracker source has a primary URL"),
                mirrors: urls.collect(),
            }
        })
        .collect())
}

fn tracker_line(line: &str) -> bool {
    if line.len() > 2048
        || !line.is_ascii()
        || line.bytes().any(|b| b <= b' ' || b == b'\\')
        || !["udp://", "http://", "https://"]
            .iter()
            .any(|s| line.starts_with(s))
    {
        return false;
    }
    let Ok(url) = Url::parse(line) else {
        return false;
    };
    url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && url.port() != Some(0)
        && (url.scheme() != "udp" || url.port().is_some())
}

#[derive(Default)]
struct TrackerList {
    seen: HashSet<String>,
    data: String,
}

impl TrackerList {
    /// False means the candidate is not a list; try the next mirror even if a
    /// CDN served the error page with HTTP 200. Duplicates still count as a
    /// working source and leave the first-seen order intact.
    fn merge(&mut self, body: &str) -> Result<bool, String> {
        let mut valid = false;
        for line in body
            .lines()
            .map(str::trim)
            .filter(|line| tracker_line(line))
        {
            valid = true;
            if self.seen.insert(line.to_owned()) {
                if !self.data.is_empty() {
                    self.data.push('\n');
                }
                if self.data.len() + line.len() > MAX_OUTPUT {
                    return Err("Merged tracker list exceeds 64 KiB".into());
                }
                self.data.push_str(line);
            }
        }
        Ok(valid)
    }
}

async fn fetch(url: Url, deadline: Instant, #[cfg(test)] app: &AppState) -> Result<String, String> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or("Tracker refresh timed out")?;
    let mut client = epix_tls::http_client()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(remaining.min(Duration::from_secs(8)))
        .connect_timeout(Duration::from_secs(4));
    #[cfg(test)]
    if let Some(route) = app.capability::<TestFeedRoute>("evx-test-tracker-tls-route") {
        if url.host_str() != Some(route.host) || !route.endpoint.ip().is_loopback() {
            return Err("Feed outside local TLS fixture".into());
        }
        client = client
            .tls_built_in_root_certs(false)
            .add_root_certificate(route.ca.clone())
            .resolve(route.host, route.endpoint);
    }
    // The node's route snapshot fails closed if Tor-always has no usable
    // proxy yet. socks5h also keeps the feed hostname out of local DNS.
    if let Some(proxy) = epix_chain::node_https_proxy().map_err(|e| e.to_string())? {
        client = client.proxy(reqwest::Proxy::all(proxy).map_err(|e| e.to_string())?);
    }
    let mut response = client
        .build()
        .map_err(|e| e.to_string())?
        .get(url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|n| n > MAX_BODY as u64)
    {
        return Err("Tracker feed failed or exceeded 256 KiB".into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if chunk.len() > MAX_BODY - body.len() {
            return Err("Tracker feed exceeded 256 KiB".into());
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| "Tracker list was not UTF-8".into())
}

/// Give each configured source a share of the remaining time. A dead primary
/// must leave room for its mirrors, later sources, and the final signature.
async fn collect_feeds<F, Fut>(
    groups: Vec<Vec<Url>>,
    approved_urls: &BTreeSet<String>,
    require_exact_scope: bool,
    deadline: Instant,
    mut get: F,
) -> Result<TrackerList, RefreshError>
where
    F: FnMut(Url, Instant) -> Fut,
    Fut: std::future::Future<Output = Result<Option<String>, RefreshError>>,
{
    // Check all destinations up front, even mirrors that a healthy primary might skip.
    let requested: BTreeSet<&str> = groups.iter().flatten().map(Url::as_str).collect();
    if (require_exact_scope && requested.len() != approved_urls.len())
        || requested.iter().any(|url| !approved_urls.contains(*url))
    {
        return Err(RefreshError::Denied(
            "Tracker feed URLs need approval".into(),
        ));
    }
    let mut list = TrackerList::default();
    let start = Instant::now();
    let available = deadline.saturating_duration_since(start);
    let feeds_end = deadline - (available / 5).min(Duration::from_secs(4));
    let count = groups.len();
    for (i, candidates) in groups.into_iter().enumerate() {
        let now = Instant::now();
        let group_end = now + feeds_end.saturating_duration_since(now) / (count - i) as u32;
        let candidates_count = candidates.len();
        for (j, url) in candidates.into_iter().enumerate() {
            let now = Instant::now();
            if now >= group_end {
                break;
            }
            let attempt_end =
                now + group_end.saturating_duration_since(now) / (candidates_count - j) as u32;
            if let Some(body) = get(url, attempt_end).await? {
                if list.merge(&body).map_err(RefreshError::Failed)? {
                    break;
                }
            }
        }
    }
    if list.data.is_empty() {
        return Err(RefreshError::Failed(
            "No configured source returned usable trackers".into(),
        ));
    }
    Ok(list)
}

#[cfg(test)]
pub(crate) struct TestFeedRoute {
    pub host: &'static str,
    pub endpoint: std::net::SocketAddr,
    pub ca: reqwest::Certificate,
}

#[cfg(test)]
pub(crate) fn set_test_feeds(app: &AppState, feeds: std::collections::BTreeMap<String, String>) {
    app.install_capability("evx-test-tracker-feeds", Arc::new(feeds));
}

/// Signed configuration and consent bound to a single tracker refresh.
pub(crate) struct RefreshScope<'a> {
    pub xite: &'a str,
    pub auth_address: &'a str,
    pub declaration_digest: &'a str,
    pub approved_urls: &'a BTreeSet<String>,
    pub require_exact_scope: bool,
}

pub(crate) async fn refresh(
    app: &Arc<AppState>,
    scope: RefreshScope<'_>,
    deadline: Instant,
    authorized: impl Fn() -> Result<(), String> + Send + Sync,
) -> Result<String, RefreshError> {
    use RefreshError::{Denied, EffectUnknown, Failed};
    let RefreshScope {
        xite,
        auth_address,
        declaration_digest,
        approved_urls,
        require_exact_scope,
    } = scope;
    let check = || {
        authorized()?;
        if app.offline_by_policy() || Instant::now() >= deadline {
            return Err("Tracker refresh is offline or exceeded its time limit".into());
        }
        Ok(())
    };
    check().map_err(Denied)?;
    let root = app
        .read_xite_file_bounded(xite, "content.json", MAX_ROOT)
        .await
        .map_err(Failed)?;
    if evx_declaration::declaration_digest_bytes(&root)
        .map_err(|e| Failed(e.to_string()))?
        .as_deref()
        != Some(declaration_digest)
    {
        return Err(Denied("Tracker declaration changed".into()));
    }
    let content: Value =
        serde_json::from_slice(&root).map_err(|_| Failed("Invalid xite root".into()))?;
    let groups = verified_sources(app, xite, &content)
        .await
        .map_err(Denied)?;
    let root_ref = &root;
    let check_ref = &check;
    let list = collect_feeds(
        groups,
        approved_urls,
        require_exact_scope,
        deadline,
        |url, attempt_end| async move {
            if app.user_auth_address(xite).await.as_deref() != Ok(auth_address) {
                return Err(Denied(
                    "Select the identity that granted the tracker refresh".into(),
                ));
            }
            if app
                .read_xite_file_bounded(xite, "content.json", root_ref.len() as u64)
                .await
                .as_ref()
                != Ok(root_ref)
            {
                return Err(Denied(
                    "Tracker configuration changed during refresh".into(),
                ));
            }
            check_ref().map_err(Denied)?;
            if !approved_urls.contains(url.as_str()) {
                return Err(Denied("Tracker feed URL needs approval".into()));
            }
            #[cfg(test)]
            if let Some(feeds) = app
                .capability::<std::collections::BTreeMap<String, String>>("evx-test-tracker-feeds")
            {
                return Ok(feeds.get(url.as_str()).cloned());
            }
            Ok(fetch(
                url,
                attempt_end,
                #[cfg(test)]
                app,
            )
            .await
            .ok())
        },
    )
    .await?;
    let receipt = app
        .commit_tracker_contribution(xite, auth_address, &root, list.data.as_bytes(), &check)
        .await
        .map_err(|error| {
            if error.contains("rollback also failed") {
                EffectUnknown(error)
            } else {
                Failed(error)
            }
        })?;
    // Publication uses an immutable snapshot of the locally committed child.
    // An unreachable peer is normal and must not pause future daily runs.
    let pending =
        |reason: &str| format!("Signed {} trackers locally. {}.", list.seen.len(), reason);
    if let Err(reason) = check() {
        return Ok(pending(&reason));
    }
    Ok(
        match tokio::time::timeout_at(
            deadline.into(),
            app.publish_tracker_contribution(receipt, &check),
        )
        .await
        {
            Ok(Ok(0)) => pending("No peer acknowledged the update yet"),
            Ok(Ok(count)) => format!(
                "Signed {} trackers locally and published to {count} peer(s).",
                list.seen.len()
            ),
            Ok(Err(reason)) => pending(&reason),
            Err(_) => pending("Timed out awaiting peer acknowledgment"),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_bounded_https_sources_and_mirrors() {
        let parsed = sources(br#"{"sources":["https://newtrackon.com/api/stable",{"url":"https://cf.trackerslist.com/best.txt","mirrors":["https://ngosang.github.io/trackerslist/trackers_best.txt"]}]}"#).unwrap();
        assert_eq!(parsed[1].len(), 2);
        for invalid in [
            "http://newtrackon.com/",
            "https://127.0.0.1/",
            "https://newtrackon.com.evil/",
            "https://fake@newtrackon.com/",
            "https://newtrackon.com/?secret",
            "https://newtrackon.com:1234/",
        ] {
            assert!(feed_url(invalid).is_none());
        }
        let expands_past_limit = format!("https://newtrackon.com/{}", "<".repeat(700));
        assert!(feed_url(&expands_past_limit).is_none());
    }

    #[tokio::test]
    async fn failing_feeds_try_mirrors_and_preserve_the_previous_list_if_all_fail() {
        let groups = sources(br#"{"sources":[{"url":"https://newtrackon.com/dead","mirrors":["https://newtrackon.com/mirror"]},"https://cf.trackerslist.com/next"]}"#).unwrap();
        let mut attempted = Vec::new();
        let approved: BTreeSet<String> = groups
            .iter()
            .flatten()
            .map(|url| url.as_str().to_owned())
            .collect();
        let candidates = groups.clone();
        let list = collect_feeds(
            groups,
            &approved,
            false,
            Instant::now() + Duration::from_secs(10),
            |url, _| {
                attempted.push(url.path().to_string());
                let body = match url.path() {
                    "/dead" => "<html>error</html>",
                    "/mirror" => "udp://first.example:80/announce",
                    _ => "udp://first.example:80/announce\nhttps://next.example/announce",
                };
                std::future::ready(Ok(Some(body.to_owned())))
            },
        )
        .await
        .unwrap();
        assert_eq!(attempted, ["/dead", "/mirror", "/next"]);
        assert_eq!(
            list.data,
            "udp://first.example:80/announce\nhttps://next.example/announce"
        );
        let failed = collect_feeds(
            candidates,
            &approved,
            false,
            Instant::now() + Duration::from_secs(10),
            |_, _| std::future::ready(Ok(None)),
        )
        .await;
        assert!(matches!(failed, Err(RefreshError::Failed(_))));
    }

    #[tokio::test]
    async fn a_new_fallback_blocks_the_whole_refresh_before_any_get() {
        let groups = sources(br#"{"sources":["https://newtrackon.com/first",{"url":"https://newtrackon.com/old","mirrors":["https://newtrackon.com/new"]}]}"#).unwrap();
        let approved = BTreeSet::from([
            "https://newtrackon.com/first".to_owned(),
            "https://newtrackon.com/old".to_owned(),
        ]);
        let mut requests = 0;
        let result = collect_feeds(
            groups,
            &approved,
            false,
            Instant::now() + Duration::from_secs(5),
            |_, _| {
                requests += 1;
                std::future::ready(Ok(None))
            },
        )
        .await;
        assert_eq!(requests, 0);
        assert!(matches!(result, Err(RefreshError::Denied(_))));
    }

    #[tokio::test]
    async fn persistent_grant_allows_a_removed_feed_but_one_time_approval_checks_the_exact_set() {
        let reduced = sources(br#"{"sources":["https://newtrackon.com/old"]}"#).unwrap();
        let approved = BTreeSet::from([
            "https://newtrackon.com/old".into(),
            "https://newtrackon.com/removed".into(),
        ]);
        for exact in [true, false] {
            let mut requested = Vec::new();
            let result = collect_feeds(
                reduced.clone(),
                &approved,
                exact,
                Instant::now() + Duration::from_secs(2),
                |url, _| {
                    requested.push(url);
                    std::future::ready(Ok(Some("https://tracker.example/announce".into())))
                },
            )
            .await;
            if exact {
                assert!(matches!(result, Err(RefreshError::Denied(_))));
                assert!(requested.is_empty());
            } else {
                assert!(result.is_ok());
                assert_eq!(requested, reduced[0]);
            }
        }
    }

    #[test]
    fn merge_deduplicates_in_order_and_discards_error_pages() {
        let mut list = TrackerList::default();
        assert!(!list
            .merge("<!doctype html>\n# a comment\nfile:///etc/hosts")
            .unwrap());
        assert!(list
            .merge("udp://one.example:80/announce\r\nnot a url\nhttps://two.example/announce")
            .unwrap());
        assert!(list
            .merge("https://two.example/announce\nhttp://three.example/announce")
            .unwrap());
        assert_eq!(list.data, "udp://one.example:80/announce\nhttps://two.example/announce\nhttp://three.example/announce");
    }
}
