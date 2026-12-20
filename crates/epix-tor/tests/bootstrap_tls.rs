//! An integration test gets its own process, so other tests cannot install
//! a rustls provider and hide a missing initialization in Tor::bootstrap.
use epix_tor::{BootstrapOpts, Tor};
use rustls::{crypto::CryptoProvider, NamedGroup};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_selects_hybrid_tls_before_opening_arti_storage() {
    assert!(CryptoProvider::get_default().is_none());
    let data = tempfile::tempdir().unwrap();
    // A regular file blocks both state and cache creation before the client
    // can contact a directory. Even a failed startup initializes TLS for retries.
    let blocker = data.path().join("tor");
    std::fs::write(&blocker, b"occupied").unwrap();
    for _ in 0..2 {
        let result = Tor::bootstrap(data.path(), &BootstrapOpts::default()).await;
        assert!(result.is_err());
        assert_eq!(std::fs::read(&blocker).unwrap(), b"occupied");
        let provider = CryptoProvider::get_default().expect("TLS must be available at bootstrap");
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }
}
