//! One host-created broker per workspace: grant, limits, lease and request
//! authorization. No guest-selected caller exists anywhere in this type.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use evx_api::{Capability, Denied, Grant, Limits, Request, Response};
use evx_workspace::sys::RawLease;
use evx_workspace::{Dir, Lease};

pub struct Inner {
    pub grant: Grant,
    pub limits: Limits,
    /// Per-boot selections remain an upper bound when policy is refreshed.
    invocation_ceiling: Option<Limits>,
    /// Advances on every limits change. Paired with each limits snapshot a
    /// helper receives, so a change during a helper's lifetime denies its
    /// commit rather than applying stale quota values.
    pub limits_generation: u64,
    /// One invocation at a time per broker, in addition to the OS lease.
    pub running: bool,
    /// Set when a child could not be reaped. The lease is never released.
    pub quarantined: bool,
    /// Capabilities declared by the current activation, if any.
    pub active_capabilities: Option<BTreeSet<Capability>>,
    pub calls: u32,
    pub responses: Vec<Response>,
    /// The workspace lease while an invocation or a reconciliation runs. A
    /// quarantined broker keeps it until the broker itself is dropped.
    pub lease: Option<Lease>,
}

pub struct Broker {
    workspace: PathBuf,
    root: Dir,
    inner: Mutex<Inner>,
    pub(crate) provenance: crate::provenance::Provenance,
    #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
    apple_workspace: Option<std::sync::Arc<crate::apple_workspace::AppleWorkspace>>,
}

impl Broker {
    /// Open a workspace and bind a grant to it. The workspace must be a
    /// host-created directory, never a link. Its parent is host-owned and
    /// trusted; only that parent is resolved before the final open, which
    /// does not follow links.
    pub fn new(workspace: &Path, grant: Grant, limits: Limits) -> Result<Broker, Denied> {
        limits.validate()?;
        let name = workspace
            .file_name()
            .ok_or_else(|| Denied::new("workspace unavailable"))?;
        let parent = workspace
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let workspace = std::fs::canonicalize(parent)
            .map_err(|_| Denied::new("workspace unavailable"))?
            .join(name);
        let root = Dir::open_root(&workspace)?;
        // The helper containers must reach the workspace before any lease
        // is held (`crate::windows::containers`).
        #[cfg(windows)]
        crate::windows::prepare_workspace(&workspace)?;
        let provenance = crate::provenance::Provenance::new(&workspace, &root, &grant.xite)?;
        Ok(Broker {
            #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
            apple_workspace: None,
            provenance,
            workspace,
            root,
            inner: Mutex::new(Inner {
                grant,
                limits,
                invocation_ceiling: None,
                limits_generation: 1,
                running: false,
                quarantined: false,
                active_capabilities: None,
                calls: 0,
                responses: Vec::new(),
                lease: None,
            }),
        })
    }

    /// Bind only host control/provenance state. Guest data remains in the
    /// assigned file service's private container and is never opened here.
    #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
    pub fn new_apple(
        workspace: std::sync::Arc<crate::apple_workspace::AppleWorkspace>,
        grant: Grant,
        limits: Limits,
    ) -> Result<Self, Denied> {
        if grant.xite != workspace.xite() {
            return Err(Denied::new("Apple workspace xite mismatch"));
        }
        workspace.validate()?;
        let mut broker = Self::new(workspace.control_path(), grant, limits)?;
        broker.apple_workspace = Some(workspace);
        Ok(broker)
    }

    /// Check the trusted backend/workspace binding before compilation or
    /// execution. This does not launch a process or allocate a service slot.
    pub fn check_backend(&self, config: &crate::Config) -> Result<(), Denied> {
        if let Some(scope) = &config.direct_lifecycle {
            #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
            if config.apple_xpc.is_some() {
                return Err(Denied::new("conflicting execution backends"));
            }
            if scope.xite() != self.grant().xite {
                return Err(Denied::new("direct lifecycle xite mismatch"));
            }
            scope.validate()?;
        }
        #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
        match &self.apple_workspace {
            Some(workspace) => return workspace.check_config(config),
            None if config.apple_xpc.is_some() => {
                return Err(Denied::new("Apple workspace binding required"));
            }
            None => {}
        }
        let _ = config;
        Ok(())
    }

    /// The lease value a file helper inherits, while one is held. Apple
    /// helpers receive their workspace from the file service instead. Call
    /// without holding the broker lock.
    pub(crate) fn helper_lease(&self) -> Option<RawLease> {
        #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
        if self.apple_workspace.is_some() {
            return None;
        }
        self.lock().lease.as_ref().map(Lease::raw)
    }

    /// Take the workspace lease for the invocation the caller is admitting.
    /// `inner` is the caller's lock on this broker.
    pub(crate) fn take_lease(&self, inner: &mut Inner) -> Result<(), Denied> {
        let lease = self.root.lease()?;
        inner.lease = Some(lease);
        Ok(())
    }

    /// Release the lease after an invocation, unless the workspace is
    /// quarantined: then it stays held until the broker is dropped.
    pub(crate) fn release_lease(inner: &mut Inner) {
        if !inner.quarantined {
            inner.lease.take();
        }
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// The open workspace root.
    pub fn root(&self) -> &Dir {
        &self.root
    }

    pub fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn grant(&self) -> Grant {
        self.lock().grant.clone()
    }

    /// Trusted harness access to the grant, for tests and the host.
    pub fn with_grant<T>(&self, f: impl FnOnce(&mut Grant) -> T) -> T {
        f(&mut self.lock().grant)
    }

    pub fn limits(&self) -> Limits {
        self.lock().limits.clone()
    }

    pub fn quarantined(&self) -> bool {
        self.lock().quarantined
    }

    /// Disable the grant and advance its authority generation.
    pub fn revoke(&self) {
        self.lock().grant.revoke();
    }

    /// Freeze the initial budget as this invocation's upper bound. The
    /// operator can still reduce live limits or revoke the grant.
    pub fn cap_at_initial_limits(&self) {
        let mut inner = self.lock();
        inner.invocation_ceiling = Some(inner.limits.clone());
    }

    /// Trusted limits adjustment; advances the limits generation.
    pub fn set_limits(&self, limits: Limits) -> Result<(), Denied> {
        limits.validate()?;
        let mut inner = self.lock();
        inner.limits = match &inner.invocation_ceiling {
            Some(ceiling) => limits.restricted_to(ceiling),
            None => limits,
        };
        inner.limits_generation += 1;
        Ok(())
    }

    pub fn set_storage_limit(&self, bytes: u64) -> Result<(), Denied> {
        let mut limits = self.limits();
        limits.storage_bytes = bytes;
        self.set_limits(limits)
    }

    /// Bytes and entries currently used in the workspace.
    pub fn usage(&self) -> Result<(u64, usize), Denied> {
        #[cfg(all(target_os = "macos", feature = "apple-xpc"))]
        if self.apple_workspace.is_some() {
            return Err(Denied::new(
                "Apple workspace usage requires the scoped file service",
            ));
        }
        evx_workspace::usage(&self.root)
    }

    /// Validate one raw guest request against the locked state without any
    /// filesystem I/O.
    pub fn authorize(
        inner: &Inner,
        raw: &[u8],
        expected_generation: u64,
    ) -> Result<Request, Denied> {
        if !inner.grant.enabled || inner.grant.generation != expected_generation {
            return Err(Denied::Cancelled("execution grant revoked".into()));
        }
        let request = Request::decode(raw)?;
        let capability = request.capability();
        if !inner.grant.capabilities.contains(&capability) {
            return Err(Denied::new("capability denied"));
        }
        if let Some(active) = &inner.active_capabilities {
            if !active.contains(&capability) {
                return Err(Denied::new("undeclared capability"));
            }
        }
        Ok(request)
    }
}
