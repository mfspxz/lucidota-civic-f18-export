//! Civic OS Phase 8 — the hosted deployment boundary.
//!
//! This crate binds the EXISTING kernel (civic-core) behind a
//! real HTTP surface. It contains no domain logic, no second
//! authorization system, and no mutation path of its own
//! (mission §1, §25): every request is translated into the
//! kernel's one command pipeline or one of its read questions,
//! and the kernel's typed verdict is rendered back verbatim.
//!
//! Two source failures are this boundary's reason to exist
//! (003-security-autopsy.md):
//!
//! - F-01: the source resolved tenants by Host header with a
//!   fallback string — an unknown host silently became Glåüm.
//!   Here the tenant selector is explicit (path prefix, or a
//!   Host value present in the deployment's route table).
//!   Absent selector => `Deny(MissingTenant)`; two selectors
//!   that disagree => `Deny(AmbiguousTenant)`; both are
//!   rendered by the host BEFORE any `Request` exists, because
//!   no well-formed request can be constructed without a
//!   tenant. A selector naming a tenant the kernel does not
//!   hold is NOT pre-judged by the host: the request is built
//!   and the kernel itself denies `UnknownTenant` at stage 1.
//!   There is no default tenant constant anywhere in this
//!   crate — no fallback row in the route table, no "first
//!   tenant", nothing.
//!
//! - F-02: in the source, one missing env var silently widened
//!   the data path to a service-role key. Here missing or
//!   invalid deployment configuration refuses to start
//!   (`Host::start` errors), and a credential whose identity
//!   binding cannot be resolved yields NO principal — never a
//!   stronger one. Configuration absence narrows authority to
//!   zero; it never widens it.
//!
//! Authentication is the §5 adapter, and this crate is that
//! adapter for hosted deployments: a bearer credential names
//! an `IdentityBinding` provisioned in the store; resolution
//! reads the binding through the tenant-fenced binding store
//! and produces the canonical `AuthenticatedPrincipal`, bound
//! to the binding's home tenant. After that point provider
//! semantics end — the kernel sees only the principal. Domain
//! reads go through the kernel's read questions
//! (`published_content`); the receipt export is gated by the
//! host to the principal's own tenant, a transport rule that
//! is stricter than the kernel method it wraps, never wider.
//!
//! Organelle tools (follow-up 4) are the same shape, one
//! boundary further out. A deployment started with
//! `Host::start_with_organelles` links an organelle host and a
//! set of declared tool bindings; a `POST /t/{tenant}/tools/
//! {codon}/{op}` request is then served by gathering the
//! caller's effective capabilities from the kernel (the
//! pipeline's own computation, exposed as a read) and minting
//! through civic-organelle's `TypedBinding` — the capability
//! values are evaluated on this side, and only the confined,
//! single-use, audience-bound grant crosses. The organelle
//! host's receipt id returns in the response body: the civic
//! request and the host-side execution are receipted end to
//! end, and a minting-stage refusal renders as the binding's
//! typed denial with no organelle call made. A deployment
//! with no declared bindings has no tools surface (the route
//! answers 404), and a binding that misdescribes the linked
//! organelle host refuses startup — F-02's shape, again:
//! configuration absence or error narrows the surface to
//! zero, never wider.

pub mod http;

use civic_core::capability::CapabilityGrant;
use civic_core::identity::IdentityAssurance;
use civic_core::{
    AuthenticatedPrincipal, BindError, Command, ContentDocumentId, DenyReason, ExecutionOutcome,
    IdentityBinding, Kernel, PersonId, ReadOutcome, Receipt, Repository, Request, TenantId,
};
use civic_organelle::{BindingDenial, DenyKind, ToolBinding, ToolRequest, TypedBinding};
use civic_store::{AppendLogStore, MemoryStore};
use http::{HttpRequest, HttpResponse};
use organelle_host::Host as OrganelleHost;
use organelle_manifest::Transport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// A bearer credential, as deployment configuration. The token
/// is the proof; the record names WHERE the authority comes
/// from — an `IdentityBinding` in the store, under its home
/// tenant. The binding on record is the authority for who the
/// principal is; the credential only names it. (A binding never
/// carries a secret — identity.rs — so the secret lives here,
/// in deployment configuration, and nowhere in domain state.)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    pub token: String,
    /// The tenant under which `binding` is provisioned.
    pub tenant: TenantId,
    /// The `IdentityBinding` id this credential resolves.
    pub binding: String,
    /// Must agree with the binding's provider on record.
    pub provider: String,
    /// The assurance this credential's presentation confers
    /// (§5: assurance is a property of the authentication
    /// event, not of the binding).
    pub assurance: IdentityAssurance,
}

/// Deployment configuration for one hosted process. One
/// process serves every tenant named by its credentials,
/// bindings, and routes — tenants differ by configuration
/// only, in one build, with no tenant-specific code (§31).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostConfig {
    pub bind_addr: String,
    pub credentials: Vec<Credential>,
    /// Identity bindings this deployment provisions into the
    /// store at startup (adapter provisioning, the same
    /// standing as bootstrap grants at `Kernel::bind`).
    #[serde(default)]
    pub bindings: Vec<IdentityBinding>,
    /// Host-header tenant routes: exact host (lowercase, no
    /// port) => tenant. There is deliberately no wildcard and
    /// no fallback entry.
    #[serde(default)]
    pub host_routes: BTreeMap<String, TenantId>,
    /// Deployment bootstrap grants (e.g. a platform operator's
    /// `tenant.create`), recorded by `Kernel::bind`.
    #[serde(default)]
    pub bootstrap_grants: Vec<CapabilityGrant>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostError {
    /// No credentials configured: a host without auth material
    /// refuses to start rather than run in some wider mode
    /// (F-02 at the deployment boundary).
    NoAuthMaterial,
    /// Two credentials carry the same token.
    DuplicateCredential,
    /// A credential names a binding that is not in the store
    /// after provisioning: the deployment's auth material is
    /// incomplete, so the deployment does not exist.
    DanglingCredential { tenant: TenantId, binding: String },
    /// A provisioned binding disagrees with the binding
    /// already on record under the same (tenant, id).
    BindingConflict { tenant: TenantId, binding: String },
    /// A credential and its binding disagree on provider.
    ProviderMismatch { tenant: TenantId, binding: String },
    /// The kernel refused the store (ST-02 bind checks).
    KernelBind(BindError),
    /// A declared tool binding misdescribes the organelle
    /// host it binds to (unregistered codon, missing op, a
    /// capability name the manifest does not require): the
    /// deployment refuses to start rather than serve a tools
    /// surface wider or other than the contracts support.
    ToolBinding(String),
    /// A store operation failed during startup.
    Store(String),
}

pub struct Host<S: Repository + Send + 'static> {
    kernel: Mutex<Kernel<S>>,
    credentials: Vec<Credential>,
    host_routes: BTreeMap<String, TenantId>,
    /// The declared organelle tool bindings, validated against
    /// the linked organelle host at startup. `None` is a
    /// deployment with no tools surface at all.
    tools: Option<Arc<TypedBinding>>,
}

impl<S: Repository + Send + 'static> Host<S> {
    /// Start a hosted deployment over `store`.
    ///
    /// Order matters and is fail-closed throughout: validate
    /// the configuration's shape, provision its identity
    /// bindings, prove every credential resolves against the
    /// store as it now stands, and only then bind the kernel
    /// (which runs its own ST-02 capability checks). Any
    /// failure aborts startup; there is no degraded mode.
    pub fn start(store: S, config: HostConfig) -> Result<Self, HostError> {
        Self::start_impl(store, config, None)
    }

    /// Start a hosted deployment with an organelle host linked
    /// (follow-up 4): the deployment's declared tool bindings
    /// are validated against the organelle host's live
    /// manifests before the deployment exists — a binding that
    /// misdescribes them refuses startup with
    /// `HostError::ToolBinding`. An empty binding set links
    /// the organelle host but declares no tools surface.
    pub fn start_with_organelles(
        store: S,
        config: HostConfig,
        organelles: Arc<OrganelleHost>,
        tool_bindings: Vec<ToolBinding>,
    ) -> Result<Self, HostError> {
        Self::start_impl(store, config, Some((organelles, tool_bindings)))
    }

    fn start_impl(
        mut store: S,
        config: HostConfig,
        organelles: Option<(Arc<OrganelleHost>, Vec<ToolBinding>)>,
    ) -> Result<Self, HostError> {
        if config.credentials.is_empty() {
            return Err(HostError::NoAuthMaterial);
        }
        for (i, a) in config.credentials.iter().enumerate() {
            if a.token.is_empty() {
                return Err(HostError::DanglingCredential {
                    tenant: a.tenant.clone(),
                    binding: a.binding.clone(),
                });
            }
            if config.credentials[i + 1..]
                .iter()
                .any(|b| token_eq(&a.token, &b.token))
            {
                return Err(HostError::DuplicateCredential);
            }
        }

        // Adapter provisioning: this deployment's identity
        // bindings enter the store before the kernel binds,
        // exactly as bootstrap grants enter at bind. A binding
        // already on record must agree byte-for-byte; a
        // disagreement is a configuration error, not an update
        // (bindings change through deployment change, visibly).
        for binding in &config.bindings {
            match store.get_binding(&binding.tenant, &binding.id) {
                Ok(Some(existing)) if existing == *binding => {}
                Ok(Some(_)) => {
                    return Err(HostError::BindingConflict {
                        tenant: binding.tenant.clone(),
                        binding: binding.id.clone(),
                    })
                }
                Ok(None) => store
                    .commit_binding(None, binding.clone())
                    .map_err(|e| HostError::Store(format!("{e:?}")))?,
                Err(e) => return Err(HostError::Store(format!("{e:?}"))),
            }
        }

        // Every credential must resolve NOW. A deployment whose
        // auth material is partly missing does not start partly
        // permissive — it does not start (F-02).
        for cred in &config.credentials {
            let binding = store
                .get_binding(&cred.tenant, &cred.binding)
                .map_err(|e| HostError::Store(format!("{e:?}")))?
                .ok_or_else(|| HostError::DanglingCredential {
                    tenant: cred.tenant.clone(),
                    binding: cred.binding.clone(),
                })?;
            if binding.provider != cred.provider {
                return Err(HostError::ProviderMismatch {
                    tenant: cred.tenant.clone(),
                    binding: cred.binding.clone(),
                });
            }
        }

        let kernel = Kernel::bind(store, config.bootstrap_grants).map_err(HostError::KernelBind)?;

        // The tools surface binds last and fails the same way
        // everything else here fails: at startup, by refusal.
        // `TypedBinding::new` checks every declared binding
        // against the organelle host's live manifests (codon
        // registered, op exists, the manifest's required
        // capability equals the declared name) — a deployment
        // whose tools surface misdescribes its contracts does
        // not exist.
        let tools = match organelles {
            Some((organelle_host, bindings)) if !bindings.is_empty() => Some(Arc::new(
                TypedBinding::new(organelle_host, Transport::Native, bindings)
                    .map_err(|e| HostError::ToolBinding(e.0))?,
            )),
            _ => None,
        };
        Ok(Self {
            kernel: Mutex::new(kernel),
            credentials: config.credentials,
            host_routes: config.host_routes,
            tools,
        })
    }

    /// The §5 adapter: resolve the request's bearer credential
    /// through its `IdentityBinding` into the canonical
    /// principal, bound to the binding's home tenant. Any
    /// failure — no header, unknown token, binding gone —
    /// yields NO principal. The kernel then decides what an
    /// unauthenticated request may do (for mutations: nothing,
    /// receipted).
    fn resolve_principal(
        &self,
        kernel: &Kernel<S>,
        req: &HttpRequest,
    ) -> Option<AuthenticatedPrincipal> {
        let token = req
            .header("authorization")?
            .strip_prefix("Bearer ")
            .or_else(|| req.header("authorization")?.strip_prefix("bearer "))?;
        let cred = self
            .credentials
            .iter()
            .find(|c| token_eq(&c.token, token))?;
        let binding = kernel
            .store()
            .get_binding(&cred.tenant, &cred.binding)
            .ok()??;
        Some(AuthenticatedPrincipal::new(
            binding.person,
            cred.assurance,
            Some(binding.tenant),
        ))
    }

    /// Tenant selection (§3 at the boundary). Two selector
    /// sources exist — the `/t/{tenant}` path prefix and the
    /// Host route table — and the three absence shapes map to
    /// the kernel's own typed denials:
    ///
    /// - both present, different -> Ambiguous (Err)
    /// - neither present -> Missing (Err)
    /// - exactly one -> that tenant (Ok)
    ///
    /// An Ok tenant is not asserted to exist; existence is the
    /// kernel's stage-1 question, not the host's.
    fn select_tenant(
        &self,
        path_tenant: Option<&str>,
        req: &HttpRequest,
    ) -> Result<TenantId, DenyReason> {
        let host_tenant = req
            .header("host")
            .map(|h| h.to_ascii_lowercase())
            .and_then(|h| {
                self.host_routes
                    .get(h.split(':').next().unwrap_or(""))
                    .cloned()
            });
        match (path_tenant, host_tenant) {
            (Some(p), Some(h)) if TenantId::new(p) != h => Err(DenyReason::AmbiguousTenant),
            (Some(p), _) => Ok(TenantId::new(p)),
            (None, Some(h)) => Ok(h),
            (None, None) => Err(DenyReason::MissingTenant),
        }
    }

    /// Handle one request. `now` is caller-supplied (the
    /// server passes wall-clock seconds; the core never reads
    /// a clock, and neither does this handler).
    pub fn handle(&self, req: &HttpRequest, now: i64) -> HttpResponse {
        let segments: Vec<&str> = req.path.split('/').filter(|s| !s.is_empty()).collect();
        if segments.as_slice() == ["health"] {
            return HttpResponse::text(200, "ok");
        }
        let (path_tenant, route): (Option<&str>, &[&str]) =
            if segments.first() == Some(&"t") && segments.len() >= 2 {
                (Some(segments[1]), &segments[2..])
            } else {
                (None, &segments[..])
            };

        match route {
            ["commands"] => self.handle_commands(path_tenant, req, now),
            ["receipts"] => self.handle_receipts(path_tenant, req),
            ["content", document] => self.handle_content(path_tenant, document, req),
            ["tools", codon, op] => self.handle_tool(path_tenant, codon, op, req, now),
            _ => HttpResponse::json(404, &serde_json::json!({ "error": "no such route" })),
        }
    }

    fn handle_commands(
        &self,
        path_tenant: Option<&str>,
        req: &HttpRequest,
        now: i64,
    ) -> HttpResponse {
        if req.method != "POST" {
            return HttpResponse::json(405, &serde_json::json!({ "error": "method not allowed" }));
        }
        let tenant = match self.select_tenant(path_tenant, req) {
            Ok(t) => t,
            // No well-formed Request exists without a tenant:
            // the host renders the kernel's own verdict type
            // and constructs nothing.
            Err(reason) => return outcome_response(ExecutionOutcome::Denied(reason)),
        };
        let command: Command = match serde_json::from_slice(&req.body) {
            Ok(c) => c,
            Err(e) => {
                return outcome_response(ExecutionOutcome::Denied(DenyReason::SchemaInvalid(
                    format!("command body is not a typed command projection: {e}"),
                )))
            }
        };
        let mut kernel = self.kernel.lock().expect("kernel lock");
        let principal = self.resolve_principal(&kernel, req);
        let request = Request {
            tenant: Some(tenant),
            principal,
            command,
        };
        let outcome = kernel.execute(&request, now);
        outcome_response(outcome)
    }

    fn handle_receipts(&self, path_tenant: Option<&str>, req: &HttpRequest) -> HttpResponse {
        if req.method != "GET" {
            return HttpResponse::json(405, &serde_json::json!({ "error": "method not allowed" }));
        }
        let tenant = match self.select_tenant(path_tenant, req) {
            Ok(t) => t,
            Err(reason) => return outcome_response(ExecutionOutcome::Denied(reason)),
        };
        let kernel = self.kernel.lock().expect("kernel lock");
        // Transport gate, stricter than the kernel method it
        // wraps: a tenant's receipt chain is that tenant's
        // evidence, so the export answers only a principal
        // bound to the tenant it names. `export_receipts`
        // itself is tenant-filtered; this gate decides WHO may
        // ask. It can only narrow, never widen.
        let principal = match self.resolve_principal(&kernel, req) {
            None => return outcome_response(ExecutionOutcome::Denied(DenyReason::Unauthenticated)),
            Some(p) => p,
        };
        if principal.bound_tenant.as_ref() != Some(&tenant) {
            return outcome_response(ExecutionOutcome::Denied(
                DenyReason::PrincipalBoundElsewhere,
            ));
        }
        match kernel.export_receipts(&tenant) {
            Ok(receipts) => HttpResponse::json(
                200,
                &serde_json::to_value(&receipts).unwrap_or(serde_json::Value::Null),
            ),
            Err(e) => HttpResponse::json(
                503,
                &serde_json::json!({ "error": format!("receipt export unavailable: {e:?}") }),
            ),
        }
    }

    fn handle_content(
        &self,
        path_tenant: Option<&str>,
        document: &str,
        req: &HttpRequest,
    ) -> HttpResponse {
        if req.method != "GET" {
            return HttpResponse::json(405, &serde_json::json!({ "error": "method not allowed" }));
        }
        let tenant = match self.select_tenant(path_tenant, req) {
            Ok(t) => t,
            Err(reason) => return outcome_response(ExecutionOutcome::Denied(reason)),
        };
        let kernel = self.kernel.lock().expect("kernel lock");
        let principal = self.resolve_principal(&kernel, req);
        // The read goes through the kernel's read question —
        // the host never touches the store for domain data.
        let outcome = kernel.published_content(
            &tenant,
            &ContentDocumentId::new(document),
            principal.as_ref(),
        );
        let status = match &outcome {
            ReadOutcome::Granted(_) => 200,
            ReadOutcome::Denied(DenyReason::NotFound { .. }) => 404,
            ReadOutcome::Denied(_) => 403,
            ReadOutcome::BoundaryViolation(_) => 403,
            ReadOutcome::Unknown(_) => 503,
        };
        HttpResponse::json(
            status,
            &serde_json::to_value(&outcome).unwrap_or(serde_json::Value::Null),
        )
    }

    /// One organelle tool invocation (follow-up 4):
    /// `POST /t/{tenant}/tools/{codon}/{op}`.
    ///
    /// The composition point the binding crate named: this
    /// handler gathers the caller's effective capabilities
    /// from the kernel — the pipeline's own computation, read
    /// under the same lock the command pipeline serialises
    /// behind — then releases the kernel and mints through
    /// the `TypedBinding`. Capability evaluation happens in
    /// the binding, against the concrete invocation; organelle
    /// execution never holds the kernel lock, and no capability
    /// value crosses into the organelle host — only the
    /// confined grant does. The response body is the binding's
    /// own verdict type, verbatim: a `ToolOutcome` carrying
    /// the organelle host's receipt id, or a `BindingDenial`
    /// naming the fence that refused.
    fn handle_tool(
        &self,
        path_tenant: Option<&str>,
        codon: &str,
        op: &str,
        req: &HttpRequest,
        now: i64,
    ) -> HttpResponse {
        if req.method != "POST" {
            return HttpResponse::json(405, &serde_json::json!({ "error": "method not allowed" }));
        }
        let tools = match &self.tools {
            Some(t) => Arc::clone(t),
            // No bindings were declared at startup: this
            // deployment has no tools surface, in exactly the
            // way it has no other undeclared route.
            None => {
                return HttpResponse::json(
                    404,
                    &serde_json::json!({ "error": "no tools surface in this deployment" }),
                )
            }
        };
        let tenant = match self.select_tenant(path_tenant, req) {
            Ok(t) => t,
            Err(reason) => return outcome_response(ExecutionOutcome::Denied(reason)),
        };
        let call: ToolCallBody = match serde_json::from_slice(&req.body) {
            Ok(c) => c,
            Err(e) => {
                return outcome_response(ExecutionOutcome::Denied(DenyReason::SchemaInvalid(
                    format!("tool call body is not a typed tool-call projection: {e}"),
                )))
            }
        };
        let (principal, effective) = {
            let kernel = self.kernel.lock().expect("kernel lock");
            // A tool invocation is a mutation-side act: no
            // principal, no call — the kernel's own verdict
            // type renders the refusal, as everywhere here.
            let principal = match self.resolve_principal(&kernel, req) {
                None => {
                    return outcome_response(ExecutionOutcome::Denied(DenyReason::Unauthenticated))
                }
                Some(p) => p,
            };
            let effective = match kernel.effective_capabilities(&tenant, &principal.person_id) {
                Ok(caps) => caps,
                Err(e) => {
                    return HttpResponse::json(
                        503,
                        &serde_json::json!({
                            "error": format!("effective capability read unavailable: {e:?}")
                        }),
                    )
                }
            };
            (principal, effective)
        };
        let tool_req = ToolRequest {
            principal,
            tenant,
            object_id: call.object_id,
            subject: call.subject,
            input: call.input,
            now,
        };
        match tools.invoke(&effective, codon, op, &tool_req) {
            Ok(outcome) => HttpResponse::json(
                200,
                &serde_json::to_value(&outcome).unwrap_or(serde_json::Value::Null),
            ),
            Err(denial) => tool_denial_response(denial),
        }
    }

    /// All receipts in the store, in chain order. An operator
    /// surface for tests and verification — not routed over
    /// HTTP (the routed export above is tenant-gated).
    pub fn kernel_receipts(&self) -> Vec<Receipt> {
        let kernel = self.kernel.lock().expect("kernel lock");
        kernel.receipts().unwrap_or_default()
    }

    /// Serve HTTP on `listener` until the process ends: one
    /// thread per connection, one request per connection, the
    /// kernel serialised behind its lock. Hosted concurrency
    /// in this phase is serialisation at the boundary —
    /// multi-kernel service is Phase 10's question, stated
    /// here rather than implied otherwise.
    pub fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            let host = Arc::clone(&self);
            std::thread::spawn(move || {
                let mut read_half = &stream;
                match http::read_request(&mut read_half) {
                    Ok(Some(req)) => {
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        let response = host.handle(&req, now);
                        let mut write_half = &stream;
                        let _ = write_half.write_all(&response.render());
                    }
                    Ok(None) => {}
                    Err(_) => {
                        let response = HttpResponse::json(
                            400,
                            &serde_json::json!({ "error": "malformed request" }),
                        );
                        let mut write_half = &stream;
                        let _ = write_half.write_all(&response.render());
                    }
                }
            });
        }
        Ok(())
    }
}

impl Host<MemoryStore> {
    /// Byte digest of the underlying store — the ST-01 style
    /// "nothing changed" witness for tests.
    pub fn store_digest(&self) -> String {
        let kernel = self.kernel.lock().expect("kernel lock");
        kernel.store().digest()
    }
}

impl Host<AppendLogStore> {
    /// Byte digest of the underlying store, for the local
    /// deployment (Phase 9): the restart tests compare the
    /// live digest against a fresh replay of the log file —
    /// the digest is the witness that replay reproduced the
    /// state exactly.
    pub fn store_digest(&self) -> String {
        let kernel = self.kernel.lock().expect("kernel lock");
        kernel.store().digest()
    }
}

/// The wire shape of one tool invocation: the organelle's
/// input, plus the two scope witnesses the binding evaluates
/// a capability against — the object the invocation acts on
/// and the person it acts on, when it acts on either.
#[derive(Deserialize)]
struct ToolCallBody {
    #[serde(default)]
    input: serde_json::Value,
    #[serde(default)]
    object_id: Option<String>,
    #[serde(default)]
    subject: Option<PersonId>,
}

/// Render a binding verdict as the HTTP response, under the
/// same convention as `outcome_response`: the verdict IS the
/// body (the `BindingDenial` projection, naming the fence and
/// carrying the host receipt id when the refusal happened at
/// the organelle host), and the status is a transport summary
/// of it.
fn tool_denial_response(denial: BindingDenial) -> HttpResponse {
    let status = match denial.kind {
        DenyKind::UnknownTool => 404,
        DenyKind::HostFailed => 502,
        _ => 403,
    };
    HttpResponse::json(
        status,
        &serde_json::to_value(&denial).unwrap_or(serde_json::Value::Null),
    )
}

/// Render a kernel verdict as the HTTP response: the verdict
/// IS the body (its serde projection), the status is a
/// transport summary of it. The body never summarises the
/// verdict away — a client reads the same typed outcome the
/// kernel produced in-process.
fn outcome_response(outcome: ExecutionOutcome) -> HttpResponse {
    let status = match &outcome {
        ExecutionOutcome::Executed(_) => 200,
        ExecutionOutcome::Denied(DenyReason::SchemaInvalid(_)) => 400,
        ExecutionOutcome::Denied(DenyReason::NotFound { .. }) => 404,
        ExecutionOutcome::Denied(_) => 403,
        ExecutionOutcome::BoundaryViolation(_) => 403,
        ExecutionOutcome::Conflict(_) => 409,
        ExecutionOutcome::Unknown(_) => 503,
    };
    HttpResponse::json(
        status,
        &serde_json::to_value(&outcome).unwrap_or(serde_json::Value::Null),
    )
}

/// Token comparison that does not short-circuit on the first
/// differing byte (lengths still leak, as with any bearer
/// comparison at this layer; the tokens are deployment
/// secrets, compared whole).
fn token_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
