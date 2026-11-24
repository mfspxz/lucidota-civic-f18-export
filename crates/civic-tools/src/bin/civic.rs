//! `civic` — the §27 Local Pals command line.
//!
//! Phase 9 built the local deployment form (one tenant, one
//! machine, the append-log store as durable truth, served by
//! the host on loopback) and named this surface as the piece
//! NOT built: the deployment existed as "the host binary +
//! configuration + log path", assembled by hand. This binary
//! is the friendly installer over that machinery — a client
//! projection (§25), not a second system:
//!
//! - `civic init` writes a deployment directory (host
//!   configuration, credentials, identity bindings, the
//!   append log) and creates the tenant by executing
//!   `CreateTenant` through the ONE kernel pipeline, as the
//!   deployment's bootstrap operator, exactly as the §31-C
//!   reference fixture does by hand. The founder grant is the
//!   kernel's own receipted grant at `CreateTenant`; the CLI
//!   mints no authority of its own and has no back door —
//!   there is no code path here that writes domain state
//!   except `Host::handle` with a typed `Command`.
//! - `civic invite <name>` adds one pal: `CreatePerson`
//!   executed as the founder through the same pipeline (the
//!   invitation is receipted in the tenant chain), plus ONE
//!   `IdentityBinding` and its credential added to the
//!   deployment configuration and provisioned into the store
//!   by `Host::start` — adapter provisioning, the standing
//!   Phase 8 gives bindings. The printed token is the
//!   invitee's local credential, handed over by the inviter.
//! - `civic serve` runs the deployment: the host binary's
//!   shape (open log, `Host::start`, serve) pointed at a
//!   deployment directory instead of loose paths.
//!
//! Fail-closed throughout, in the deployment boundary's own
//! idiom: init over an existing deployment refuses rather
//! than overwriting; invite of an already-invited name
//! refuses rather than minting a second binding; a missing
//! or torn deployment fails with a named error, never a
//! partial one.

use civic_core::capability::{Capability, CapabilityGrant, ObjectScope, SubjectScope};
use civic_core::store::IdentityBindingStore;
use civic_core::{
    Command, ExecutionOutcome, IdentityAssurance, IdentityBinding, PersonId, ReceiptEvent,
    Revision, RoleDefinition, TenantConfiguration, TenantId,
};
use civic_host::http::HttpRequest;
use civic_host::{Credential, Host, HostConfig};
use civic_store::AppendLogStore;
use organelle_manifest::MutationClass;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const CONFIG_FILE: &str = "config.json";
const META_FILE: &str = "deployment.json";
const LOG_FILE: &str = "civic-log.jsonl";
const OPERATOR: &str = "operator";
const PROVIDER: &str = "local";

/// The §31-C reference role shape, as configuration. Roles
/// are tenant configuration data (§4/§29): the CLI chooses
/// the values a fresh local deployment starts with, the
/// kernel materialises them at `CreateTenant`.
const ADMIN_ACTIONS: &[&str] = &[
    "person.create",
    "organization.create",
    "membership.grant",
    "role.assign",
    "project.create",
    "workorder.create",
    "workorder.assign",
    "workorder.verify",
    "dependency.create",
    "dependency.remove",
    "milestone.create",
    "milestone.achieve",
    "place.create",
    "event.create",
    "content.create",
    "content.revise",
    "content.publish",
    "content.withdraw",
];

/// CLI bookkeeping for one deployment directory. The kernel
/// never reads this file: it names what the CLI needs to act
/// on the deployment later (which tenant, who founded it,
/// where the log lives). Deployment configuration proper is
/// `config.json` (a `HostConfig`, the host's own format).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DeploymentMeta {
    version: u32,
    tenant: String,
    founder_person: String,
    founder_binding: String,
    operator_binding: String,
    log: String,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Person/binding ids are slugs: lowercase ASCII alphanumerics
/// and single dashes. "Alice Smith" -> "alice-smith".
fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut last_dash = true; // trims leading dashes too
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn binding_id(person: &str) -> String {
    format!("bind-{person}")
}

fn make_binding(tenant: &TenantId, person: &str) -> IdentityBinding {
    IdentityBinding {
        id: binding_id(person),
        tenant: tenant.clone(),
        revision: Revision(1),
        person: PersonId::new(person),
        provider: PROVIDER.to_string(),
        external_subject: person.to_string(),
    }
}

fn make_credential(tenant: &TenantId, person: &str) -> Credential {
    Credential {
        token: random_token(),
        tenant: tenant.clone(),
        binding: binding_id(person),
        provider: PROVIDER.to_string(),
        assurance: IdentityAssurance::LocalAccount,
    }
}

/// The deployment bootstrap grant: the operator principal may
/// create the one tenant. Deployment grants are recorded by
/// `Kernel::bind` (Phase 1's bootstrap answer); this is the
/// §31-C fixture's operator grant with the ids substituted.
fn operator_grant(tenant: &TenantId) -> CapabilityGrant {
    CapabilityGrant {
        tenant: tenant.clone(),
        person: PersonId::new(OPERATOR),
        capability: Capability {
            action: "tenant.create".to_string(),
            object_type: "Tenant".to_string(),
            object_scope: ObjectScope::Any,
            subject_scope: SubjectScope::Any,
            tenant_scope: tenant.clone(),
            mutation_class: MutationClass::Write,
            constraints: BTreeMap::new(),
            expiry: None,
        },
        granted_by: "deployment-bootstrap".to_string(),
    }
}

/// The tenant configuration a fresh local deployment starts
/// with: the §31-C role shape (Owner/Member/Reviewer) and a
/// neutral vocabulary. Configuration decides business policy
/// only (§29) — nothing here can mint a principal or waive
/// the kernel.
fn local_configuration(display_name: &str) -> TenantConfiguration {
    let mut vocabulary = BTreeMap::new();
    vocabulary.insert("organization".to_string(), "Group".to_string());
    TenantConfiguration {
        display_name: display_name.to_string(),
        vocabulary,
        role_definitions: vec![
            RoleDefinition {
                name: "Owner".to_string(),
                capability_actions: ADMIN_ACTIONS.iter().map(|s| s.to_string()).collect(),
                any_subject: true,
            },
            RoleDefinition {
                name: "Member".to_string(),
                capability_actions: vec![
                    "assignment.accept".to_string(),
                    "assignment.decline".to_string(),
                    "workorder.complete".to_string(),
                ],
                any_subject: false,
            },
            RoleDefinition {
                name: "Reviewer".to_string(),
                capability_actions: vec![
                    "workorder.verify".to_string(),
                    "assignment.reject".to_string(),
                ],
                any_subject: true,
            },
        ],
        admin_role: "Owner".to_string(),
        policy: Default::default(),
        settings: BTreeMap::new(),
    }
}

fn write_private(path: &Path, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn read_meta(dir: &Path) -> Result<DeploymentMeta, String> {
    let path = dir.join(META_FILE);
    let text = std::fs::read_to_string(&path).map_err(|_| {
        format!(
            "no deployment at {} (missing {}); run `civic init` first",
            dir.display(),
            META_FILE
        )
    })?;
    serde_json::from_str(&text).map_err(|e| format!("invalid {}: {e}", path.display()))
}

fn read_config(dir: &Path) -> Result<HostConfig, String> {
    let path = dir.join(CONFIG_FILE);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("invalid {}: {e}", path.display()))
}

/// One command through the deployment's own HTTP surface,
/// in-process: the same translation `civic-host` performs
/// per socket request, with no socket required.
fn post_command(
    host: &Host<AppendLogStore>,
    tenant: &str,
    token: &str,
    command: &Command,
) -> ExecutionOutcome {
    let req = HttpRequest {
        method: "POST".to_string(),
        path: format!("/t/{tenant}/commands"),
        headers: vec![
            ("host".to_string(), "localhost".to_string()),
            ("authorization".to_string(), format!("Bearer {token}")),
        ],
        body: serde_json::to_vec(command).expect("command serializes"),
    };
    let resp = host.handle(&req, now());
    serde_json::from_slice(&resp.body).expect("response is an ExecutionOutcome projection")
}

fn token_for(config: &HostConfig, binding: &str) -> Result<String, String> {
    config
        .credentials
        .iter()
        .find(|c| c.binding == binding)
        .map(|c| c.token.clone())
        .ok_or_else(|| format!("deployment configuration has no credential for {binding}"))
}

// ---------------------------------------------------------------- init

struct InitArgs {
    dir: PathBuf,
    tenant: String,
    founder_name: String,
    bind_addr: String,
}

fn cmd_init(args: InitArgs) -> Result<(), String> {
    let dir = &args.dir;
    // Refuse rather than overwrite: an existing deployment is
    // someone's community, and its log is its memory. Any of
    // the three artefacts already present means "exists".
    let log_path = dir.join(LOG_FILE);
    let log_nonempty = std::fs::metadata(&log_path)
        .map(|m| m.len() > 0)
        .unwrap_or(false);
    if dir.join(CONFIG_FILE).exists() || dir.join(META_FILE).exists() || log_nonempty {
        return Err(format!(
            "a deployment already exists at {}; refusing to overwrite it \
             (remove the directory yourself if you mean to start over)",
            dir.display()
        ));
    }
    let tenant = TenantId::new(args.tenant.clone());
    if args.tenant.is_empty() || slugify(&args.tenant) != args.tenant {
        return Err(format!(
            "tenant id {:?} must be a slug (lowercase letters, digits, dashes)",
            args.tenant
        ));
    }
    let founder = slugify(&args.founder_name);
    if founder.is_empty() {
        return Err("founder name produces an empty person id".to_string());
    }
    if founder == OPERATOR {
        return Err(format!(
            "{OPERATOR:?} is reserved for the deployment bootstrap"
        ));
    }

    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;

    let mut bindings = Vec::new();
    let mut credentials = Vec::new();
    for person in [OPERATOR, founder.as_str()] {
        bindings.push(make_binding(&tenant, person));
        credentials.push(make_credential(&tenant, person));
    }
    let config = HostConfig {
        bind_addr: args.bind_addr.clone(),
        credentials,
        bindings,
        host_routes: BTreeMap::new(),
        bootstrap_grants: vec![operator_grant(&tenant)],
    };
    let meta = DeploymentMeta {
        version: 1,
        tenant: args.tenant.clone(),
        founder_person: founder.clone(),
        founder_binding: binding_id(&founder),
        operator_binding: binding_id(OPERATOR),
        log: LOG_FILE.to_string(),
    };
    write_private(
        &dir.join(CONFIG_FILE),
        &serde_json::to_string_pretty(&config).map_err(|e| e.to_string())?,
    )?;
    write_private(
        &dir.join(META_FILE),
        &serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?,
    )?;

    // Provision and create the tenant — through the pipeline,
    // as the operator, with the founder grant minted by the
    // kernel at CreateTenant and receipted TenantCreated.
    let store = AppendLogStore::open(log_path).map_err(|e| format!("cannot open log: {e:?}"))?;
    let host =
        Host::start(store, config.clone()).map_err(|e| format!("refusing to start: {e:?}"))?;
    let operator_token = token_for(&config, &meta.operator_binding)?;
    let display = if args.tenant == "local-pals" {
        "Local Pals".to_string()
    } else {
        args.tenant.clone()
    };
    let outcome = post_command(
        &host,
        &args.tenant,
        &operator_token,
        &Command::CreateTenant {
            tenant: tenant.clone(),
            configuration: Box::new(local_configuration(&display)),
            founder: PersonId::new(founder.clone()),
        },
    );
    match &outcome {
        ExecutionOutcome::Executed(receipt) if receipt.event == ReceiptEvent::TenantCreated => {}
        other => {
            return Err(format!(
                "tenant creation did not execute: {other:?} — the deployment directory \
                 remains for inspection; remove it before retrying"
            ))
        }
    }
    drop(host);

    let founder_token = token_for(&config, &meta.founder_binding)?;
    println!("civic deployment initialized at {}", dir.display());
    println!("  tenant:  {}", args.tenant);
    println!("  founder: {} ({})", args.founder_name, founder);
    println!("  your credential token: {founder_token}");
    println!("  keep it: it is your local identity for this deployment.");
    println!(
        "  invite pals:  civic invite <name> --dir {}",
        dir.display()
    );
    println!("  serve:        civic serve --dir {}", dir.display());
    Ok(())
}

// ---------------------------------------------------------------- invite

fn cmd_invite(dir: &Path, name: &str) -> Result<(), String> {
    let meta = read_meta(dir)?;
    let mut config = read_config(dir)?;
    let tenant = TenantId::new(meta.tenant.clone());
    let person = slugify(name);
    if person.is_empty() {
        return Err("invite name produces an empty person id".to_string());
    }
    if person == OPERATOR {
        return Err(format!(
            "{OPERATOR:?} is reserved for the deployment bootstrap"
        ));
    }
    // Exactly one binding: an existing binding (or credential)
    // for this person ends the invitation before anything is
    // written or executed.
    if config
        .bindings
        .iter()
        .any(|b| b.id == binding_id(&person) || b.person == PersonId::new(person.clone()))
        || config
            .credentials
            .iter()
            .any(|c| c.binding == binding_id(&person))
    {
        return Err(format!(
            "{person} is already invited to {} (one binding per person); nothing changed",
            meta.tenant
        ));
    }
    let log_path = dir.join(&meta.log);
    let founder_token = token_for(&config, &meta.founder_binding)?;

    // The receipted half: the person enters the tenant by
    // command, executed as the founder through the pipeline.
    let store =
        AppendLogStore::open(log_path.clone()).map_err(|e| format!("cannot open log: {e:?}"))?;
    let host =
        Host::start(store, config.clone()).map_err(|e| format!("refusing to start: {e:?}"))?;
    let receipts_before = host.kernel_receipts().len();
    let outcome = post_command(
        &host,
        &meta.tenant,
        &founder_token,
        &Command::CreatePerson {
            tenant: tenant.clone(),
            person: PersonId::new(person.clone()),
            display_name: name.trim().to_string(),
        },
    );
    match &outcome {
        ExecutionOutcome::Executed(receipt) if receipt.event == ReceiptEvent::PersonCreated => {}
        other => {
            return Err(format!(
                "invitation did not execute: {other:?} — no binding was written"
            ))
        }
    }
    drop(host);

    // The provisioning half: one binding + one credential join
    // the deployment configuration, then Host::start provisions
    // the binding into the store — agree-or-refuse, as always.
    let binding = make_binding(&tenant, &person);
    let credential = make_credential(&tenant, &person);
    let invitee_token = credential.token.clone();
    config.bindings.push(binding.clone());
    config.credentials.push(credential);
    write_private(
        &dir.join(CONFIG_FILE),
        &serde_json::to_string_pretty(&config).map_err(|e| e.to_string())?,
    )?;
    let store = AppendLogStore::open(log_path).map_err(|e| format!("cannot reopen log: {e:?}"))?;
    let host = Host::start(store, config).map_err(|e| format!("refusing to start: {e:?}"))?;
    let receipts = host.kernel_receipts();
    drop(host);

    // Verify from the log alone: the binding is on record and
    // the chain grew by exactly the one PersonCreated receipt.
    let store =
        AppendLogStore::open(dir.join(&meta.log)).map_err(|e| format!("cannot open log: {e:?}"))?;
    let on_record = store
        .get_binding(&tenant, &binding.id)
        .map_err(|e| format!("binding read failed: {e:?}"))?;
    if on_record.as_ref() != Some(&binding) {
        return Err("provisioned binding is not on record in the store".to_string());
    }
    if receipts.len() != receipts_before + 1 {
        return Err(format!(
            "receipt chain grew by {} during invite, expected exactly 1",
            receipts.len() as i64 - receipts_before as i64
        ));
    }

    println!("invited {person} to {}", meta.tenant);
    println!("  their credential token: {invitee_token}");
    println!("  hand it to them once; it is their local identity for this deployment.");
    Ok(())
}

// ---------------------------------------------------------------- serve

fn cmd_serve(dir: &Path) -> Result<(), String> {
    let meta = read_meta(dir)?;
    let config = read_config(dir)?;
    let bind_addr = config.bind_addr.clone();
    let store =
        AppendLogStore::open(dir.join(&meta.log)).map_err(|e| format!("cannot open log: {e:?}"))?;
    let host = Host::start(store, config).map_err(|e| format!("refusing to start: {e:?}"))?;
    let listener =
        TcpListener::bind(&bind_addr).map_err(|e| format!("cannot bind {bind_addr}: {e}"))?;
    println!("civic serving tenant {} on {bind_addr}", meta.tenant);
    Arc::new(host)
        .serve(listener)
        .map_err(|e| format!("serve failed: {e}"))
}

// ---------------------------------------------------------------- main

fn usage() -> String {
    "usage:\n  civic init [--dir <path>] [--tenant <id>] [--name <founder name>] [--bind <addr>]\n  civic invite <name> [--dir <path>]\n  civic serve [--dir <path>]".to_string()
}

fn take_flag(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if a == flag {
            return iter
                .next()
                .cloned()
                .map(Some)
                .ok_or_else(|| format!("{flag} needs a value"));
        }
    }
    Ok(None)
}

fn reject_unknown(args: &[String], known: &[&str]) -> Result<(), String> {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if a.starts_with("--") {
            if !known.contains(&a.as_str()) {
                return Err(format!("unknown flag {a}\n{}", usage()));
            }
            let _ = iter.next();
        }
    }
    Ok(())
}

/// Positional arguments, skipping each known flag and the
/// value that follows it (so `invite --dir x bob` names bob,
/// not x).
fn positionals(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if a.starts_with("--") {
            let _ = iter.next();
        } else {
            out.push(a.clone());
        }
    }
    out
}

fn run(argv: Vec<String>) -> Result<(), String> {
    let mut args = argv.into_iter();
    let sub = args.next().ok_or_else(usage)?;
    let rest: Vec<String> = args.collect();
    match sub.as_str() {
        "init" => {
            reject_unknown(&rest, &["--dir", "--tenant", "--name", "--bind"])?;
            cmd_init(InitArgs {
                dir: PathBuf::from(
                    take_flag(&rest, "--dir")?.unwrap_or_else(|| "civic".to_string()),
                ),
                tenant: take_flag(&rest, "--tenant")?.unwrap_or_else(|| "local-pals".to_string()),
                founder_name: take_flag(&rest, "--name")?.unwrap_or_else(|| "Founder".to_string()),
                bind_addr: take_flag(&rest, "--bind")?
                    .unwrap_or_else(|| "127.0.0.1:8791".to_string()),
            })
        }
        "invite" => {
            reject_unknown(&rest, &["--dir"])?;
            let name = positionals(&rest)
                .into_iter()
                .next()
                .ok_or_else(|| format!("invite needs a name\n{}", usage()))?;
            let dir =
                PathBuf::from(take_flag(&rest, "--dir")?.unwrap_or_else(|| "civic".to_string()));
            cmd_invite(&dir, &name)
        }
        "serve" => {
            reject_unknown(&rest, &["--dir"])?;
            let dir =
                PathBuf::from(take_flag(&rest, "--dir")?.unwrap_or_else(|| "civic".to_string()));
            cmd_serve(&dir)
        }
        other => Err(format!("unknown subcommand {other:?}\n{}", usage())),
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(argv) {
        eprintln!("civic: {e}");
        std::process::exit(2);
    }
}
