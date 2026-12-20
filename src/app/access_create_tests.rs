//! `opv access --create`: one confirmation, the token only ever on gh's stdin.

use std::cell::RefCell;
use std::io;
use std::time::Duration;

use serde_json::json;

use super::*;
use crate::adapters::fake_op::FakeOp;
use crate::cause::render::next_text;
use crate::cause::{Invocation, RetryClass};
use crate::runner::fake::FakeRunner;
use crate::runner::{Outcome, Output};

const TOKEN: &str = "ops_FAKETOKENMARKER0123456789";

/// op 2.40.0's recorded reply to `op vault get <vault>` for a vault the account does not
/// hold (tests/fixtures/op/failures, case 14).
const NOT_A_VAULT_HERE: &str =
    include_str!("../../tests/fixtures/op/failures/14-vault-in-other-account.stderr");

fn fleet() -> crate::domain::Fleet {
    crate::config::parse(
        r#"[environments.staging]
boundaries.web = { vault_id = "vweb", item_id = "iweb" }

[environments.staging.targets.fleet]
fly.app = "shop-staging"
fly.secret_name = "{KEY}"
state_vault_id = "vstate"

[products.web.keys.WEB_KEY]
kind = "secret"
environments = ["staging"]
"#,
    )
    .unwrap()
}

/// One recorded call: program, arguments, stdin.
type Recorded = (String, Vec<String>, Option<Vec<u8>>);

/// The fake `op` (both vaults in the account, readable, no service account yet) plus a
/// scripted `gh`, recording every call with its stdin.
struct World {
    op: FakeOp,
    gh_signed_in: bool,
    gh_env_exists: bool,
    gh_set_fails: bool,
    /// What `op service-account create` printed (the token, once).
    created: String,
    /// The observing runner a failed `op vault get` probe or a scripted create goes
    /// through, as the real runner observes them.
    observed: FakeRunner,
    /// The create's outcome comes from `observed` (queued by the test) instead of success.
    scripted_create: bool,
    /// What `op vault list` answers under the new token (the binding check).
    token_vaults: String,
    calls: RefCell<Vec<Recorded>>,
}

impl World {
    fn new() -> Self {
        let op = FakeOp::default();
        op.vaults.borrow_mut().push(("vweb".into(), "web".into()));
        op.vaults
            .borrow_mut()
            .push(("vstate".into(), "state".into()));
        op.vault_users.borrow_mut().insert("vweb".into(), json!([]));
        op.vault_users
            .borrow_mut()
            .insert("vstate".into(), json!([]));
        World {
            op,
            gh_signed_in: true,
            gh_env_exists: true,
            gh_set_fails: false,
            created: format!("{TOKEN}\n"),
            observed: FakeRunner::default(),
            scripted_create: false,
            token_vaults: r#"[{"id":"cccccccccccccccccccccccccc"}]"#.into(),
            calls: RefCell::new(Vec::new()),
        }
    }
    fn record(&self, call: &Call) {
        self.calls.borrow_mut().push((
            call.program.to_string(),
            call.args.iter().map(|a| a.to_string()).collect(),
            call.stdin.map(<[u8]>::to_vec),
        ));
    }
    fn ran(&self, program: &str, first: &[&str]) -> bool {
        self.calls.borrow().iter().any(|(p, a, _)| {
            p == program
                && a.iter()
                    .map(String::as_str)
                    .take(first.len())
                    .eq(first.iter().copied())
        })
    }
}

impl CommandRunner for World {
    fn read(&self, call: &Call, refused: &[i32]) -> io::Result<Outcome> {
        self.record(call);
        if call.program == "op"
            && call.args.starts_with(&["vault", "list"])
            && call
                .env
                .iter()
                .any(|(name, _)| *name == "OP_SERVICE_ACCOUNT_TOKEN")
        {
            return Ok(Outcome::Done(Output::success(self.token_vaults.clone())));
        }
        if call.program == "op"
            && call.args.first() == Some(&"whoami")
            && call
                .env
                .iter()
                .any(|(name, _)| *name == "OP_SERVICE_ACCOUNT_TOKEN")
        {
            return Ok(Outcome::Done(Output::success(
                r#"{"user_type":"SERVICE_ACCOUNT","account_uuid":"AFAKEOP0000000000000000001","user_uuid":"bbbbbbbbbbbbbbbbbbbbbbbbbb"}"#,
            )));
        }
        if call.program == "gh" {
            // `gh api repos/<r>/environments`: the repository's environments.
            let envs = if self.gh_env_exists {
                json!({"environments": [{"name": "staging-deploy"}]})
            } else {
                json!({"environments": []})
            };
            return Ok(Outcome::Done(Output::success(envs.to_string())));
        }
        self.op.read(call, refused)
    }
    fn probe(&self, call: &Call, limit: Duration) -> io::Result<Output> {
        self.record(call);
        if call.program == "gh" {
            let ok = match call.args {
                ["auth", ..] => self.gh_signed_in,
                ["api", path, ..] if path.contains("/environments/") => self.gh_env_exists,
                _ => true,
            };
            return Ok(if ok {
                Output::success("")
            } else {
                Output::failure(1)
            });
        }
        let answer = self.op.probe(call, limit)?;
        match call.args {
            ["vault", "get", vault, ..] if answer.status != 0 => {
                self.observed.push_with_stderr(
                    Output::failure(1),
                    &NOT_A_VAULT_HERE.replace("<VAULT_B>", vault),
                );
                self.observed.probe(call, limit)
            }
            _ => Ok(answer),
        }
    }
    fn create(&self, call: &Call, kind: CreateKind) -> io::Result<CreateOutcome> {
        if self.scripted_create {
            self.record(call);
            return self.observed.create(call, kind);
        }
        match self.write(call)? {
            Outcome::Done(o) => Ok(CreateOutcome::Done(o)),
            Outcome::Refused(o) => Ok(CreateOutcome::Refused(o)),
            Outcome::Unknown { .. } => unreachable!("only a scripted create is unknown"),
        }
    }
    fn write(&self, call: &Call) -> io::Result<Outcome> {
        self.record(call);
        match (call.program, call.args) {
            ("op", ["service-account", "create", ..]) => {
                Ok(Outcome::Done(Output::success(self.created.clone())))
            }
            ("gh", ["secret", "set", ..]) if self.gh_set_fails => {
                Ok(Outcome::Refused(Output::failure(1)))
            }
            ("gh", _) => Ok(Outcome::Done(Output::success(""))),
            _ => self.op.write(call),
        }
    }
    fn pause(&self, _: Duration, _: &str) {}
    fn note(&self, _: &str) {}
    fn run_inherited(&self, _: &str, _: &[&str], _: &[(&str, &str)]) -> io::Result<i32> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

struct Answer(bool, RefCell<Vec<String>>);

impl Interaction for Answer {
    fn show(&mut self, message: &str) -> Result<(), Error> {
        self.1.borrow_mut().push(message.to_string());
        Ok(())
    }
    fn confirm(&mut self, _: &str) -> Result<bool, Error> {
        Ok(self.0)
    }
    fn secret(&mut self, _: &str) -> Result<SecretValue, Error> {
        unreachable!("never asks for a secret")
    }
}

fn gh(env: Option<&str>) -> GitHub {
    GitHub {
        repo: "acme/infra".into(),
        environment: env.map(str::to_string),
        secret: SECRET.into(),
    }
}

fn create(w: &World, target: Option<&str>, yes: bool) -> (Result<(), Error>, String, Vec<String>) {
    let mut ui = Answer(yes, RefCell::new(Vec::new()));
    let mut out = Vec::new();
    let req = Request {
        env: "staging",
        target,
        project: "shop",
        github: gh(Some("staging-deploy")),
    };
    let res = run(&fleet(), &req, w, &mut ui, &mut out);
    let shown = ui.1.borrow().clone();
    (res, String::from_utf8(out).unwrap(), shown)
}

#[test]
fn the_token_reaches_github_on_stdin() {
    let w = World::new();
    let _ = create(&w, Some("fleet"), true);
    let stdin = w
        .calls
        .borrow()
        .iter()
        .find(|(p, a, _)| p == "gh" && a.first().map(String::as_str) == Some("secret"))
        .and_then(|(_, _, s)| s.clone());
    assert_eq!(stdin.as_deref(), Some(TOKEN.as_bytes()));
}

#[test]
fn the_token_is_never_an_argument() {
    let w = World::new();
    let _ = create(&w, Some("fleet"), true);
    assert!(
        !w.calls
            .borrow()
            .iter()
            .any(|(_, a, _)| a.iter().any(|x| x.contains("FAKETOKENMARKER")))
    );
}

#[test]
fn the_token_is_never_shown() {
    let w = World::new();
    let (res, out, shown) = create(&w, Some("fleet"), true);
    let all = format!("{res:?}{out}{}", shown.join("\n"));
    assert!(!all.contains("FAKETOKENMARKER"), "{all}");
}

#[test]
fn the_deploy_identity_reads_the_boundary_and_writes_its_state_vault() {
    let w = World::new();
    let _ = create(&w, Some("fleet"), true);
    let args = w
        .calls
        .borrow()
        .iter()
        .find(|(p, a, _)| p == "op" && a.first().map(String::as_str) == Some("service-account"))
        .map(|(_, a, _)| a.join(" "))
        .unwrap_or_default();
    assert_eq!(
        args,
        "service-account create shop-staging-fleet-deploy --vault vstate:read_items,write_items --vault vweb:read_items --expires-in 90d --raw"
    );
}

#[test]
fn the_ci_reader_only_reads() {
    let w = World::new();
    let _ = create(&w, None, true);
    let args = w
        .calls
        .borrow()
        .iter()
        .find(|(p, a, _)| p == "op" && a.first().map(String::as_str) == Some("service-account"))
        .map(|(_, a, _)| a.join(" "))
        .unwrap_or_default();
    assert!(
        args.contains("--vault vweb:read_items") && !args.contains("write_items"),
        "{args}"
    );
}

#[test]
fn a_secret_set_names_the_repository_and_environment() {
    let w = World::new();
    let _ = create(&w, Some("fleet"), true);
    assert!(w.ran(
        "gh",
        &[
            "secret",
            "set",
            SECRET,
            "-R",
            "acme/infra",
            "-e",
            "staging-deploy"
        ]
    ));
}

#[test]
fn declining_creates_nothing() {
    let w = World::new();
    let _ = create(&w, Some("fleet"), false);
    assert!(!w.ran("op", &["service-account"]));
}

#[test]
fn a_signed_out_gh_creates_nothing() {
    let mut w = World::new();
    w.gh_signed_in = false;
    let _ = create(&w, Some("fleet"), true);
    assert!(!w.ran("op", &["service-account"]));
}

/// The Next a catalog error renders.
fn next_of(e: &Error) -> Option<String> {
    let (cause, _) = e.cause()?;
    let inv = Invocation::default();
    next_text(&cause.step(&inv).1, &inv)
}

fn code_of(e: &Error) -> Option<&'static str> {
    e.cause().map(|(c, _)| c.code())
}

/// The `web` boundary vault is in no account op can see.
fn vault_elsewhere() -> World {
    let w = World::new();
    w.op.vault_users.borrow_mut().remove("vweb");
    w.op.vaults.borrow_mut().retain(|(id, _)| id != "vweb");
    w
}

#[test]
fn a_vault_outside_the_account_steps_to_vault_locate() {
    let (res, _, _) = create(&vault_elsewhere(), Some("fleet"), true);
    assert_eq!(
        next_of(&res.unwrap_err()).as_deref(),
        Some("opv vault locate vweb")
    );
}

#[test]
fn a_vault_outside_the_account_creates_nothing() {
    let w = vault_elsewhere();
    let _ = create(&w, Some("fleet"), true);
    assert!(!w.ran("op", &["service-account"]));
}

// --- 07.12: an unknown create outcome is checked, never re-run ---

fn unknown_create() -> World {
    let mut w = World::new();
    w.scripted_create = true;
    w.observed.push_unknown("timeout");
    w
}

#[test]
fn an_unknown_create_is_create_outcome_unknown() {
    let (res, _, _) = create(&unknown_create(), Some("fleet"), true);
    assert_eq!(code_of(&res.unwrap_err()), Some("create_outcome_unknown"));
}

#[test]
fn an_unknown_create_is_checked_first() {
    let (res, _, _) = create(&unknown_create(), Some("fleet"), true);
    assert_eq!(
        res.unwrap_err().cause().map(|(c, _)| c.retry()),
        Some(RetryClass::CheckFirst)
    );
}

#[test]
fn an_unknown_create_steps_to_the_access_check_not_the_create() {
    let (res, _, _) = create(&unknown_create(), Some("fleet"), true);
    assert_eq!(
        next_of(&res.unwrap_err()).as_deref(),
        Some("opv access staging --target fleet")
    );
}

#[test]
fn an_unknown_create_needs_a_person_to_revoke_the_orphan() {
    let (res, _, _) = create(&unknown_create(), Some("fleet"), true);
    assert!(
        res.unwrap_err()
            .cause()
            .is_some_and(|(c, _)| c.human_required(&Invocation::default()))
    );
}

// --- 07.13: a refused create is diagnosed from op's reply ---

/// op's recorded reply without a session (tests/fixtures/op/failures, case 06).
const SIGNED_OUT: &str =
    include_str!("../../tests/fixtures/op/failures/06-signed-out-vault-list.stderr");

#[test]
fn a_refused_create_is_classified_by_ops_reply() {
    let mut w = World::new();
    w.scripted_create = true;
    w.observed.push_with_stderr(Output::failure(1), SIGNED_OUT);
    let (res, _, _) = create(&w, Some("fleet"), true);
    assert_eq!(code_of(&res.unwrap_err()), Some("op_not_signed_in"));
}

#[test]
fn a_refused_create_shows_ops_reply_as_evidence() {
    let mut w = World::new();
    w.scripted_create = true;
    w.observed.push_with_stderr(Output::failure(1), SIGNED_OUT);
    let (res, _, _) = create(&w, Some("fleet"), true);
    assert!(res.unwrap_err().cause().is_some_and(|(_, up)| up.is_some()));
}

#[test]
fn an_empty_token_names_the_created_account() {
    let mut w = World::new();
    w.created = String::new();
    let (res, _, _) = create(&w, Some("fleet"), true);
    let e = res.unwrap_err();
    assert!(crate::error::report(&e).contains("shop-staging-fleet-deploy"));
}

/// C20, X5: a created account whose token was never printed is revoked, never made again.
#[test]
fn an_empty_token_is_secret_not_stored() {
    let mut w = World::new();
    w.created = String::new();
    let (res, _, _) = create(&w, Some("fleet"), true);
    assert_eq!(res.unwrap_err().code_str(), "secret_not_stored");
}

// --- 07.14: the secret name is checked before anything is created ---

#[test]
fn a_secret_name_with_a_dash_is_refused() {
    let mut g = gh(None);
    g.secret = "OP-TOKEN".into();
    assert!(check(&g).is_err());
}

#[test]
fn a_secret_name_with_a_dash_creates_nothing() {
    let w = World::new();
    let mut ui = Answer(true, RefCell::new(Vec::new()));
    let mut github = gh(Some("staging-deploy"));
    github.secret = "OP-TOKEN".into();
    let req = Request {
        env: "staging",
        target: Some("fleet"),
        project: "shop",
        github,
    };
    let _ = run(&fleet(), &req, &w, &mut ui, &mut Vec::new());
    assert!(!w.ran("op", &["service-account"]));
}

#[test]
fn a_secret_name_starting_with_a_digit_is_refused() {
    let mut g = gh(None);
    g.secret = "1TOKEN".into();
    assert!(check(&g).is_err());
}

// --- 07.16: the success step is a runnable command ---

#[test]
fn a_deploy_identity_steps_to_its_delivery_evidence() {
    let (_, out, _) = create(&World::new(), Some("fleet"), true);
    assert!(
        out.contains("\nNext: opv delivery verify staging --target fleet\n"),
        "{out}"
    );
}

#[test]
fn the_ci_reader_steps_to_the_access_check() {
    let (_, out, _) = create(&World::new(), None, true);
    assert!(out.ends_with("Next: opv access staging\n"), "{out}");
}

#[test]
fn declining_is_the_declined_guard() {
    let (res, _, _) = create(&World::new(), Some("fleet"), false);
    assert_eq!(code_of(&res.unwrap_err()), Some("declined"));
}

#[test]
fn a_missing_github_environment_is_created_before_the_account() {
    let mut w = World::new();
    w.gh_env_exists = false;
    let _ = create(&w, Some("fleet"), true);
    let order: Vec<String> = w
        .calls
        .borrow()
        .iter()
        .filter(|(p, a, _)| {
            (p == "gh" && a.get(1).map(String::as_str) == Some("-X"))
                || (p == "op" && a.first().map(String::as_str) == Some("service-account"))
        })
        .map(|(p, _, _)| p.clone())
        .collect();
    assert_eq!(order, ["gh", "op"]);
}

#[test]
fn a_failed_secret_store_says_to_remove_the_new_account() {
    let mut w = World::new();
    w.gh_set_fails = true;
    let (_, _, shown) = create(&w, Some("fleet"), true);
    assert!(
        shown.iter().any(|l| l.contains(
            "Service account \"shop-staging-fleet-deploy\" was created, but its token could not \
             be stored: remove it in 1Password"
        )),
        "{shown:?}"
    );
}

#[test]
fn a_repository_that_is_not_owner_slash_name_is_refused() {
    let mut g = gh(None);
    g.repo = "acme".into();
    assert_eq!(code_of(&check(&g).unwrap_err()), Some("usage"));
}

#[test]
fn an_opt_in_receipt_records_the_native_identity_for_the_actual_closed_create_request() {
    let mut fleet = fleet();
    let environment = fleet.environments.get_mut("staging").unwrap();
    environment.account = Some("AFAKEOP0000000000000000001".into());
    environment
        .boundaries
        .get_mut("web")
        .unwrap()
        .as_mut()
        .unwrap()
        .vault_id = "cccccccccccccccccccccccccc".into();
    let w = World::new();
    w.op.vaults
        .borrow_mut()
        .push(("cccccccccccccccccccccccccc".into(), "fixture".into()));
    w.op.vault_users
        .borrow_mut()
        .insert("cccccccccccccccccccccccccc".into(), json!([]));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reader.json");
    let req = Request {
        env: "staging",
        target: None,
        project: "shop",
        github: gh(Some("staging-deploy")),
    };
    run_with_receipt(
        &fleet,
        &req,
        &w,
        &mut Answer(true, RefCell::new(Vec::new())),
        &mut Vec::new(),
        Some(&path),
    )
    .unwrap();
    let receipt: super::super::reader_grants::Receipt =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let calls = w.calls.borrow();
    let create = calls
        .iter()
        .find(|(p, a, _)| p == "op" && a.starts_with(&["service-account".into(), "create".into()]))
        .unwrap();
    assert!(
        receipt.service_account_id == "bbbbbbbbbbbbbbbbbbbbbbbbbb"
            && create
                .1
                .windows(2)
                .any(|a| a == ["--vault", "cccccccccccccccccccccccccc:read_items"])
            && !create
                .1
                .iter()
                .any(|a| a.contains("write_items") || a == "--can-create-vaults")
    );
}

#[test]
fn a_deploy_identity_cannot_create_a_read_only_grant_receipt() {
    let mut fleet = fleet();
    let environment = fleet.environments.get_mut("staging").unwrap();
    environment.account = Some("AFAKEOP0000000000000000001".into());
    environment
        .boundaries
        .get_mut("web")
        .unwrap()
        .as_mut()
        .unwrap()
        .vault_id = "cccccccccccccccccccccccccc".into();
    let w = World::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reader.json");
    let req = Request {
        env: "staging",
        target: Some("fleet"),
        project: "shop",
        github: gh(None),
    };
    let result = run_with_receipt(
        &fleet,
        &req,
        &w,
        &mut Answer(true, RefCell::new(Vec::new())),
        &mut Vec::new(),
        Some(&path),
    );
    assert!(result.is_err() && !w.ran("op", &["service-account", "create"]));
}

/// The receipt fleet of the tests above: one 26-character vault in a known account.
fn receipt_fleet() -> (crate::domain::Fleet, World) {
    let mut fleet = fleet();
    let environment = fleet.environments.get_mut("staging").unwrap();
    environment.account = Some("AFAKEOP0000000000000000001".into());
    environment
        .boundaries
        .get_mut("web")
        .unwrap()
        .as_mut()
        .unwrap()
        .vault_id = "cccccccccccccccccccccccccc".into();
    let w = World::new();
    w.op.vaults
        .borrow_mut()
        .push(("cccccccccccccccccccccccccc".into(), "fixture".into()));
    w.op.vault_users
        .borrow_mut()
        .insert("cccccccccccccccccccccccccc".into(), json!([]));
    (fleet, w)
}

#[test]
fn expires_in_accepts_whole_days_from_one_to_ten_years_and_nothing_else() {
    assert_eq!(validity_days("90d"), Ok(90));
    assert_eq!(validity_days("1d"), Ok(1));
    assert_eq!(validity_days("3650d"), Ok(3650));
    for bad in [
        "", "d", "0d", "3651d", "90", "90D", "never", "-1d", "1.5d", "2w", " 90d", "00090d",
    ] {
        assert!(validity_days(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_long_lived_ci_reader_asks_1password_for_exactly_that_lifetime_and_says_so() {
    let (fleet, w) = receipt_fleet();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reader.json");
    let req = Request {
        env: "staging",
        target: None,
        project: "shop",
        github: gh(Some("staging-deploy")),
    };
    let mut ui = Answer(true, RefCell::new(Vec::new()));
    run_with_validity(
        &fleet,
        &req,
        &w,
        &mut ui,
        &mut Vec::new(),
        Some(&path),
        3650,
    )
    .unwrap();
    let calls = w.calls.borrow();
    let create = calls
        .iter()
        .find(|(p, a, _)| p == "op" && a.starts_with(&["service-account".into(), "create".into()]))
        .unwrap();
    assert!(create.1.windows(2).any(|a| a == ["--expires-in", "3650d"]));
    assert!(!create.1.iter().any(|a| a == "90d"));
    assert!(
        ui.1.borrow()
            .iter()
            .any(|line| line.contains("valid 3650 days")),
        "{:?}",
        ui.1.borrow()
    );
    // The receipt's evidence window is the lifetime asked for, and it still verifies.
    let receipt: super::super::reader_grants::Receipt =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(receipt.not_after - receipt.issued_at, 3650 * 24 * 60 * 60);
}

#[test]
fn the_default_lifetime_is_still_90_days() {
    let (fleet, w) = receipt_fleet();
    let req = Request {
        env: "staging",
        target: None,
        project: "shop",
        github: gh(Some("staging-deploy")),
    };
    run_with_receipt(
        &fleet,
        &req,
        &w,
        &mut Answer(true, RefCell::new(Vec::new())),
        &mut Vec::new(),
        None,
    )
    .unwrap();
    assert!(service_account_args(&w).contains("--expires-in 90d"));
}

#[test]
fn a_deploy_identity_or_an_out_of_range_lifetime_is_refused_before_any_create() {
    let (fleet, w) = receipt_fleet();
    for (target, days) in [(Some("fleet"), 3650), (None, 0), (None, 3651)] {
        let req = Request {
            env: "staging",
            target,
            project: "shop",
            github: gh(None),
        };
        let result = run_with_validity(
            &fleet,
            &req,
            &w,
            &mut Answer(true, RefCell::new(Vec::new())),
            &mut Vec::new(),
            None,
            days,
        );
        assert_eq!(
            code_of(&result.unwrap_err()),
            Some("usage"),
            "{target:?} {days}"
        );
    }
    assert!(!w.ran("op", &["service-account", "create"]));
}

// --- `opv access <env> --create --agent` (#338, design agent-identity.md §4.3, §7.2) -------

use crate::adapters::credential_store::{
    AgentCredentialSource, AgentKey, FakeCredentialSource, FakeFault, SourceDescription,
};
use crate::cause::AgentStore;

/// The two boundary vaults of the agent fleet: 26-character IDs, as 1Password's are.
const VAULT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaa";
const VAULT_B: &str = "cccccccccccccccccccccccccc";
/// The fake account's ID (`op whoami`, for the person and under the token).
const ACCOUNT: &str = "AFAKEOP0000000000000000001";

fn agent_fleet(tier: &str) -> crate::domain::Fleet {
    crate::config::parse(&format!(
        r#"[environments.staging]
tier = "{tier}"
boundaries.web = {{ vault_id = "{VAULT_A}", item_id = "iweb" }}
boundaries.api = {{ vault_id = "{VAULT_B}", item_id = "iapi" }}

[products.web.keys.WEB_KEY]
kind = "secret"
environments = ["staging"]

[products.api.keys.API_KEY]
kind = "secret"
environments = ["staging"]
"#
    ))
    .unwrap()
}

/// The fake world with both agent vaults in the account, and the new token reading exactly
/// them.
fn agent_world() -> World {
    let mut w = World::new();
    for v in [VAULT_A, VAULT_B] {
        w.op.vaults.borrow_mut().push((v.into(), v.into()));
        w.op.vault_users.borrow_mut().insert(v.into(), json!([]));
    }
    w.token_vaults = format!(r#"[{{"id":"{VAULT_A}"}},{{"id":"{VAULT_B}"}}]"#);
    w
}

fn agent_key() -> AgentKey {
    AgentKey::new(AccountId::new(ACCOUNT), "shop", EnvName::new("staging")).unwrap()
}

/// A store whose availability check passes but whose write fails: the token is lost after
/// the account exists.
struct FailingStore(FakeCredentialSource);

impl AgentCredentialSource for FailingStore {
    fn describe(&self) -> SourceDescription {
        self.0.describe()
    }
    fn preflight(&self) -> Result<SourceDescription, Error> {
        self.0.preflight()
    }
    fn resolve(&self, key: &AgentKey) -> Result<Option<SecretValue>, Error> {
        self.0.resolve(key)
    }
    fn store(&self, _: &AgentKey, _: &SecretValue) -> Result<(), Error> {
        Err(Cause::AgentStoreLocked {
            store: self.0.describe().store,
        }
        .into())
    }
    fn delete(&self, key: &AgentKey) -> Result<bool, Error> {
        self.0.delete(key)
    }
}

struct AgentRun {
    res: Result<(), Error>,
    out: String,
    shown: Vec<String>,
    index: String,
}

fn agent_create_with(
    w: &World,
    fleet: &crate::domain::Fleet,
    store: &dyn AgentCredentialSource,
    index: &std::path::Path,
    confirm: Option<&str>,
    json: bool,
) -> AgentRun {
    let mut ui = Answer(true, RefCell::new(Vec::new()));
    let mut out = Vec::new();
    let req = AgentRequest {
        env: "staging",
        project: "shop",
        machine: Machine {
            name: "Laptop",
            confirm,
            store,
            index,
            json,
        },
    };
    let res = run_agent(fleet, &req, w, &mut ui, &mut out);
    let shown = ui.1.borrow().clone();
    AgentRun {
        res,
        out: String::from_utf8(out).unwrap(),
        shown,
        index: std::fs::read_to_string(index).unwrap_or_default(),
    }
}

fn agent_create(w: &World, store: &dyn AgentCredentialSource) -> AgentRun {
    let dir = tempfile::tempdir().unwrap();
    agent_create_with(
        w,
        &agent_fleet("shared"),
        store,
        &dir.path().join("agent-identities.toml"),
        None,
        false,
    )
}

fn service_account_args(w: &World) -> String {
    w.calls
        .borrow()
        .iter()
        .find(|(p, a, _)| p == "op" && a.first().map(String::as_str) == Some("service-account"))
        .map(|(_, a, _)| a.join(" "))
        .unwrap_or_default()
}

fn creates(w: &World) -> usize {
    w.calls
        .borrow()
        .iter()
        .filter(|(p, a, _)| p == "op" && a.first().map(String::as_str) == Some("service-account"))
        .count()
}

#[test]
fn the_agent_identity_reads_exactly_the_ci_readers_vaults() {
    let w = agent_world();
    let _ = agent_create(&w, &FakeCredentialSource::new(AgentStore::SecretService));
    assert_eq!(
        service_account_args(&w),
        format!(
            "service-account create shop-staging-agent-laptop --vault {VAULT_A}:read_items \
             --vault {VAULT_B}:read_items --expires-in 90d --raw"
        )
    );
}

#[test]
fn the_agent_identity_is_asked_for_90_days() {
    let w = agent_world();
    let _ = agent_create(&w, &FakeCredentialSource::new(AgentStore::SecretService));
    assert!(service_account_args(&w).contains("--expires-in 90d"));
}

#[test]
fn the_agent_identity_can_never_create_vaults() {
    let w = agent_world();
    let _ = agent_create(&w, &FakeCredentialSource::new(AgentStore::SecretService));
    assert!(!service_account_args(&w).contains("--can-create-vaults"));
}

#[test]
fn the_agent_identitys_token_is_kept_in_the_store() {
    let w = agent_world();
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    let _ = agent_create(&w, &store);
    let kept = store.resolve(&agent_key()).unwrap();
    assert_eq!(kept.as_ref().map(SecretValue::expose), Some(TOKEN));
}

#[test]
fn the_agent_identity_is_recorded_in_the_index() {
    let w = agent_world();
    let dir = tempfile::tempdir().unwrap();
    let index = dir.path().join("agent-identities.toml");
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    let _ = agent_create_with(&w, &agent_fleet("shared"), &store, &index, None, false);
    let loaded = crate::app::agent_identity::load(&index).unwrap();
    assert_eq!(
        loaded
            .find(ACCOUNT, "shop", "staging")
            .map(|e| e.record.account_name.as_str()),
        Some("shop-staging-agent-laptop")
    );
}

#[test]
fn a_binding_mismatch_stores_nothing() {
    let mut w = agent_world();
    w.token_vaults = format!(r#"[{{"id":"{VAULT_A}"}}]"#);
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    let _ = agent_create(&w, &store);
    assert!(store.resolve(&agent_key()).unwrap().is_none());
}

#[test]
fn a_binding_mismatch_records_no_index_entry() {
    let mut w = agent_world();
    w.token_vaults = format!(r#"[{{"id":"{VAULT_A}"}}]"#);
    let run = agent_create(&w, &FakeCredentialSource::new(AgentStore::SecretService));
    assert_eq!(run.index, "");
}

#[test]
fn a_binding_mismatch_names_the_account_to_remove() {
    let mut w = agent_world();
    w.token_vaults = format!(r#"[{{"id":"{VAULT_A}"}}]"#);
    let run = agent_create(&w, &FakeCredentialSource::new(AgentStore::SecretService));
    assert!(
        run.shown
            .iter()
            .any(|l| l
                .contains("nothing was stored: remove \"shop-staging-agent-laptop\" in 1Password")),
        "{:?}",
        run.shown
    );
}

#[test]
fn a_failed_store_never_creates_the_account_again() {
    let w = agent_world();
    let _ = agent_create(
        &w,
        &FailingStore(FakeCredentialSource::new(AgentStore::SecretService)),
    );
    assert_eq!(creates(&w), 1);
}

#[test]
fn a_failed_store_names_the_account_and_says_opv_does_not_try_again() {
    let w = agent_world();
    let run = agent_create(
        &w,
        &FailingStore(FakeCredentialSource::new(AgentStore::SecretService)),
    );
    assert!(
        run.shown.iter().any(|l| l.contains(
            "Service account \"shop-staging-agent-laptop\" was created, but its token could not \
             be kept in login keyring (Secret Service). 1Password shows a token only once, so \
             opv does not try again: remove \"shop-staging-agent-laptop\" in 1Password"
        )),
        "{:?}",
        run.shown
    );
}

#[test]
fn a_failed_store_is_the_stores_cause() {
    let w = agent_world();
    let run = agent_create(
        &w,
        &FailingStore(FakeCredentialSource::new(AgentStore::SecretService)),
    );
    assert_eq!(code_of(&run.res.unwrap_err()), Some("agent_store_locked"));
}

#[test]
fn a_locked_store_is_refused_before_any_create() {
    let w = agent_world();
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    store.set_fault(Some(FakeFault::Locked));
    let _ = agent_create(&w, &store);
    assert_eq!(creates(&w), 0);
}

#[test]
fn an_unavailable_store_is_agent_store_unavailable() {
    let w = agent_world();
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    store.set_fault(Some(FakeFault::Unavailable));
    let run = agent_create(&w, &store);
    assert_eq!(
        code_of(&run.res.unwrap_err()),
        Some("agent_store_unavailable")
    );
}

#[test]
fn production_without_confirm_is_confirm_required() {
    let w = agent_world();
    let dir = tempfile::tempdir().unwrap();
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    let run = agent_create_with(
        &w,
        &agent_fleet("production"),
        &store,
        &dir.path().join("i.toml"),
        None,
        false,
    );
    assert_eq!(code_of(&run.res.unwrap_err()), Some("confirm_required"));
}

#[test]
fn production_without_confirm_is_refused_before_the_question() {
    let w = agent_world();
    let dir = tempfile::tempdir().unwrap();
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    let run = agent_create_with(
        &w,
        &agent_fleet("production"),
        &store,
        &dir.path().join("i.toml"),
        None,
        false,
    );
    assert!(run.shown.is_empty(), "{:?}", run.shown);
}

#[test]
fn production_with_its_own_name_confirmed_is_created() {
    let w = agent_world();
    let dir = tempfile::tempdir().unwrap();
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    let run = agent_create_with(
        &w,
        &agent_fleet("production"),
        &store,
        &dir.path().join("i.toml"),
        Some("staging"),
        false,
    );
    assert!(run.res.is_ok(), "{:?}", run.res);
}

#[test]
fn production_confirmed_with_another_name_is_confirm_mismatch() {
    let w = agent_world();
    let dir = tempfile::tempdir().unwrap();
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    let run = agent_create_with(
        &w,
        &agent_fleet("production"),
        &store,
        &dir.path().join("i.toml"),
        Some("prod"),
        false,
    );
    assert_eq!(code_of(&run.res.unwrap_err()), Some("confirm_mismatch"));
}

#[test]
fn an_identity_in_the_index_is_agent_identity_exists() {
    let w = agent_world();
    let dir = tempfile::tempdir().unwrap();
    let index = dir.path().join("agent-identities.toml");
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    let _ = agent_create_with(&w, &agent_fleet("shared"), &store, &index, None, false);
    store.delete(&agent_key()).unwrap();
    let again = agent_create_with(&w, &agent_fleet("shared"), &store, &index, None, false);
    assert_eq!(
        code_of(&again.res.unwrap_err()),
        Some("agent_identity_exists")
    );
}

#[test]
fn a_token_in_the_store_is_agent_identity_exists() {
    let w = agent_world();
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    store
        .store(&agent_key(), &SecretValue::new("ops_OLDTOKEN".into()))
        .unwrap();
    let run = agent_create(&w, &store);
    assert_eq!(
        code_of(&run.res.unwrap_err()),
        Some("agent_identity_exists")
    );
}

#[test]
fn an_existing_identity_creates_nothing() {
    let w = agent_world();
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    store
        .store(&agent_key(), &SecretValue::new("ops_OLDTOKEN".into()))
        .unwrap();
    let _ = agent_create(&w, &store);
    assert_eq!(creates(&w), 0);
}

#[test]
fn the_output_is_the_designs_text() {
    let w = agent_world();
    let run = agent_create(&w, &FakeCredentialSource::new(AgentStore::MacosKeychain));
    let text = format!("{}\n{}", run.shown.join("\n"), run.out);
    let expected = format!(
        "Create 1Password service account \"shop-staging-agent-laptop\" (the read-only agent identity of staging on this machine), valid 90 days, with:
  vault {VAULT_A}: read
  vault {VAULT_B}: read
and keep its token in this machine's macOS Keychain. The token is never shown.
It reads these vaults' values only to deliver them, and can never change them. An assistant running as you can still reach the token; see opv guide agent, \"Agent identity\".
created \"shop-staging-agent-laptop\"; checked it reads exactly these 2 vaults; stored its token in macOS Keychain; nothing was printed
Set OPV_IDENTITY=agent in your assistant's environment to use it.
Next: opv doctor --env staging
"
    );
    assert_eq!(text, expected);
}

#[test]
fn the_json_document_steps_to_doctor() {
    let w = agent_world();
    let dir = tempfile::tempdir().unwrap();
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    let run = agent_create_with(
        &w,
        &agent_fleet("shared"),
        &store,
        &dir.path().join("i.toml"),
        None,
        true,
    );
    let doc: serde_json::Value = serde_json::from_str(&run.out).unwrap();
    assert_eq!(doc["next"], "opv doctor --env staging");
}

#[test]
fn no_channel_carries_the_agent_token() {
    let w = agent_world();
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    let text = agent_create(&w, &store);
    let dir = tempfile::tempdir().unwrap();
    let store = FakeCredentialSource::new(AgentStore::SecretService);
    let json = agent_create_with(
        &w,
        &agent_fleet("shared"),
        &store,
        &dir.path().join("i.toml"),
        None,
        true,
    );
    let mut lost = agent_world();
    lost.token_vaults = "[]".into();
    let failed = agent_create(&lost, &FakeCredentialSource::new(AgentStore::SecretService));
    let err = failed.res.as_ref().unwrap_err();
    let inv = Invocation::default();
    let all = [&text, &json, &failed]
        .iter()
        .map(|r| format!("{}{}{}", r.out, r.shown.join("\n"), r.index))
        .chain([
            format!("{err:?}{err}"),
            crate::error::document(err, &inv, true).to_string(),
        ])
        .collect::<String>();
    assert!(!all.contains("FAKETOKENMARKER"), "{all}");
}
