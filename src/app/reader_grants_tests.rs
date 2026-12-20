use super::*;
use crate::runner::{Output, fake::FakeRunner};
const ACCOUNT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaa";
const USER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbb";
const VAULT: &str = "cccccccccccccccccccccccccc";
const TOKEN: &str = "ops_FAKE304_SECRET_MARKER";

fn fleet() -> Fleet {
    fleet_for("test")
}
fn fleet_for(env: &str) -> Fleet {
    crate::config::parse(&format!(
        r#"
[environments.{env}]
account = "{ACCOUNT}"
boundaries.app = {{ vault_id = "{VAULT}", item_id = "dddddddddddddddddddddddddd" }}
[products.app.keys.KEY]
kind = "secret"
environments = ["{env}"]
"#
    ))
    .unwrap()
}
fn native(user_type: &str, user: &str, account: &str) -> Output {
    Output::success(
        serde_json::json!({"user_type":user_type,"user_uuid":user,"account_uuid":account})
            .to_string(),
    )
}
fn receipt() -> Receipt {
    let c = contract(&fleet(), "test").unwrap();
    let r = FakeRunner::new(vec![
        native("SERVICE_ACCOUNT", USER, ACCOUNT),
        Output::success(format!(r#"[{{"id":"{VAULT}"}}]"#)),
    ]);
    issued(&c, &SecretValue::new(TOKEN.into()), &r).unwrap()
}
fn bytes(r: &Receipt) -> Vec<u8> {
    serde_json::to_vec(r).unwrap()
}

#[test]
fn native_immutable_issuance_is_accepted() {
    let r = receipt();
    let b = bytes(&r);
    assert!(validate(&r.contract, &b, &digest(&b), r.issued_at + 1).is_ok());
}
#[test]
fn tampered_receipt_is_not_trusted() {
    let r = receipt();
    let b = bytes(&r);
    assert_eq!(
        validate(&r.contract, &b, &"0".repeat(64), r.issued_at).unwrap_err(),
        "untrusted_or_tampered_receipt"
    );
}
#[test]
fn future_receipt_is_rejected() {
    let r = receipt();
    let b = bytes(&r);
    assert_eq!(
        validate(&r.contract, &b, &digest(&b), r.issued_at - 1).unwrap_err(),
        "receipt_stale_or_future"
    );
}
#[test]
fn expired_receipt_is_rejected() {
    let r = receipt();
    let b = bytes(&r);
    assert_eq!(
        validate(&r.contract, &b, &digest(&b), r.not_after).unwrap_err(),
        "receipt_stale_or_future"
    );
}
#[test]
fn validity_wider_than_closed_issuance_is_rejected() {
    let mut r = receipt();
    r.not_after = r.issued_at + MAX_LIFETIME + 1;
    let b = bytes(&r);
    assert_eq!(
        validate(&r.contract, &b, &digest(&b), r.issued_at).unwrap_err(),
        "receipt_stale_or_future"
    );
}
fn long_receipt(days: u64) -> Receipt {
    let c = contract(&fleet(), "test").unwrap();
    let r = FakeRunner::new(vec![
        native("SERVICE_ACCOUNT", USER, ACCOUNT),
        Output::success(format!(r#"[{{"id":"{VAULT}"}}]"#)),
    ]);
    issued_for(&c, &SecretValue::new(TOKEN.into()), &r, days * DAY).unwrap()
}
#[test]
fn a_long_lived_reader_receipt_carries_its_own_lifetime_and_verifies_for_it() {
    let r = long_receipt(3650);
    assert_eq!(r.not_after - r.issued_at, MAX_LIFETIME);
    let b = bytes(&r);
    assert!(validate(&r.contract, &b, &digest(&b), r.issued_at + 400 * DAY).is_ok());
    assert_eq!(
        validate(&r.contract, &b, &digest(&b), r.not_after).unwrap_err(),
        "receipt_stale_or_future"
    );
}
#[test]
fn issuance_refuses_a_lifetime_other_than_whole_days_up_to_ten_years() {
    let c = contract(&fleet(), "test").unwrap();
    for lifetime in [0, DAY + 1, MAX_LIFETIME + DAY] {
        let r = FakeRunner::new(vec![]);
        assert!(issued_for(&c, &SecretValue::new(TOKEN.into()), &r, lifetime).is_err());
    }
}
#[test]
fn unsupported_revisions_fail_closed() {
    let mut r = receipt();
    r.revision += 1;
    let b = bytes(&r);
    assert_eq!(
        validate(&r.contract, &b, &digest(&b), r.issued_at).unwrap_err(),
        "receipt_not_supported"
    );
}
#[test]
fn unsupported_schema_fails_closed() {
    let mut r = receipt();
    r.receipt_schema += 1;
    let b = bytes(&r);
    assert_eq!(
        validate(&r.contract, &b, &digest(&b), r.issued_at).unwrap_err(),
        "receipt_not_supported"
    );
}
#[test]
fn wrong_contract_identity_is_rejected() {
    let mut r = receipt();
    r.contract_sha256 = "0".repeat(64);
    let b = bytes(&r);
    assert_eq!(
        validate(&r.contract, &b, &digest(&b), r.issued_at).unwrap_err(),
        "contract_mismatch"
    );
}
#[test]
fn extra_runtime_vault_is_rejected() {
    let mut r = receipt();
    let expected = r.contract.clone();
    r.contract.vaults.push(VaultGrant {
        vault_id: USER.into(),
        permissions: vec!["read_items".into()],
    });
    let b = bytes(&r);
    assert_eq!(
        validate(&expected, &b, &digest(&b), r.issued_at).unwrap_err(),
        "contract_mismatch"
    );
}
#[test]
fn create_vault_authority_is_rejected() {
    let mut r = receipt();
    let expected = r.contract.clone();
    r.contract.can_create_vaults = true;
    let b = bytes(&r);
    assert_eq!(
        validate(&expected, &b, &digest(&b), r.issued_at).unwrap_err(),
        "contract_mismatch"
    );
}
#[test]
fn write_permission_is_rejected() {
    let mut r = receipt();
    let expected = r.contract.clone();
    r.contract.vaults[0].permissions.push("write_items".into());
    let b = bytes(&r);
    assert_eq!(
        validate(&expected, &b, &digest(&b), r.issued_at).unwrap_err(),
        "contract_mismatch"
    );
}
#[test]
fn unknown_permission_is_rejected() {
    let mut r = receipt();
    let expected = r.contract.clone();
    r.contract.vaults[0]
        .permissions
        .push("unknown_permission".into());
    let b = bytes(&r);
    assert_eq!(
        validate(&expected, &b, &digest(&b), r.issued_at).unwrap_err(),
        "contract_mismatch"
    );
}
#[test]
fn owner_authentication_cannot_issue_a_receipt() {
    let c = contract(&fleet(), "test").unwrap();
    let r = FakeRunner::new(vec![native("HUMAN", USER, ACCOUNT)]);
    assert!(issued(&c, &SecretValue::new(TOKEN.into()), &r).is_err());
}
#[test]
fn a_different_native_account_cannot_issue_a_receipt() {
    let c = contract(&fleet(), "test").unwrap();
    let r = FakeRunner::new(vec![native("SERVICE_ACCOUNT", USER, USER)]);
    assert!(issued(&c, &SecretValue::new(TOKEN.into()), &r).is_err());
}

fn verify_result(outputs: Vec<Output>) -> (Result<(), Error>, String, FakeRunner) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipt.json");
    let b = bytes(&receipt());
    std::fs::write(&path, &b).unwrap();
    let r = FakeRunner::new(outputs);
    let mut out = Vec::new();
    let result = verify(
        &fleet(),
        "test",
        &path,
        &digest(&b),
        &SecretValue::new(TOKEN.into()),
        &r,
        true,
        &mut out,
    );
    (result, String::from_utf8(out).unwrap(), r)
}
#[test]
fn ci_verifies_identity_and_exact_current_read_access() {
    let (result, _, _) = verify_result(vec![
        native("SERVICE_ACCOUNT", USER, ACCOUNT),
        Output::success(format!(r#"[{{"id":"{VAULT}"}}]"#)),
    ]);
    assert!(result.is_ok());
}
#[test]
fn replaced_token_identity_is_rejected() {
    let (result, _, _) = verify_result(vec![native("SERVICE_ACCOUNT", VAULT, ACCOUNT)]);
    assert!(result.is_err());
}
#[test]
fn revoked_or_unreadable_native_identity_is_rejected() {
    let (result, _, _) = verify_result(crate::runner::fake::failed_read(1).collect());
    assert!(result.is_err());
}
#[test]
fn incomplete_provider_metadata_is_rejected() {
    let (result, _, _) = verify_result(vec![
        native("SERVICE_ACCOUNT", USER, ACCOUNT),
        Output::success("{\"partial\":[]}"),
    ]);
    assert!(result.is_err());
}
#[test]
fn disabled_vault_is_rejected() {
    let (result, _, _) = verify_result(vec![
        native("SERVICE_ACCOUNT", USER, ACCOUNT),
        Output::success("[]"),
    ]);
    assert!(result.is_err());
}
#[test]
fn native_extra_vault_is_rejected() {
    let (result, _, _) = verify_result(vec![
        native("SERVICE_ACCOUNT", USER, ACCOUNT),
        Output::success(format!(r#"[{{"id":"{VAULT}"}},{{"id":"{USER}"}}]"#)),
    ]);
    assert!(result.is_err());
}
#[test]
fn native_queries_never_put_the_token_in_argv_or_public_output() {
    let (_, out, r) = verify_result(vec![
        native("SERVICE_ACCOUNT", USER, ACCOUNT),
        Output::success(format!(r#"[{{"id":"{VAULT}"}}]"#)),
    ]);
    assert!(
        !out.contains(TOKEN)
            && r.calls
                .borrow()
                .iter()
                .all(|c| !c.args.iter().any(|a| a.contains(TOKEN)))
    );
}
#[test]
fn metadata_queries_use_only_supported_read_commands() {
    let (_, _, r) = verify_result(vec![
        native("SERVICE_ACCOUNT", USER, ACCOUNT),
        Output::success(format!(r#"[{{"id":"{VAULT}"}}]"#)),
    ]);
    assert!(
        r.calls
            .borrow()
            .iter()
            .all(|c| c.args == ["whoami", "--format", "json"]
                || c.args == ["vault", "list", "--format", "json"])
    );
}
#[test]
fn issuance_proof_never_claims_delivery_or_native_credential_expiry() {
    let (_, out, _) = verify_result(vec![
        native("SERVICE_ACCOUNT", USER, ACCOUNT),
        Output::success(format!(r#"[{{"id":"{VAULT}"}}]"#)),
    ]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (
            v["reader_grants"]["delivery"].as_str(),
            v["reader_grants"]["credential_expiry"].as_str()
        ),
        (Some("not_verified"), Some("not_verified"))
    );
}
#[test]
fn existing_receipts_are_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipt.json");
    std::fs::write(&path, "approved").unwrap();
    assert!(save(&path, &receipt()).is_err());
}

#[test]
fn an_invalid_receipt_never_exposes_an_arbitrary_input_file_hash() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipt.json");
    std::fs::write(&path, TOKEN).unwrap();
    let mut out = Vec::new();
    let _ = verify(
        &fleet(),
        "test",
        &path,
        &"0".repeat(64),
        &SecretValue::new(TOKEN.into()),
        &FakeRunner::default(),
        true,
        &mut out,
    );
    let out = String::from_utf8(out).unwrap();
    assert!(!out.contains(TOKEN) && !out.contains(&digest(TOKEN.as_bytes())));
}

#[test]
fn adding_keys_in_an_existing_vault_does_not_change_reader_authority() {
    let before = fleet();
    let mut after = before.clone();
    let product = after.products.get_mut("app").unwrap();
    product
        .keys
        .insert("ANOTHER_KEY".into(), product.keys["KEY"].clone());
    assert_eq!(
        contract(&before, "test").unwrap(),
        contract(&after, "test").unwrap()
    );
}

#[test]
fn a_different_environment_cannot_reuse_the_receipt() {
    let r = receipt();
    let b = bytes(&r);
    let mut expected = r.contract.clone();
    expected.environment = "production".into();
    assert_eq!(
        validate(&expected, &b, &digest(&b), r.issued_at).unwrap_err(),
        "contract_mismatch"
    );
}

#[test]
fn a_different_role_cannot_reuse_the_receipt() {
    let mut r = receipt();
    let expected = r.contract.clone();
    r.contract.role = "deploy".into();
    let b = bytes(&r);
    assert_eq!(
        validate(&expected, &b, &digest(&b), r.issued_at).unwrap_err(),
        "contract_mismatch"
    );
}

#[test]
fn an_unknown_receipt_field_is_not_ignored() {
    let r = receipt();
    let mut value = serde_json::to_value(&r).unwrap();
    value["extra_authority"] = true.into();
    let b = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        validate(&r.contract, &b, &digest(&b), r.issued_at).unwrap_err(),
        "receipt_invalid"
    );
}

/// Actual receipt/save/report/frame serializers, with a private fixed clock and native
/// fake metadata only. Opt-in export writes public metadata, never the fake token.
#[test]
fn consumer_wire_golden_uses_actual_rust_serializers_and_fake_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipt.json");
    let golden_fleet = fleet_for("staging-worker");
    let expected = contract(&golden_fleet, "staging-worker").unwrap();
    let issuer = FakeRunner::new(vec![
        native("SERVICE_ACCOUNT", USER, ACCOUNT),
        Output::success(format!(r#"[{{"id":"{VAULT}"}}]"#)),
    ]);
    let mut issued = issued(&expected, &SecretValue::new(TOKEN.into()), &issuer).unwrap();
    issued.issued_at = 1_800_000_000;
    issued.not_after = issued.issued_at + LIFETIME;
    let sha = save(&path, &issued).unwrap();
    let receipt_bytes = std::fs::read(&path).unwrap();
    let mut body = Vec::new();
    let runner = FakeRunner::new(vec![
        native("SERVICE_ACCOUNT", USER, ACCOUNT),
        Output::success(format!(r#"[{{"id":"{VAULT}"}}]"#)),
    ]);
    let success_result = verify_at(
        &golden_fleet,
        "staging-worker",
        &path,
        &sha,
        &SecretValue::new(TOKEN.into()),
        &runner,
        true,
        &mut body,
        1_800_000_060,
    );
    success_result.unwrap();
    let success = crate::json::finish(&body, Ok(()), false);
    let mut failed_body = Vec::new();
    let rejected = FakeRunner::new(vec![native("HUMAN", USER, ACCOUNT)]);
    let failed_result = verify_at(
        &golden_fleet,
        "staging-worker",
        &path,
        &sha,
        &SecretValue::new(TOKEN.into()),
        &rejected,
        true,
        &mut failed_body,
        1_800_000_060,
    );
    let error = failed_result.unwrap_err();
    let invocation = crate::cause::Invocation::from_cli(&[
        "opv".into(),
        "access".into(),
        "staging-worker".into(),
        "--verify-reader".into(),
        "--grant-receipt".into(),
        "receipt.json".into(),
        "--grant-receipt-sha256".into(),
        sha.clone(),
        "--json".into(),
    ]);
    let failure = crate::json::finish_with(&failed_body, Err(&error), false, &invocation, false);
    let metadata = serde_json::to_vec_pretty(&serde_json::json!({
        "synthetic": true, "receipt_sha256": sha,
        "contract_sha256": issued.contract_sha256,
        "account_id": ACCOUNT, "environment": "staging-worker", "role": "ci_reader",
        "vault_ids": [VAULT], "service_account_id": USER, "checked_at": 1_800_000_060u64
    }))
    .unwrap();
    let code = crate::cause::codes::table()
        .into_iter()
        .find(|row| row.code == "reader_grants_unverified")
        .unwrap();
    let error_row = format!(
        "| `{}` | {} | {} | {} | {} |\n",
        code.code,
        code.exits
            .iter()
            .map(i32::to_string)
            .collect::<Vec<_>>()
            .join("/"),
        code.retry
            .iter()
            .map(|r| r.as_str())
            .collect::<Vec<_>>()
            .join("/"),
        code.human_required
            .iter()
            .map(|h| if *h { "yes" } else { "no" })
            .collect::<Vec<_>>()
            .join("/"),
        code.meaning.replace('|', "\\|")
    );
    let outputs = [
        ("reader-error-row.txt", error_row.into_bytes()),
        ("receipt.json", receipt_bytes),
        ("success.json", success),
        ("failure.json", failure),
        ("metadata.json", metadata),
    ];
    if let Some(destination) = std::env::var_os("OPV_304_CONSUMER_GOLDEN_DIR") {
        std::fs::create_dir_all(&destination).unwrap();
        for (name, bytes) in &outputs {
            std::fs::write(Path::new(&destination).join(name), bytes).unwrap();
        }
    }
    let expected: [&[u8]; 5] = [
        include_bytes!("../../tests/fixtures/reader_grants/reader-error-row.txt"),
        include_bytes!("../../tests/fixtures/reader_grants/receipt.json"),
        include_bytes!("../../tests/fixtures/reader_grants/success.json"),
        include_bytes!("../../tests/fixtures/reader_grants/failure.json"),
        include_bytes!("../../tests/fixtures/reader_grants/metadata.json"),
    ];
    assert!(
        outputs
            .iter()
            .zip(expected)
            .all(|((_, bytes), expected)| bytes.as_slice() == expected
                && !String::from_utf8_lossy(bytes).contains(TOKEN))
    );
}

#[test]
fn issuance_requires_actual_native_vault_ids_not_a_name_shaped_as_an_id() {
    let c = contract(&fleet(), "test").unwrap();
    let r = FakeRunner::new(vec![
        native("SERVICE_ACCOUNT", USER, ACCOUNT),
        Output::success(format!(r#"[{{"id":"{USER}","name":"{VAULT}"}}]"#)),
    ]);
    assert!(issued(&c, &SecretValue::new(TOKEN.into()), &r).is_err());
}
