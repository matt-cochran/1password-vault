# Secret Sync CLI — CONOPS, Functional Requirements, and Implementation Notes

## 1. Purpose

This document defines the initial concept of operations and requirements for an open-source Rust CLI that synchronizes secrets from **1Password** into runtime targets, with **Fly.io** as the first supported target.

The tool is intentionally **not** a secrets manager. It does not store secrets, provide a server, manage users, implement encryption, or replace 1Password. Its role is orchestration:

> Resolve secrets from a trusted source, safely inject them into a local process or synchronize them to a runtime target.

Initial scope:

- 1Password is the canonical source of truth.
- Local development uses `op://` secret references and process injection.
- Fly.io is the first deployment target. Since v0.3, Azure, AWS and GCP are targets too (FR-28 to FR-33).
- CI/CD must support unattended, least-privilege operation.
- Secret values must never be persisted by the CLI.

---

# 2. CONOPS

## 2.1 Operating Model

The CLI sits between 1Password and consumers of secrets.

```text
                 1Password
              canonical source
                    │
             op:// references
                    │
              ┌─────▼─────┐
              │    opv    │
              │   Rust    │
              └─────┬─────┘
                    │
          ┌─────────┴─────────┐
          │                   │
          ▼                   ▼
   local process          Fly.io Secrets
     environment               │
                               ▼
                          Fly Machines
```

The repository contains only secret references and deployment configuration.

```text
secrets.toml          safe to commit
op:// references      safe to commit
secret values         never committed
plaintext .env        not required
```

## 2.2 Primary Users

### Developer

A developer wants to run an application locally using secrets stored in 1Password without maintaining plaintext `.env` files.

Example:

```bash
opv run dev -- dotnet run
```

The CLI validates configuration and delegates secret resolution to the 1Password CLI. The child process receives secrets through its environment.

### Operator

An operator wants to inspect whether Fly.io secrets would change before applying them.

```bash
opv fly plan prod
```

No secret values are printed.

### CI/CD Pipeline

A deployment workflow uses a restricted 1Password service account and Fly API token.

```bash
opv fly sync prod --deploy
```

The command must:

- require no interactive input;
- use read-only 1Password access;
- transmit secret values only through memory/stdin;
- avoid deployment when the resulting Fly secret state is unchanged.

## 2.3 Source of Truth

1Password is authoritative for secret values.

The CLI must not create an independent secret database or state store.

A committed configuration file maps environment variable names to 1Password references.

Example:

```toml
[environments.dev.secrets]
DATABASE_URL = "op://myapp-dev/database/url"
STRIPE_KEY   = "op://myapp-dev/stripe/secret"

[environments.prod.fly]
app = "myapp-production"

[environments.prod.secrets]
DATABASE_URL = "op://myapp-prod/database/url"
STRIPE_KEY   = "op://myapp-prod/stripe/secret"
JWT_KEY      = "op://myapp-prod/application/jwt"
```

## 2.4 Secret Ownership

The CLI must distinguish between secrets it owns and secrets managed by other systems.

By default, synchronization must **not delete** unconfigured Fly secrets.

Deletion must require explicit authorization.

Example:

```bash
opv fly sync prod --prune
```

Preferably, ownership is declared explicitly:

```toml
[environments.prod.fly]
app = "myapp-production"
managed = [
  "STRIPE_KEY",
  "JWT_KEY",
  "OPENAI_API_KEY"
]
```

Only explicitly managed secrets may be deleted.

---

# 3. Functional Requirements

Requirements are numbered in the order they were adopted: FR-1 to FR-19 in v0.1, FR-20 to FR-27 in v0.2 (single-app adopters, diagnostics, install script), FR-28 to FR-33 in v0.3 (multi-cloud targets, adopted after an FMECA review; deferred items in §8), FR-34 to FR-36 in v0.4 (local development, issues #52 to #54), and FR-37 to FR-45 in v0.5 (plug-in providers, Kubernetes, named stores, sign-in and deploy credentials, plan ids, provenance, self-healing conventions, configuration in 1Password, shared keys). FR-56 to FR-60 (v0.7: named targets, access boundaries, per-placement evidence, access per boundary, one way only) were adopted on 2026-10-14 with no backward compatibility: where they change an earlier requirement, that requirement's text is amended in place and the old behaviour is removed, not kept beside the new one (FR-60). Each later group keeps every FR and SR before it, as amended.

## FR-1 — Configuration

The CLI shall load its configuration from a repository-local file named `secrets.toml` or, since 0.5.0, from a project manifest in 1Password holding the same TOML (FR-44). The schema is the same in both homes. In the manifest the TOML is the one fenced `toml` code block of its Markdown notes, after an "opv managed configuration" heading that tells a person opening the item what it is and that it holds no values; opv reads only the block (notes without one are read whole) and an edit replaces only the block's contents.

The configuration shall support:

- named environments;
- secret-name to `op://` reference mappings;
- Fly application name;
- optional managed-secret ownership;
- products, per-key kind, rules, guidance and immutability (fleet profile, §10);
- one or more products, each with its keys (the simple profile of v0.2, FR-20, was removed in 0.7.0);
- future extension to additional secret sources and targets.

Since v0.2: when `--config` is not given, the file is found by walking up parent directories (FR-25). Since 0.5.0 the file is optional: discovery also finds the project's manifest in 1Password (FR-25, FR-44).

Configuration shall never contain secret values.

## FR-2 — Configuration Validation

The CLI shall validate configuration before performing secret operations.

Validation shall include:

- duplicate secret names;
- malformed `op://` references;
- missing required Fly configuration;
- invalid managed-secret declarations;
- references to undefined environments.

Validation failures shall occur before any target mutation.

A configuration error names the file (or manifest), line, column, field and problem, never the offending line or any other text of the file (SR-1): a values file given as the configuration by mistake (a `.env` through `--config`, `OPV_CONFIG`, `config import --file` or `config check --file`) must not print a value, in text or in `error.detail` of `--json`. Quoted values in parser messages (`invalid type: string "…"`) are dropped too.

## FR-3 — Diagnostics

The CLI shall provide:

```bash
opv doctor
```

The command shall verify:

- configuration validity;
- presence of the `op` CLI;
- 1Password authentication;
- presence of each target CLI the environments use (`flyctl`, `az`, `kubectl`) and its sign-in;
- minimum supported dependency versions where relevant.

The command shall not resolve or print secret values unless necessary to verify access.

Decided in v0.4: `doctor --env <environment> [--product <product>]` checks only what that scope needs; an environment without a target needs no deployment CLI. Every `doctor` run on Linux and macOS also reports whether `op` can start a local child (FR-36).

Decided in v0.5 (UX review P6, P18): `doctor --env` makes the environment's one item read by IDs (FR-13) and evaluates the selected keys as `check` does, reporting names, counts and states only, so it is never all clear when `check` would fail. Unscoped `doctor` reads no item. `doctor --json` prints `{schema_version: 1, ok, config_source, checks: [{name, status, detail, next, do}], next, do}`.

## FR-4 — Local Process Execution

The CLI shall provide:

```bash
opv run <environment> -- <command> [args...]
```

The command shall:

1. load the selected environment;
2. construct the required secret-reference environment;
3. delegate resolution to the 1Password CLI where practical;
4. start the requested child process;
5. propagate the child's exit code.

The CLI shall not write resolved secrets to disk.

Decided in v0.4: before delegating, `run` removes every declared key name from the inherited environment and adds only the selected references (FR-35).

Decided in 0.17.3 (#264, D4-B): the one exception is a name declared only as `source = "infrastructure"`. opv never holds that value and the parent environment is its only carrier, so `run` keeps it as given and prints one names-only note; a name any product stores is still cleared.

## FR-5 — Fly Plan

The CLI shall provide:

```bash
opv fly plan <environment>
```

Since v0.4 the command is `opv plan <environment>` (FR-28); the `fly` form is removed.

The command shall produce a human-readable synchronization plan without exposing secret values.

The plan should classify keys as:

- managed;
- new;
- potentially changed;
- removed from configuration;
- unmanaged on Fly.

Where Fly exposes sufficient metadata or digests, the CLI should use that metadata to improve change detection.

Decided in v0.1.0: Fly digests cannot be computed locally, so a desired key that is already on Fly is shown as "potentially changed"; real change detection happens in `fly sync` (§6.4). A key removed from the configuration is no longer declared, so it is neither reported nor pruned; unset it manually. Unmanaged names on Fly are only counted.

Decided in v0.5 (FR-31): a pinned store that can read its values back (Azure Key Vault) is read once per ready secret it lists, and the value compared exactly in constant time, so `plan` shows "unchanged" or "changed" and `status` "present" or "would change" for it. Fly is unchanged.

Decided in v0.5 (CLI UX pass 2, H4/H5): `status` and `plan` share one TARGET vocabulary on every provider: `new`, `same`, `changed`, `unknown` (Fly: the value cannot be compared; this replaces "potentially changed"), `pending`, `held`, `extra` (on the target, not desired here), `drift` and `n/a` (config, or skipped and absent). Problem rows (missing, wrong kind, failed) are listed first, each with its full reason and a link to its 1Password item (H1). `opv help states` defines each word. The FR-21 JSON `state` and `target` values are unchanged; the document gains `changes` (`none`/`some`/`unknown`) and `open_url` on blocking rows.

## FR-6 — Fly Synchronization

The CLI shall provide:

```bash
opv fly sync <environment>
```

Since v0.4 the command is `opv sync <environment>` (FR-28); the `fly` form is removed (also for `--deploy`, FR-7).

The command shall:

1. validate configuration and authentication;
2. resolve the configured 1Password secret references (in CI, by reading each configured item once, by ID; see FR-13);
3. transmit values to Fly without command-line arguments or plaintext files;
4. stage the resulting Fly secrets;
5. determine whether the effective Fly secret state changed;
6. report the result without exposing values.

The command shall be deterministic and suitable for CI.

## FR-7 — Fly Deployment

The CLI shall support:

```bash
opv fly sync <environment> --deploy
```

When `--deploy` is provided, the CLI shall deploy staged secret changes only when necessary.

If no effective secret change occurred, it shall avoid an unnecessary Fly deployment/restart.

## FR-8 — Pruning

The CLI shall never delete Fly secrets by default.

Pruning shall require:

```bash
--prune
```

Pruning shall apply only to secrets explicitly owned by the CLI.

If ownership is not declared, pruning should fail safely rather than infer ownership.

In the fleet profile (§10) the managed set is derived from the declaration: every name produced by the target naming template for a declared key. Names outside that set (for example values staged by other automation) are never pruned.

Decided in v0.1.0: every declared key's rendered name must be unique within an environment's template, whichever environments the keys are declared for (otherwise one run could stage and prune the same name); a name staged by a run is never pruned by it; and an immutable key (FR-16) is never pruned. It is reported as "held (immutable), not pruned", and releasing it takes `--prune --prune-immutable <product>/<key>` (repeatable, validated before any call). Two environments may not share the same Fly app and naming template.

Prune scope: only template names of declared keys that are not desired in this environment. A key removed from the configuration is outside the managed set and is never pruned.

## FR-9 — Non-Interactive Operation

Commands used by CI shall not prompt for input.

Automation commands require explicit flags for confirmation and never fall back to prompts. The owner-only `setup` and `login` commands (FR-40) are explicit interactive entry points: they require a terminal, refuse CI and service-account/Connect authentication, and do not deploy or prune.

CI behavior must be predictable from arguments and configuration alone.

## FR-10 — Exit Codes

The CLI shall use stable exit codes for at least:

- success;
- configuration error;
- authentication error;
- source resolution error;
- target communication error;
- denied destructive operation;
- child-process failure.

Final assignments (a public contract from v0.1.0):

| code | meaning |
|---|---|
| 0 | success |
| 2 | configuration error, and command-line usage error |
| 3 | dependency (`op` or the target CLI missing or unusable, including a Windows `op.exe` used for `run` under WSL) |
| 4 | source (1Password) |
| 5 | target (Fly, Azure, Kubernetes) |
| 6 | policy: refused (blocking keys, a refused value, a denied destructive operation, a missing `--confirm`, a stale `--expect-plan`, a command that needs the user's terminal) |
| 7 | authentication (1Password or the target, deploy credentials included) |
| 8 | findings (`status`, `plan` or `check` found blocking keys) |
| 9 | outcome unknown, or a provider did not answer (NR-2, NR-28); safe to re-run (since 0.5.0) |
| 130 / 143 | interrupted by SIGINT / SIGTERM (NR-12); safe to re-run (since 0.5.0) |

Since 0.5.0 a stable `error.code` names the cause within each category in `--json` (FR-22, `opv schema`).

`run` exits with the child's own exit code. A closed stdout (`status | head`) does not change the result.

## FR-11 — Dry-Run Safety

Planning commands shall not mutate Fly or any other target.

1Password is read-only for service accounts, Connect and CI. A run by a signed-in person may tidy the item's layout, never its meaning, as FR-43 describes; values are never deleted.

No read-only operation shall write metadata such as "last synchronized at" back to 1Password. (The FR-43 convention marker is a version number written once, with a layout fix, never a timestamp.)

## FR-12 — Extensible Source/Target Model

The internal design shall permit future sources and targets without coupling core synchronization logic to 1Password or Fly.

Decided in v0.3 (2026-10-08): the target side is two ports, `SecretStore` and `Runtime` (FR-28). A target is one of each; Fly implements both. The design and its argument are in `docs/design/multi-cloud-targets.md`.

Possible future targets include:

- Kubernetes Secrets;
- Cloudflare;
- Docker/Compose;
- other deployment platforms.

Possible future sources may be supported only if they preserve the project's security model.

## FR-13 — Whole-Item Reads

In CI, the CLI shall read each configured 1Password item once per run, by vault ID and item ID, and serve every key from that in-memory copy. It shall not look items up by title or resolve one reference per key.

Reason: service-account rate limits. On 1Password Families/Teams a token gets 1,000 reads per hour and the whole account 1,000 (Families) or 5,000 (Teams) requests per 24 hours. A fleet release must cost a handful of requests, not one per key.

Measured (D0 spike): a cold whole-item read by vault ID and item ID costs 2 requests; `op` caches by default on UNIX, so a repeat read costs 0. CI should set `OP_CACHE=false` to see the worst case.

Local commands (`run`) may resolve per-reference through `op run`; they use the person's desktop-app session, not a service account.

Since 0.5.0 (FR-43) `run` also makes this one read first, to find fields that are not where the convention puts them. A tidy by a signed-in person adds a check read before its one edit and a verifying read after it; a service account never tidies, so CI keeps one read per environment.

Since v0.2: `init` (FR-23) looks a vault and an item up by title once, at dev time, to write their IDs into `secrets.toml`. The exception is limited to the `init` command: title lookup must be unreachable from `fly sync`, `status`, `fly plan`, `run` and `config export` (and `explain`, which reads only the configuration).

## FR-14 — Field Kinds

Each declared key has a kind, `secret` or `config`. In 1Password the field type normally records it: concealed = secret, text = config. The declared kind decides how a key is delivered; the field type does not block.

Decided in v0.5 (owner, final review I1): a config key stored in a concealed field is accepted and delivered as a plain value; opv never prints its value (`config export` shows `<concealed in 1Password>`; `status`, `plan` and every other output name the key only), and `status` warns about it once. A secret stored in a text field is accepted and delivered as a secret. There is no `wrong kind` finding: neither case is refused by `sync` or `config export`.

## FR-15 — Declarative Validation Rules

Each declared key may carry rules, evaluated after resolution and before any target mutation. Rules are generic and data-driven; the CLI has no product-specific code. Initial rule set:

- `nonempty`, single line, maximum length (always on);
- `prefix`, `not_prefix`, `regex`, `enum`;
- `base64_bytes = N`, `hex_bytes = N`;
- `email_list`, `https_url`;
- `prefix_by_mode` (for example Stripe `sk_test_` vs `sk_live_` chosen by a declared mode);
- `refuse_in = [<environment>]` (a key that must not exist in an environment): evaluated before anything else, so a non-empty field in a refused environment is a blocking `refuse_in` failure even though the key is not otherwise expected there; the environments must be defined and must not also be listed in `environments`;
- named transforms with a fixed output format (for example a SigNoz ingestion header). v0.1.0 ships `transform = "signoz_ingestion_header"`; since v0.2, it is replaced by the generic `ensure_prefix` and `pattern` rules, with the old name kept as a deprecated alias for one release (FR-24). Removed in 0.4.0. v0.1.1 adds `transform = "pem_private_key"`, which stays: it validates and normalises a standard format (any PEM private key), not one vendor's convention.
- identity rules (0.19.0): `age_identity = true`, an age X25519 identity (#293), and `ssh_ed25519 = true`, an unencrypted OpenSSH Ed25519 private key (#294, design `ssh-signing-key.md`). An `ssh_ed25519` value is multi-line and staged byte-exact: no transform, line-shape or `ensure_prefix` rule applies; it is delivered through the file channel (`file = "<path>"`). The two may not be combined (`config_invalid`). Both are generate recipes (`source = "generated"`, `opv propose generate`, a provision set's `generate = "rules"`); generation prints only the public half (the `age1…` recipient, or the `ssh-ed25519` key and its `SHA256:` fingerprint), never the private key.

Rule failures name the key and the rule, never the value.

Target limits count as rules too: `status` and `fly plan` check each ready secret against the Fly import rules (`fly-name-invalid`, `import-newline`, `import-hash-after-odd-quotes`, `import-line-too-long`, `import-invalid-utf8`, `import-duplicate-name`) and show a refusal as a failing rule, so they never show green for a value `fly sync` would refuse. The maximum length is 59 000 bytes, below the 60 000-byte import line limit.

## FR-16 — Immutable Keys

A key may be declared `immutable` (encryption keys, session-signing keys: changing them makes data unreadable or signs everyone out). For an immutable key, `fly sync` stages a value only when the name is absent on the target. Changing it requires `--rotate <product>/<key>`; otherwise a difference is reported and not staged.

Under stage-and-compare (§6.4) the value cannot be compared locally, so an immutable key present on Fly is reported as "held" and left alone; `--rotate` stages it.

## FR-17 — Status

The CLI shall provide:

```bash
opv status <environment>
```

One row per product × key: declared, saved, missing, extra (in the item but not declared), failing rule, and target state (present, absent; "would change" is not produced, because digests cannot be compared locally, see §6.4). Names only. Non-zero exit when anything is missing or failing, so it can run as a scheduled drift check. For missing keys it prints the declared guidance text.

Decided in v0.5 (H1, H11): target words follow the shared vocabulary under FR-5's plan decisions; each missing or failing row also prints `open:` with 1Password's private item link (account UUID and sign-in host from `op whoami`, vault and item IDs; never a value) and the section and field to fix, and `opv open <[product/]KEY>` opens it. `opv status` without an environment reads every environment, run-only ones included (one item read each, FR-13), and takes `--product`, `OPV_PRODUCT` and `--json`. With `$GITHUB_STEP_SUMMARY` set, `status`, `plan` and `sync` append a names-and-states Markdown summary (H8; no value, reason or link).

## FR-18 — Config Export

The CLI shall provide:

```bash
opv config export <environment> --json
```

It prints the config-kind values only, as non-secret JSON for deployment tooling to render. It refuses to run if any declared config key is stored as a secret, or any secret as config. There is still no command that prints secret values.

## FR-19 — Item Skeleton

The CLI shall provide:

```bash
opv item skeleton <environment>
```

It creates or completes each of the environment's boundary items (FR-57): every declared section and field, with the right type and empty value, without changing existing values. This noninteractive command writes empty fields and needs a write-capable identity; owner-guided `setup` is the separate explicitly interactive write path described in FR-9 and SR-5. Since 0.5.0 every command run by a signed-in person tidies the layout itself (FR-43), so `item skeleton` is rarely needed; under a service account or in CI, `sync`, `plan`, `status` and `config export` stay read-only.

## FR-20 — Simple Profile (removed in 0.7.0)

Removed by owner ruling 2026-10-14 (FR-60, one way only). A project with one app is a configuration with one product, written exactly like any other: `[products.<name>.keys.<KEY>]`, a boundary per environment (FR-57) and a named target (FR-56) whose template is `{KEY}` when the app expects bare names:

```toml
[environments.prod.targets.web]
# deploy target; added by opv target add
fly.app = "myapp-production"
fly.secret_name = "{KEY}"          # the app reads DATABASE_URL, not FLEET__WEB__DATABASE_URL

[products.web.keys.DATABASE_URL]
kind = "secret"
environments = ["prod"]
```

- `[profile]` and `profile.kind` no longer exist; a configuration that sets them, or a top-level `[keys]` table, fails at load with a configuration error that shows the `[products.<name>.keys.<KEY>]` form (FR-60). There is no conversion.
- Keys live in their product's section of the boundary item (FR-43); unsectioned fields are not keys. `modes` are per product. `from` always names `<product>/<KEY>`.
- Output always carries the product (PRODUCT column, JSON `product` never null).
- The managed set was and stays the declared keys' rendered names (FR-8), so a `{KEY}` template never claims another tool's names; adding a second product to a `{KEY}` target is a name collision at load (FR-30) that names both keys and the two ways out: a `{PRODUCT}` template, or a target of its own for the new product.
- Product names describe the app's role (`web`, `api`, `worker`); `opv init` asks for one and does not suggest the project name, so titles read `myapp-web-prod`, not `myapp-myapp-prod`.

## FR-21 — Machine-Readable Status and Plan

The CLI shall accept `--json` on `status` and `fly plan`:

```bash
opv status <environment> --json
opv fly plan <environment> --json
```

stdout carries one JSON document with a top-level integer `schema_version` (1 in v0.2). Adding a field keeps the version; renaming or removing a field, or changing its meaning, increments it. The document is meant for the scheduled drift check (FR-17).

Acceptance:

- The document contains names, states and counts only (value lengths are metadata about values, and guidance belongs in `explain`, FR-22): environment, product and key names, kind, row state (saved, missing, extra, failing rule, held, present, absent, would stage, would prune), the name of a failing rule, Fly names, and totals. It contains no value, no value fragment, no value length and no guidance text.
- Exit codes are unchanged (FR-10): with blocking findings the command still exits 8, and an error still exits with its category. An error before the document is produced is reported on stderr as text; stdout then carries no partial document.
- Without `--json` the human output is unchanged.

Constraints kept: SR-1, SR-2, FR-10, FR-11 (both commands stay read-only), §6.8.

## FR-22 — Next Step and Explain

`doctor` shall end with one "Next step" line that names the first failing check and the exact safe command that addresses it (for example `opv item skeleton staging`, or the existing re-run hint), or says that nothing is pending. It is text, never a prompt (FR-9).

The CLI shall provide:

```bash
opv explain <product>/<key> [--env <environment>]
```

`--env` may be omitted when the configuration declares exactly one environment. For each environment the key is declared for, or only the one named by `--env`, it prints the `op://` reference, the field kind, the Fly name, the declared rules, `immutable`, and `guidance`, plus the `op` command a person can run to inspect the field in their own terminal: `op item get <item_id> --vault <vault_id>`, without `--reveal`.

Acceptance:

- `explain` never emits a value or a value fragment, including length, prefix or position. It reads only the configuration; it makes no 1Password or Fly call.
- The printed `op` command never contains `--reveal`.
- An undeclared key, product or environment is a configuration error (exit 2).
- `explain` is not a `secret get` (§5).

Constraints kept: SR-1, SR-2, §5 (no command prints secret values), FR-9, FR-11.

### Failure reasons

A rule failure (FR-15) shall also carry a **reason**: one string from a fixed, closed set defined
per rule in code, describing the value's shape and never its content. `status`, `fly plan`,
`fly sync` and `--json` (FR-21) print it after the rule name, for example
`journeeze/GITHUB_APP_PRIVATE_KEY: failed transform (BEGIN/END labels differ)`. For
`pem_private_key` the set is: `no BEGIN/END markers`, `BEGIN/END labels differ`,
`not a private key`, `encrypted key`, `more than one PEM block`, `body is not base64`,
`not a key structure`. Other rules get reasons where useful (for example `prefix`:
`wrong prefix for mode <mode>`, naming the expected prefix from the configuration and never the
actual one).

Acceptance:

- Every reason is a compile-time constant or is built only from configuration, never from the value.
  A test feeds marker values through every failure path and asserts no marker byte appears in
  any output.
- No reason includes a length, a position, a character, an actual prefix or a label read from
  the value.
- The rule name stays the stable identifier: a reason may be added or reworded in a minor release;
  `--json` carries it as a separate `reason` field next to `rule`.

## FR-23 — Init

The CLI shall provide:

```bash
opv init <environment> [--vault <name>] [--item <name>] [--target <provider> --<provider>-<field> <value> …] [--force]
opv init <environment> [--vault <name>] [--item <name>] --add-env [--target …]
opv add <[product/]KEY> --kind secret|config [--env <env> …] [--rule <name>[=<value>] …] [--guidance <text>] [--immutable]
```

Since 0.5.0: `--vault` defaults to `<project>-<env>` and `--item` to `<project> · <env> values` (project: `--project`, else the repository's name, else the directory's), so `opv init <env>` alone sets up a new project and the values item reads apart from the manifest `opv · <project>` (found in a live onboarding run: two notes, `demo-app` and `opv · demo-app`, with nothing saying which held the values). Every `Next:` that starts a project is the runnable `opv init dev`.

Since 0.5.0 (H2, H3): the target section is written for every provider from its own `init` fields (`Provider::init_fields` and `Provider::init_section`), so a new provider adds its options without core or CLI changes; `--target` may be omitted when the options name one provider, and `--fly-app` is the Fly provider's `app` option. Nothing is looked up. `--add-env` adds one environment to an existing file (found like every other command's), and adds it to every declared key whose field the item has; an existing environment is refused. `add` declares a key (or adds environments to a declared one) without a 1Password call. Both edit the file in place, keeping comments and order, validate the edited text with the same loader before writing (a name colliding on any target is refused), and write atomically (temporary file in the same directory, then a rename).

It is a dev-time helper that writes a starter `secrets.toml`. It resolves the vault and item titles to IDs (exact title match; zero or several matches is an error), reads the item once, and writes the configuration: the environment with `vault_id`, `item_id` and `fly.app`, and one declared key per field, with its kind taken from the field type (concealed = secret, text = config, FR-14). Since 0.7.0 (FR-20 removed, FR-60) each section becomes a product and unsectioned fields become keys of the one product `--product <name>` names (required when the item has unsectioned fields); a target gets the template the person passes, `{KEY}` included; an item that mixes sectioned and unsectioned fields is an error that names both shapes; `init` never guesses. Rules and guidance are left for the person to add.

`init` is the second 1Password-adjacent command after `item skeleton` (FR-19). It reads by title only to resolve IDs; since 0.5.0 (FR-43), for a signed-in person it creates a missing vault or item and tidies the item it declared.

Acceptance:

- Titles are resolved to IDs at dev time only. The FR-13 exception is limited to the `init` command: title lookup is unreachable from `fly sync`, `status`, `fly plan`, `run` and `config export`, and from the CI read path, which stay by vault ID and item ID (FR-13).
- `init` reads the item but writes only names and kinds. Values are never deserialized into opv types (the field struct has no `value` member; the raw `op` output stays in a zeroizing buffer, SR-2, SR-8), and no value reaches disk or output (SR-1, SR-4).
- If the target file exists, `init` refuses (exit 2) unless `--force` is given. It never merges into an existing file.
- `init` writes to 1Password only for a signed-in person, as FR-43 describes; under a service account or in CI it writes nothing (FR-11, SR-5).
- The target options, the IDs and the field names are validated as for a hand-written file (§10.2), and the generated text is checked with the same loader before it is written. A field whose label is not a valid key name, a section whose label is not a valid product name, and a field of another type are skipped with a note that names them; nothing is ever renamed (ruling, v0.2: skipped with a note rather than failing the whole file, so one stray field does not block init).

Constraints kept: FR-11, FR-13, SR-1, SR-2, SR-3, SR-4, SR-5, SR-7.

## FR-24 — Generic Prefix Normalisation

The rule set (FR-15) shall gain:

- `ensure_prefix = "<p>"`: accepts a value with or without the prefix `<p>` and stages it with exactly one `<p>`;
- `pattern = "<regex>"` (optional, only with `ensure_prefix`): the part after the prefix must fully match the regex; a value that is only the prefix fails.

They replace `transform = "signoz_ingestion_header"`, which becomes a deprecated alias for one release (v0.2) with identical behaviour: it is equivalent to `ensure_prefix = "signoz-ingestion-key="` with `pattern = "[A-Za-z0-9._~+/-]+={0,2}"`. Identical behaviour includes the failure rule name: a value refused through the alias fails as `transform`, as in v0.1.0. Using the alias prints a deprecation warning naming the key, not the value. Removed in 0.4.0. The infra catalog's OTEL entries migrate to the new rules.

Acceptance:

- For every input, the alias and its `ensure_prefix` + `pattern` equivalent accept and refuse the same values and stage the same output.
- A failure names the key and the rule, never the value: the new rules fail as `ensure_prefix` or `pattern`, the alias as `transform`.
- The staged value is built at its final size (SR-8). After the alias is removed, the only named transform left is `pem_private_key` (a standard format, not a vendor convention).

Constraints kept: FR-15 (generic, data-driven; no product-specific code), SR-1, SR-8.

**Since 0.6.0 (#37): `pattern` merges into `regex`.**

- `regex` is checked against the value opv would stage: after `ensure_prefix` normalisation when the key has one, the value as stored otherwise. Compatible with every file that worked before: the local tidy (FR-43) already writes the prefixed form back to 1Password, so a `regex` that accepted stored values accepts the staged one.
- `regex` may now be combined with `ensure_prefix`. A value that is only the prefix still fails as `ensure_prefix` (checked first).
- **Since 0.7.0 (FR-60): `pattern` is removed.** A configuration that sets it fails at load with a configuration error naming the key, its line and column, and the equivalent rule to write instead, `regex = '<regex-escaped prefix>(?:<pattern>)'`, as a TOML string that pastes as is (never a value). The deprecation notes and `opv schema`'s `deprecated` list are removed with it.

## FR-25 — Config Discovery

When `--config` is not given, the CLI shall look for `secrets.toml` in the current directory and then in each parent directory, and use the first one found.

Since 0.5.0 (FR-44) the full order is, first match wins: `--config <file>` (or `OPV_CONFIG`); `OPV_PROJECT=<name>` (the manifest titled `opv · <name>`); a `secrets.toml` found by the walk-up (so an existing file keeps working unchanged); a one-line `.opv` file (`project = "<name>"`, optionally `account = "…"`) found by the same walk-up; the manifest whose repo tag matches the normalized `git remote get-url origin` (in a monorepo, the one whose path tag is the longest prefix of the current directory). No match is a configuration error whose `Next:` is `opv init …`; several matches are listed and `OPV_PROJECT` picks one.

Acceptance:

- The resolved path (or `manifest "opv · <name>" in vault <V> (matched …)`) is printed on stderr, unless given with `--config`.
- `--config <path>` overrides discovery; no search is done.
- Files are never merged; a `secrets.toml` further up is ignored once one is found.
- No file found is a configuration error (exit 2) naming the directory the search started from.

Constraints kept: FR-1, FR-2, FR-9. stdout is unchanged, so `config export --json` and FR-21 output stay parseable.

## FR-26 — Diagnose and Guide

When opv cannot finish, it shall say **what is wrong and the exact next command for this platform**,
instead of pointing at a tool to re-run. Each case below was hit during the first fleet
rollout (2026-10-07); each has a test.

| Situation | Detection (no value is read) | Message and exit |
|---|---|---|
| 1Password session expired or never started | after any failed `op` call, run `op whoami` (free under rate limits, D0) | "not signed in to 1Password", then `sign in: opv login <env>` (the same in every shell, FR-40), or "set OP_SERVICE_ACCOUNT_TOKEN" under CI; exit 7 (auth), not 4 |
| No 1Password account on this machine (fresh WSL or Linux) | `op account list --format json` is empty | `op account add --address <sign-in address> --email <email>`, then sign in; "type the Secret Key and password only at op's prompts, never into chat, tickets or files"; exit 7 |
| Signed in, but the item or vault is not visible to this identity | `op whoami` succeeds and the item read fails | names the vault and item IDs and the identity type (user or service account, never the identity itself) and says to grant that identity access to the vault; exit 4 |
| `op` or `flyctl` missing or untested version | existing `doctor` checks | the install command for the detected OS |
| A value fails its rule | FR-22 reasons | the reason plus the key's `guidance` |
| Clean run | n/a | a summary line: `N saved, M not yet on <target> (staged by the next sync), 0 findings` |

Acceptance:

- No failure message tells the user to run another tool "to see why" when opv can find out
  itself without reading a value.
- Every remediation string is covered by a test per detected platform (Linux, WSL, macOS,
  Windows PowerShell, CI), and each suggested command is checked to be the correct syntax
  for that shell.
- Remediation text never asks for a secret to be pasted anywhere but the owning tool's own prompt.
- Detection makes no extra 1Password item reads (FR-13). `op whoami` and `op account list`
  have no rate-limit cost.
- With the 1Password app integration, `op whoami` fails until some other command has been
  approved in the app. Before `doctor` reports "not signed in" outside CI, it makes one
  `op vault list` call (output dropped unread), which asks the app to approve as a real read
  would, and classifies again. The not-signed-in text names the app setting, except in WSL,
  where `op` cannot use the Windows app.

Constraints kept: SR-1, SR-2, FR-9 (text, never a prompt), FR-10 (stable exit categories), FR-13.

Limitation (v0.1.2): an `op` timeout and `opv run` (which passes the child's exit code through, FR-4) are not diagnosed.

## FR-27 — Install and Update Script

The repository shall ship `install.sh`, a POSIX `sh` script that installs or updates opv from
GitHub releases without npm, Homebrew or Rust:

```bash
curl -fsSL https://raw.githubusercontent.com/matt-cochran/1password-vault/main/install.sh | sh
sh install.sh [--version vX.Y.Z] [--dir <path>] [--check]
```

- **Platform detection:** `uname -s` and `uname -m` select the release asset: Linux `x86_64` /
  `aarch64` (`arm64`) → the static `*-unknown-linux-musl` binaries (this covers WSL); macOS
  `x86_64` / `arm64` → `*-apple-darwin`. On macOS, a shell running under Rosetta
  (`sysctl -n sysctl.proc_translated` = 1) gets the `arm64` binary. Anything else fails with
  the platform it detected and a link to the releases page; it never guesses. Windows is out
  of scope for `install.sh`: use the release `.exe` (or npm from v0.2.0).
- **Version:** the latest release by default, or exactly `--version`. A requested version
  that has no asset for this platform fails naming both.
- **Update:** when opv is already installed in the target directory, the script compares
  `opv --version` with the target version. It replaces the binary only when they differ,
  and prints `opv <old> → <new>`, or `opv <version> is already installed`. `--check` reports
  what would happen and changes nothing.
- **Integrity:** the binary is verified against the release's `SHA256SUMS` before anything is
  installed. When `gh` is available, it additionally runs
  `gh attestation verify <file> --repo matt-cochran/1password-vault` and fails on a mismatch.
  A checksum mismatch, or a missing `sha256sum`/`shasum`, fails closed.
- **Placement:** the default directory is `~/.local/bin`, with no `sudo`. The binary is
  downloaded to a temporary file in the target directory and moved into place only after
  verification, so an interrupted run never leaves a broken `opv`. If the directory is not
  on `PATH`, the script prints the line to add.
- It handles no secrets and never reads 1Password. Its output names versions and paths only.

Acceptance:

- A test matrix (CI, with fake `uname` and a local fixture release) covers each supported
  platform/architecture pair, Rosetta, unsupported platforms, latest versus a pinned version,
  update versus already current, `--check`, and checksum mismatch (fails, leaves any existing
  binary untouched).
- `shellcheck` passes, and the script runs under `dash` and `bash`.

## FR-28 — Targets, Ports and Routing

A target is one secret store plus one runtime:

| Cloud | Store | Runtimes |
|---|---|---|
| Fly | Fly secrets | Fly app (one adapter for both) |
| Azure | Key Vault | Container Apps, App Service |
| AWS | Secrets Manager | ECS |
| GCP | Secret Manager | Cloud Run (which covers Cloud Run functions) |

- Core logic reaches targets only through the `SecretStore` and `Runtime` ports (FR-12). `app/` and `domain/` name no target.
- Each environment declares at most one target section: `fly`, `azure`, `aws` or `gcp`. Existing `fly` sections are unchanged.
- **Routing by kind (FR-14).** A secret (concealed field) is written to the store and bound on the runtime as a reference. Config (text field) is set as a plain runtime env var, unless the environment sets `config = "store"`, which routes config like secrets. Routing a secret to plain env is not expressible. On Fly, config is not synced, as since v0.1; consumers read it with `config export`.
- `opv plan <env>` and `opv sync <env>` work for every target. `opv fly plan` and `opv fly sync` remain as aliases that print a deprecation warning for one minor release and are then removed. Removed in 0.4.0.

## FR-29 — Pinned References

Every secret reference on a cloud runtime binds an explicit store version (Key Vault versioned URI, ECS `valueFrom` ARN with a version id, Cloud Run `secret:N`, App Service versioned `SecretUri`), never "latest".

- A store write is the staging step: the running app does not see it, even on restart or scale-out.
- Rebinding to the new version, and setting config env values, is the deploy step and happens only with `--deploy` (FR-7, FR-9).
- `status` reports, per key: store value current, binding current, pending deploy, and drift (a binding to a version opv did not write). Drift is overwritten only with `--deploy`.

## FR-30 — Store Naming and Limits

- The env name comes from the target's naming template. Each store maps it to a store name with a fixed rule (Key Vault: `_` becomes `-`; Secrets Manager: `secret_prefix` plus the name; Secret Manager: unchanged; Kubernetes: lower case, `_` becomes `-`) and validates it when the configuration loads, first and last characters included (a Kubernetes name cannot end in `-`, so a key ending in `_` is refused at load with the key and its line, never at sync).
- Two keys that map to one store name are a configuration error naming both keys.
- Each store and runtime declares its value-size limits. They are checked with the rules, before any call, and a failure names the key and the limit, never the value (FR-15).

## FR-31 — Compare Before Write; Read-Modify-Write on Runtimes

- Before writing a secret, opv reads the store's current value into a redacting type and compares it in constant time. It writes only when the value differs or is missing, so an unchanged run creates no store version and reports no change.
- A runtime change reads the current service spec, changes only managed names, and sends the whole spec on stdin. Config values are never in argv (SR-3).
- The unmanaged part of the spec is fingerprinted before and after the write, and the platform's optimistic concurrency is used where it exists. A concurrent change fails with the changed paths (never values) and a "safe to re-run" exit.
- On Azure, values travel through `/dev/stdin`; on native Windows, through a named pipe only the user can open, served only to the `az` process opv started (FR-40). AWS and GCP will follow the same rule.

## FR-32 — Cloud Prune Order and Ownership

- `--prune` without `--deploy` only reports on cloud targets.
- With `--deploy`, opv unbinds the names on the runtime, waits for a healthy revision, then deletes them from the store. A store entry is never deleted while a running revision references it. On Azure the pruned name's `opv-` Container Apps secret is dropped in the same apply, and any reference left over from an interrupted run is released (`PinnedRuntime::release`) before the Key Vault delete.
- Kubernetes: every right `sync` needs is required; `doctor` fails a missing one with the exact grant and `sync` refuses in its Mutate preflight, before the first write, without the deploy-only rights. A failed collection of superseded versions after a healthy deploy is a warning, never the run's result.
- Fly (known limitation): Fly hides a name as soon as `flyctl secrets unset --stage` runs. A run interrupted between that unset and `deploy` leaves the name on the machines and the next run cannot see it; the remedy is `opv sync <env> --deploy` again or `flyctl secrets deploy`.
- After a healthy revision, superseded versions of every pinned name are collected where versions are separate objects (Kubernetes: version Secrets labelled `opv-managed=<env>` that neither the Deployment nor any ReplicaSet references); Key Vault keeps them as history. Every name is collected on every `--deploy` run, so an interrupted run's leftovers go on the next one (NR-1).
- opv tags every store entry it creates with `opv-managed=<environment>` and refuses to delete one without that tag. The declared-set rule of FR-8 still applies.
- A soft-deleted name (Key Vault soft delete, AWS recovery window) that blocks a re-create is recovered only when opv's own prune deleted it: just before deleting, opv tags the entry `opv-pruned=<env>` (keeping its other tags; if the tag cannot be set, nothing is deleted), and the deleted entry keeps that tag. A soft-deleted entry tagged `opv-managed=<env>` and `opv-pruned=<env>` is recovered, then written; any other fails with the exact recover command as its `Next:`. opv never purges. (Owner decision, 2026-10-09, after the live smoke test showed prune-then-re-add failing.)

## FR-33 — Runtime Access and Health

- Before a cloud deploy, opv checks that the runtime identity (Container Apps or App Service managed identity, ECS execution role, Cloud Run service account) can read every referenced store entry. A missing grant blocks the deploy and names the identity and the entry.
- After a deploy, opv waits for the new revision to report healthy or failed and reports the outcome with its exit category.
- `doctor` checks the cloud CLI and login, store access on managed names, and runtime-identity access, and reports an identity that can read untagged secrets as broader than needed (SR-5).

## FR-34 — Local Check

```bash
opv check <environment> [--product <product>] [--json]
```

- Reads each boundary item it needs once, by IDs (FR-13, FR-57), and reports each selected key as saved, missing, failing a rule or skipped, by name only (SR-1). Exit 8 when any key blocks (FR-10).
- Never lists, stages or deploys on a target, even when the environment has one; `--json` carries `target_checked: false`.
- With `--product`, fields in other products' sections are skipped before they are validated, so they can neither block nor fail the check.
- `--product` names one product. It may be omitted when exactly one product has keys desired in the environment, and that product is used; with several, a missing `--product` is a usage error listing them (exit 2). The same rule applies to `run` and `open`. `config export <env>` without `--product` exports every product's config values, `{product: {KEY: value}}` (source-only products and products with no config value left out); with it, only that product, and only its keys block (#188).

## FR-35 — Managed-Key Isolation in `run`

- Before starting `op run`, `run` removes from the inherited environment every key name declared in the loaded configuration (all products, all environments, mode-skipped keys included), then adds only the selected product's applicable references. Switching products in one shell never carries another product's managed key into the child.
- PATH, shell and tool context, 1Password authentication and undeclared variables stay inherited: this is managed-key isolation, not a sandbox.
- Key names that are the 1Password CLI's own environment (`PATH`, `HOME`, `XDG_CONFIG_HOME` and `OP_*`) are refused at configuration load, because removing them would break `op`.
- A runner that cannot remove variables fails closed (exit 3) instead of starting the child with stale values.

## FR-36 — Local-Only Onboarding and Diagnostics

- `opv init` without `--fly-app` writes a run-only environment (vault and item IDs only); deployment `init` is unchanged.
- On Linux and macOS, `doctor` reports `op local run`: the first `op` on PATH must be a native binary, because a Windows `op.exe` reached from WSL cannot start a Linux child. It fails a scope of environments without a target and warns otherwise, always with the remaining checks and a `Next step` line. `run` refuses such an `op` before starting anything (exit 3).
- Supported: `op` 2.40.0 or newer; WSL 2 with the Linux `op` and its own sign-in; native Linux, macOS and Windows. Automatic Windows desktop-to-Linux execution is not provided.

## FR-37 — Pluggable Providers

Every deployment provider implements one plug-in contract (`docs/design/multi-cloud-targets.md`
§11): config section parsing, name mapping and limits, ports, preflight, doctor and explain. Core
modules (`app/`, `domain/`, `config.rs` and the config modules) never name a provider; a guard test scans whole files (skipping only `cfg(test)` items) and has self-tests. Provider data (pinned environment, not-found phrases, runnable `Next:` programs) comes from each provider's `Tool`, and help, schema and error lists name providers from the registry. Adding a
provider changes no core code. Owner decision 2026-10-08.

## FR-38 — Kubernetes Target

`[environments.<env>.kubernetes]` targets a Deployment through `kubectl` with explicit
`--context` and `--namespace`. Values are stored as immutable Secrets named
`opv-<store name>-<random id>` (the id is the version, FR-29), bound through `secretKeyRef`. The id
comes from the OS RNG and is never derived from the value: a content-hash name would let anyone
who can list Secrets confirm a guessed value, so no name, label or annotation carries anything
value-derived (SR-1, SR-2). Compare-before-write reads the bound value and compares it in
constant time; an unchanged value writes nothing, and a version orphaned by a lost write is
collected after the next healthy rollout (NR-1); the Deployment is updated with its
`resourceVersion` (optimistic concurrency, FR-31); health is the rollout status (FR-33); old
Secrets are pruned only after a successful rollout (FR-32). Design: §12 of the multi-cloud design.

## FR-39 — Named Stores and Cross-Provider Bindings

Stores can be declared once as `[stores.<name>]` and referenced by a runtime with
`secrets_in = "<name>"`; without it, a runtime uses its own store. A binding registry lists the
supported (store kind, runtime) pairs; an unsupported pair is a config error at load. 0.5.0 adds
Key Vault → Kubernetes Deployment through the External Secrets Operator, with versions pinned
(`refreshInterval: 0`, `remoteRef.version`), readiness checked before the Deployment is repinned,
and prune only after a healthy rollout. Commands are unchanged. Design: §13 of the multi-cloud
design. Owner decision 2026-10-08.

## FR-40 — Sign-In, Per-Environment Account and Deploy Credentials

Adopted by the owner on 2026-10-08 for 0.5.0. Goal: a user does not think about sign-in mechanics and ends up more secure; nothing secret lives outside 1Password except process memory (and the one SR-4 exception below).

- **`opv login [<env>] [-- <command>]`** (replaces `opv session`, no alias) signs in to the 1Password account the environment uses, at op's own prompts, then opens a signed-in shell or runs `<command>` and exits with its code. No token is printed and nothing is evaluated; the session stays in opv's process and its child. Without `<env>`: the one account all environments use (or op's default, also when there is no configuration); when they differ, opv lists the environments with their accounts and asks. Like `setup` it needs an interactive terminal and refuses CI and service-account/Connect authentication (FR-9). Signing in to two environments in different accounts in one shell keeps both sessions (`OP_SESSION_<account>` only, no generic `OP_SESSION`, when an account is named).
- **An ended session is renewed in place** (owner decision 2026-10-11, found in a live onboarding run: a session idle over 30 minutes stopped `opv check` with only "run opv login"): when a command at an interactive terminal fails with `op_not_signed_in`, opv says the session ended, runs `op signin` for the checkout's account at op's own prompt, keeps the new session in its process memory for every later `op` call of that process, and runs the command once more. Never under `--json`, without a terminal, in CI, or with a service-account or Connect credential (the error stands), and never for `login` and `setup`, which sign in themselves. A failed sign-in leaves the original error. op's signed-out answers (`You are not currently signed in`, `could not find session token`, `session expired`, …) are never retried (NR-3): they are not transient.
- **Renew-in-place covers `run` and never follows a started child** (0.18.0, #266, design agent-signin-readiness §2.2): `opv run` checks its session and account before `op run` starts and stops on `op_not_signed_in`, `account_not_registered`, `account_required`, `account_ambiguous`, `own_session_required` or `credential_rejected`; at a terminal it signs in and runs once more in the same process, every argument kept in memory and none rendered. A replay never follows a child that has started. Without a terminal the error stands, its Next `opv login -- opv run <env> -- <command>` (a placeholder, no `argv`). A run that `op run` used to send to op's default account with several accounts and none selected now stops with `account_required` (breaking).
- **The sign-in Next omits `--account` when the project records it** (0.18.0): `NotSignedIn` names the account whenever it is known (from the call, or else from the selection: `OP_ACCOUNT`, `.opv`) and where it was selected. Its Next is `opv login -- <command>` when `.opv` or the configuration's `account` records the account, and `opv login --account <id> -- <command>` otherwise (a single environment's `account`, a flag); the Do names `eval "$(opv login --shell)"` as the way to keep the current shell.
- **One account per project, never op's default by accident** (owner decision 2026-10-09, found in a fresh-account run-through: with several accounts the 1Password app could only approve the default one, and manifest discovery searched every account): the account is the one recorded in `.opv` (`opv login --account` / `opv init --account`, resolved from an email, user ID or sign-in address to the account ID) or `OP_ACCOUNT`, else the only account op knows. With several and none chosen, commands stop with `account_required` listing them; `opv login` asks. opv never searches accounts it was not pointed at. Every `op` call carries `--account` (an environment variable does not reach a Windows `op.exe` started from WSL); `op --version` and `op account` calls carry none.
- **`account = "<account ID>"`** (optional, per environment): every `op` call for that environment carries it (`OP_ACCOUNT` in the child's environment and `--account`), so `run`, `check`, `status`, `plan`, `sync`, `config export`, `item skeleton` and `doctor --env` act in the right account. Not added when a service-account or Connect credential is set (the credential decides). An invalid value is a configuration error with line and column (FR-2).
- **`deploy_credentials = "op://<vault>/<item>"`** (optional, per target since 0.7.0, FR-56; there is no environment-level form and no fallback): an item holding only that target's least-privilege deploy identity (SR-5), read once by IDs or names (an `op://` reference with exactly a vault and an item; a field, a query or another form is a configuration error with line and column). Read only by commands that reach the target (`status`, `plan`, `sync`, `doctor --env`, `target op`). Fields by convention: Fly `FLY_API_TOKEN` (concealed), set only in each `flyctl` call's environment (`FLY_API_TOKEN` and `FLY_ACCESS_TOKEN`); Azure `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` (text) and `AZURE_CLIENT_SECRET` (concealed), signed in once with `az login --service-principal -u <client> -t <tenant> -p @<hand-off> --only-show-errors -o none` in a private per-run `AZURE_CONFIG_DIR` that every `az` call of the run uses and that is removed on every exit path, Ctrl-C, SIGTERM, SIGHUP and SIGQUIT included, and on Windows on Ctrl-C, Ctrl-Break and closing the console (stale directories of killed runs are swept at the start of every Azure run). Kubernetes: a configuration error (`kubectl` uses the kubeconfig), except a Kubernetes runtime whose secrets are in a Key Vault store (`secrets_in`, FR-39): its item holds the Azure fields and signs in the `az` that writes that store, with the same private `AZURE_CONFIG_DIR`. `doctor --env` never stops on a failed deploy sign-in: it prints one failing `deploy credentials` check with its next step (also in `--json`), runs the other checks and marks the checks that use the deploy identity's CLI (all but its version check) `skip … (deploy credentials failed)`. A failed `az login` shows its scrubbed `az said:` excerpt on stderr only, never in a `--json` document (NR-31); the credential values are registered with the scrubber when the item is read. On Windows the value pipe serves only the `az` process opv started or its descendants (`GetNamedPipeClientProcessId`); any other client is refused unread and fails the call. A missing, duplicate, empty or wrongly typed field is a source error naming the field, never a value. Values are `SecretValue`s and never reach argv, files (except az's own private directory and docker's private `DOCKER_CONFIG`, SR-4), logs or `Debug`.
- **Azure per OS.** Linux/WSL: `$XDG_RUNTIME_DIR` must be RAM-backed (statfs `TMPFS_MAGIC`/`RAMFS_MAGIC`) and owned by the user; otherwise opv refuses before reading the credential ("deploy credentials for Azure need a private RAM directory ($XDG_RUNTIME_DIR on tmpfs), which this machine doesn't have; nothing was read or changed", next: `az login` and remove `deploy_credentials`, or OIDC in CI); the run directory is `opv-az.<pid>-<random>`, mode 0700. Windows: `%LOCALAPPDATA%\Temp\opv-az-<pid>-<random>` with a protected user-only ACL; az stores the secret DPAPI-encrypted (`service_principal_entries.bin`; `AZURE_CORE_ENCRYPT_TOKEN_CACHE=true` is set), and a plaintext `service_principal_entries.json` makes opv delete the directory and refuse; removal is retried for up to about 10 s because az's helper processes hold files briefly. macOS: refused with the same next step (no RAM directory, no verified encrypted store).
- **Windows value hand-off (SR-3).** On native Windows, a value for `az` (the service-principal secret, Key Vault values, the Container App update) goes through a named pipe `\\.\pipe\opv-<random>` whose DACL grants only the current user and which rejects remote clients: opv waits for the connection, writes the bytes and closes the handle (never a disconnect, which corrupts the reader inside az), serving up to 3 connections; a call that succeeds without az ever reading the pipe is an error. Elsewhere values go on stdin (`/dev/stdin`). This replaces the earlier "use WSL for Key Vault writes" refusal.
- **Federated Azure deploys** (0.19.0, #297, design `azure-oidc.md`): an Azure target may declare `azure.federated = {tenant_id, client_id, subscription_id}` instead of `deploy_credentials`; declaring both is a configuration error. No Azure secret exists. The CI job signs in with `azure/login@v2` (the generated `opv ci workflow` adds `id-token: write`, that step and `az logout` under `if: always()`); opv never reads the GitHub token and only verifies, before any other `az` call, that `az account show` is the configured tenant, client and subscription. Outside GitHub Actions the target is refused (`federated_outside_ci`, exit 6); any other identity is `federated_identity_mismatch` (exit 7); both name `opv ci workflow <env> --target <t>`. The trust subject is the one GitHub issues for the repository, read at setup through `gh api repos/<owner>/<repo>/actions/oidc/customization/sub` (#323): GitHub's default immutable `repo:<owner>@<owner_id>/<repo>@<repo_id>:environment:<env>` (`sub_claim_prefix`), or the classic `repo:<owner>/<repo>:environment:<env>` when the reply has neither a prefix nor immutable subjects; a customized template (`use_default: false`) or a failed read is refused (`usage`), never guessed. `doctor` explains the mode and, in CI, checks that the app's federated credentials trust the job's subject in either form (the immutable one built from `GITHUB_REPOSITORY_OWNER_ID` and `GITHUB_REPOSITORY_ID`) and warns on a self-hosted runner. Setup: `opv target credentials <env> --target <t> --create --federated --github <owner/repo> --github-env <env>`, a person's own terminal.
- **Rotation** (0.19.0, #296): `opv target credentials <env> --target <t> --rotate` mints a fresh deploy credential into the item the target already records (fresh read, one `op item edit` on stdin, read back) and records its expiry (FR-69); the person revokes the old one at the provider.
- **Sign-in advice.** Every sign-in hint in `doctor`, errors and `Next` lines is `opv login <env>` (`opv login` when no environment is known), the same in every shell.

## FR-41 — Plan Id and `--expect-plan`

- `plan` prints a short plan id (`plan 7f3c9a1e (1Password item v41): …`) and `plan --json` carries it as `plan_id`; `sync --json` reports the id of the plan it applied. A plan with blocking findings has no id.
- The id is SHA-256 over names and integers only: the environment, the `--product` scope, the item's `version` integer, every row's product, key, kind, state and target state, the planned names (stage, prune, held, extras) and the store listing (names, pending flags, and a pinned store's version ids). No value, value length or value digest goes in: Fly digests are left out because they are digests of values. The id can neither reveal nor confirm a value (SR-1).
- `sync <env> --expect-plan <id>` re-derives the id from what it reads and, if it differs, refuses before any write (exit 6) with the new id, the exact `sync … --expect-plan <new id>` command, and `Next: opv plan <env>`. Any edit to the item, a store version written or re-pinned by someone else, or a change to the configuration (`secrets.toml` or the manifest, FR-44) that changes the plan changes the id.
- `--expect-plan` satisfies `confirm_env`, because the id is bound to its environment. It cannot be combined with `--rotate` or `--prune-immutable` (exit 2): `plan` never shows a rotation.
- Decided in v0.5 (final review I2, manager ruling): a run's own partial apply is not a plan change, so exit 9 stays safe to re-run as is. A name the plan writes (it is staged, or it already holds the desired value and is pending a deploy, or carries an FR-42 stamp of the expected id) is hashed as `apply`: its listing entry, pending flag and version are left out. Only that boolean per name goes in, never a value. `sync --expect-plan <id>` re-run after an interrupted deploy therefore matches and finishes it. `plan`'s `Next:` is `opv sync <env> --deploy --expect-plan <id>`.
- Stateless: the id is recomputed, never stored; no plan file (§7, §9). Owner decision 2026-10-08 (pass-2 A7).

## FR-42 — Provenance Stamps

- Every version or object opv writes on a pinned target records opv's run metadata: `opv-version`, `opv-written` (UTC, `YYYY-MM-DDTHH:MM:SSZ`), `opv-env` and `opv-plan` (the FR-41 id). Key Vault: tags on each written version. Kubernetes: annotations on each Secret, ExternalSecret and the Deployment opv writes. Never a value and never an identity (SR-1).
- `status <env>` on such a target prints `<provider>: last changed by opv <version> at <time> (plan <id>)` from the latest stamp it lists; `status --json` carries it as `provenance`. Entries written before 0.5.0 carry no stamp and the line is left out.
- Stateless: the target carries its own record, the way the `opv-managed` tag does; no state store (§7, §9). Fly is not stamped (a stamp would be one more secret and restart the machines). Owner decision 2026-10-08 (pass-2 H7).

## FR-43 — Self-Healing Conventions

Decided 2026-10-08 for 0.5.0. Users never get an error because 1Password is not laid out to opv's convention (§10.1). opv fixes the layout itself, never deletes information, and hides the convention. Design: `docs/design/self-healing-conventions.md`.

- **Tolerant reads, every identity (CI included).** Each declared key's field is found wherever it is: labels match ignoring case, spaces, `-` and `_`; a field in the wrong section, at the top level or in a human-named section is found; of several candidates the choice is deterministic (a filled field in the right section, then any filled field, then an empty one; ties go to the field later in the item). A secret stored as text and config stored as concealed are read, not refused. Fields in product-shaped sections (`^[a-z][a-z0-9_-]*$`) are never claimed for another product. Since 0.7.0 (FR-20 removed) an unsectioned field (where the 1Password app puts a field added outside any section) whose label matches a declared key of exactly one product in the boundary item is moved into that product's section, like any other misplaced field; one that matches keys of several products is never moved; a key left that way is named in one note. Layout problems never block a read-only command.
- **Auto-tidy for a signed-in person** (`setup`, `init`, `check`, `run`, `status`, `plan`, `sync`, `config export`, `history`, `adopt`, `projects`, and `ui` through them; `opv schema`'s `tidies_1password`): when `op whoami` reports `USER` and no `OP_SERVICE_ACCOUNT_TOKEN`, Connect token or CI is set. A service account, Connect or CI only reads tolerantly and prints one note that the next local run will tidy.
- **The tidy plan (pure, `domain::convention`).** Create missing product sections and missing fields, empty and of the right kind; conceal a secret stored as text (never the reverse); rename labels to the key; move fields home; resolve duplicates. Normalize a value only when its rules make the intended form unambiguous: a trailing newline/CR/space is removed when the value fails its rules and the trimmed one passes; a missing `ensure_prefix` is added. Everything displaced or replaced goes to section `opv · kept`, labelled `<original label> (from <section>, <UTC date>)`; a normalized value's original is kept there as a concealed field, a renamed label as an empty breadcrumb. Nothing is ever deleted. A text field `opv/convention = 1` records the convention version, written only together with another fix.
- **Missing items or vaults.** For a person running `setup` or `init`, opv creates the item (and the vault, when the account allows it) and writes its IDs into `secrets.toml`. Other commands report it with one `Next:`.
- **Safe writes.** One read (FR-13), the plan applied to the item JSON in memory, one `op item edit` with the whole item on stdin (SR-3), then a verifying re-read. If the item's version changed between the read and the write, opv re-reads and re-plans once; if it changed again, nothing is written and the run says so. Every read a write is built from or checked against bypasses `op`'s local cache (`--cache=false`), and the template is always built from that fresh read (final review C1; also `item skeleton`, `setup` and every manifest write, FR-44). After the edit, the item must be exactly one version past that read (the version `op item edit` prints, else a fresh re-read): otherwise another edit landed in between, and opv reports `tidy_conflict` and never retries. The item read back must hold every field opv wrote or kept, so every original label and value (in place or in `opv · kept`); otherwise `tidy_unverified` and a note to restore it from the item's history. An item holding an attachment, a website list, or a field of a type other than concealed, text, URL, email or phone (OTP, SSH key, passkey, date, menu, ...) is never tidied, with one note, until a live check proves `op item edit` round-trips it. The edit is atomic: an interrupted write leaves the item untouched or fully tidied. A failed tidy never fails the command.
- **Transparency.** One stderr line per run that tidied, e.g. `tidied 1Password (dev): created section api; made api/OPENAI_API_KEY concealed; kept old copies in "opv · kept"`, and a `tidy` array (`{action, name}`) in `--json` when something was tidied; a tidy that did not complete puts its error code in `tidy_error` (`tidy_conflict` when the item changed twice). Missing values stay a human action: one line names the keys that still need one and ends with the item link (H1). It names the keys the command uses: `run` (with or without `--product`) reads only the boundary items holding its own keys and their `from` sources and names only those keys, never another product's empty key in the same item (#263, 0.17.3).
- **One value whoever reads.** A read-only identity uses the value a person's tidy would write (trailing newline/space removed, `ensure_prefix` added) in memory, so `sync`, `status` and `check` behave the same before and after the tidy. `run` never injects a value: it keeps passing an `op://` reference for every key, so `op run` keeps masking secrets in the child's output (owner ruling, 0.5.0). When a key's stored value needs that normalization and the identity cannot tidy, `run` prints one warning per key on stderr: `<product>/<KEY> has a fixable formatting problem in 1Password; run as yourself (opv login <env>) and opv will tidy it`.
- **Who tidies.** Only a person signed in with their own session (`opv login`, the desktop app). Never a service account, Connect, CI or a run that signed in to the target with the environment's `deploy_credentials` (FR-40); every `op` call uses the environment's `account` (FR-40). The project manifest item (FR-44) is never tidied: its own fields (`notesPlain`, `project`, `convention`) are never renamed, moved or concealed.
- **Shared keys (FR-45).** A key with `from = product/KEY` never gets a field of its own (the tidy, `item skeleton` and the missing-value line skip it); its source's field is found tolerantly like any other. `item skeleton` uses the tolerant reader, so a field opv finds counts as present, and refuses an environment that points at the manifest item. `init --add-env` adds the new environment to a shared key exactly when it adds it to the key's source.
- **Read-only diagnostics, every identity (#113, 0.6.1).** `doctor` (its item check and `--settings`) and `ready` read tolerantly and never tidy or ask `whoami`, even in a person's session, so their `reads` effect holds for any caller. When the layout needs a tidy they print one note naming `opv tidy <env>`: the explicit repair, the same guarded tidy, refused (`policy_refused`, nothing written) unless a person signed in with their own session runs it; its effect is `writes_1password`, asked first.
- **Notes by cause.** A run under deploy credentials says `opv check <env>` tidies the item; `run` tells a read-only identity to run as itself and a person whose own tidy did not complete to see the note above.

Acceptance: tests with a stateful fake `op` cover each fix kind; `doctor` (with `--env` and with `--settings`) and `ready` make no item write for a person with a messy item, and `opv tidy` makes one for a person and none for a service account, CI or deploy credentials; `run` under a read-only identity passes a reference and warns once per fixable key; a run under deploy credentials and the manifest item are never written; nothing deleted (every original label and value is still in the item after a tidy); a service account never writes; tolerant reads in CI; a concurrent edit detected and not overwritten; idempotency (a second run writes nothing); values never in argv, notes or JSON; an interrupted write leaves the item untouched or fully tidied.

Constraints kept: SR-1, SR-2, SR-3, SR-4, SR-8, FR-9 (no prompts; the tidy is not destructive), FR-13.

## FR-44 — Configuration in 1Password

The configuration may live in 1Password instead of a committed file, so a checkout needs no file at all (`opv login dev; opv run dev -- npm run dev`). Owner decision 2026-10-08, for 0.5.0. Design: `docs/design/config-in-1password.md`.

- **Manifest:** one Secure Note per project, titled `opv · <project>`, tagged `opv-manifest`. Its notes hold the same TOML as `secrets.toml` (validated by the same parser, FR-2); a text field `project`, a field `convention = 1`, and tags `opv-repo:<host>|<owner>|<repo>` (the normalized git remote, `/` written as `|` because 1Password reads `/` in a tag as nesting) and, in a monorepo, `opv-path:<dir>|<subdir>` per covered directory. It holds names, IDs and rules, never a value (SR-1).
- **Discovery:** FR-25's order. Listing is one `op item list --tags opv-manifest --format json` (metadata only); loading is one `op item get` by vault ID and item ID, before the environment's item read (FR-13 otherwise unchanged). Both go through the runner (reads retried, NR-3) and honour the account: a `.opv` pointer's `account`, else `OP_ACCOUNT` (passed as `--account`, not under a service-account or Connect credential); a repository match not found in the default account is looked for in each other signed-in account. Once loaded, every call for an environment uses that environment's own `account` and `deploy_credentials` (FR-40), in `status --all` too (each project's environments, signed out again before the next). The git remote is read with a structured `git` call; its URL (which may hold credentials) is never printed or kept, only `host/owner/repo`.
- **Commands:** `config import [--file] --vault [--project] [--path …]` creates the manifest from a validated file and prints the `Next:` step to delete the file (never deletes it); `config export [--toml|--json]` prints it (`config export <env> --json` keeps FR-18); `config edit` edits a 0600 temporary copy in `$VISUAL`/`$EDITOR`, validates, shows the diff, asks once, and writes only if the item version is unchanged since it was opened (else refuses and re-opens on the new version); `config check --file <path>` exits 8 with a diff when a committed copy differs; `init` for a new project saves a manifest unless `--file`; `projects [--long] [--json]` lists every visible manifest (one listing per account; `--long` reads each one for its environment names); `status --all [--json]` prints the overview of every project (one manifest read per project plus the overview's reads; an unreadable project is one line and the rest continue).
- **Sessions:** `explain` and `config export` need a 1Password session when the configuration lives there; without one the error says so with `Next: opv login`. `opv login <env>` with no file uses the environment's account when op can already read the manifest, else the `.opv` account or op's default. `doctor` names the source on its config line.
- **Edits:** `add` and `init --add-env` write through the same store as `config edit` (the file, or the manifest by item edit), with the same validation before the write and the same refusal when the configuration changed since it was read (nothing written). A configuration error in a manifest reads `manifest "opv · <project>": <field>: …` (no file or line) with `Next: opv config edit`.
- **Plans:** the plan id (FR-41) covers what the configuration says, not where it lives: a file and a manifest with the same text give the same id; a deploy-credential run gives the same id as a plain one. `plan` and a stale-plan refusal name "the manifest" instead of `secrets.toml`.
- **Writes:** `config import`, `config edit`, `init`, `init --add-env` and `add` write the manifest (owner commands; the write effect, never retried). They extend FR-11's read-only rule only to the manifest, which holds no secret, and only for a person signed in with their own session: under a service account, Connect, CI or deploy credentials (or when `op whoami` cannot tell) they are refused before any write (`policy_refused`, `Next: opv login`), as `init`'s acceptance requires (FR-23, SR-5). The read an edit starts from and the re-read before the write bypass `op`'s cache (`--cache=false`); after the edit the manifest must be exactly one version later and hold the new text, otherwise another edit landed in between and the command fails with `config_changed` (check the manifest's history; never retried). A refused write is a definite failure, never an unknown outcome.
- **Accounts and paths:** a manifest found in a given account (a `.opv` pointer's `account`, `OP_ACCOUNT`, or the multi-account search) passes that account to every environment that sets none of its own, in `status --all` too. A `.opv` `account` (and `OP_ACCOUNT`) must be a sign-in address, email or account ID (`^[A-Za-z0-9][A-Za-z0-9.@+_-]*$`) before it reaches `--account`. In a monorepo a manifest whose path tags do not cover the current directory is never used, even when it is the only repository match; only a manifest without path tags covers the whole repository. Otherwise the candidates are listed with `OPV_PROJECT` as the next step.

Acceptance: an existing `secrets.toml` still wins (the fleet's infra repo is unchanged); import then export is byte-identical; a concurrent edit is refused; no secret value appears in argv, stdin or output of any manifest call.

## FR-45 — Shared Keys

- A key may declare `from = "<product>/<KEY>"` instead of having a field of its own. Its value is read from the source's field in the source product's boundary item in the same environment (FR-57); each distinct item is read once per command (FR-13). A source the reader cannot open is `source_not_accessible`, naming the boundary and its `audience`. References to another environment are refused at load with a configuration error. No fallback or precedence exists: a key has exactly one source (FR-57).
- Validated at load, with the line and column of `from` (FR-2): the source is declared; it is not itself a `from` (no chains, no cycles); it has the same `kind`; it is declared for every environment the referencing key uses; the referencing key sets neither `immutable` (it follows the source) nor a `refuse_in` environment where the source is declared.
- The source's rules apply first; the referencing key's own rules are then checked against the value the source would stage. Failures name the key and rule only (FR-15, FR-22).
- `run` exports the value under the referencing key's own name, as an `op://` reference to the source's field (FR-4, SR-3). `sync` writes it under the referencing key's own target name; each name is its own store entry or binding, so the managed set and prune are unchanged (FR-8). Changing the source changes every referencing target in the same sync; `--rotate` of an immutable source rotates its referencing keys too (FR-16).
- `status`, `plan` and `check` show a referencing row as `shared from <product>/<KEY>` (JSON `shared_from`). A missing, wrong-kind or failing source is one finding, on the source's row, listing the referencing keys as affected; the referencing rows are `blocked by source` (JSON `source_blocked`) and are not counted again. A product-scoped `check`, `status`, `plan` or `sync` keeps the rows of its keys' sources, so a source's finding still blocks it.
- `explain` shows the chain: the source's `op://` reference and `shared from` on a referencing key, `shared by` on a source.
- `item skeleton`, and any later field creation, never creates a field for a referencing key. A field left under a referencing key is reported as an extra field.

## FR-46 — GitHub Actions Target

Design: `docs/design/github-actions-target.md`; spike: `docs/design/spike-github-findings.md`.

- `[environments.<env>.github]` takes exactly one of `repo = "owner/name"` or `repos = [...]` (each `^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`, no duplicates ignoring case), optionally `environment` (a GitHub environment name, `^[A-Za-z0-9._ -]{1,255}$` without leading or trailing space), `products` (FR-48) and `secret_name` (a template containing `{KEY}`, optionally `{PRODUCT}`; default `{KEY}` under both profiles). Rendered names must match `^[A-Z][A-Z0-9_]*$` (FR-30) and never start with `GITHUB_`; both are refused at load.
- Secret-kind keys are written as Actions secrets with `gh secret set` and config-kind keys as Actions variables with `gh variable set`, values on stdin only (SR-3), one call per name and repository, as repository values or, with `environment`, that GitHub environment's values.
- Writes are live at once: `sync` never reports a pending deploy, and `--deploy` prints that the target has nothing to deploy (exit 0).
- Secrets cannot be read back: a listed secret's target state is `unknown`, so every ready secret is written each sync; an `immutable` secret already present by name is held (FR-16). Variables are read back and compared exactly (`present`, `would_change`, `absent`); only differing or absent variables are written.
- A config key whose field is concealed (M4) is refused on this target (`concealed-config`): a variable is readable by everyone with read access to the repository.
- With several repositories, a secret or variable counts as present only when every repository has it (variables: with the same value); writes fan out to every repository, and a failure names what was already written (NR-10).
- `--prune` removes only managed names (FR-8), secrets and variables alike; a name already gone counts as removed.
- Value limits (spike Q7, Q8) are refusals shown by `status`, `plan` and `check` (FR-22): a secret over 47 952 bytes; a variable that is empty or over 48 000 bytes.
- Preflight (NR-23) checks, read-only, that each repository exists and, with `environment`, that the GitHub environment exists in each. opv never creates a GitHub environment; the `Next:` line is the `gh api -X PUT repos/<repo>/environments/<name>` command.
- Sign-in: the person's `gh` session or `GH_TOKEN`/`GITHUB_TOKEN`. `deploy_credentials` holds one concealed field `GH_TOKEN`, handed to `gh` in the child's environment only (FR-40, SR-4).

## FR-47 — Source-Only Products (Shared Records)

- `[products.<name>] source_only = true` declares a product whose keys hold canonical values only. Its keys have fields like any other (tidy, `item skeleton`, missing-value lines, rules, `immutable`, `--rotate`), and other keys point at them with `from` (FR-45).
- A source-only product's keys render no target name in any environment: they are never written, never part of the managed set, never pruned, and exempt from the name collision check (FR-8, FR-30). `run --product <name>` of a source-only product is refused with a configuration error.
- `check`, `status` and `plan` warn once (`unreferenced-source`) for a key of a source-only product that no `from` references. A source-only product without keys is a configuration error.
- `source_only` is a boolean (default `false`).

## FR-48 — Target Product Scope

- A target may deliver only some products' keys (`products = [...]`, on every provider's target since 0.7.0, FR-56; GitHub's provider-specific option is removed). For a product the target does not serve, the product's keys render no name for that target: never written, never in its managed set, never pruned, and exempt from its collision check. They are still read and checked when declared for the environment, and a key of a served product may point at them with `from`.
- Each listed product must be declared and not source-only; an empty list is a configuration error.
- `plan` and `status` list the declared keys that no target of the environment delivers as `not delivered here` (JSON `undelivered`), so a missing product in `products` never passes silently.

## FR-49 — Account Discovery for Machines

Design: `docs/design/accounts-and-readiness.md` §2 (#80).

- `opv account list [--json]` lists the 1Password accounts the installed `op` knows, read-only: it never prompts, signs in, adds an account, creates a manifest or tidies an item. Per account: account ID, user ID, email, sign-in address, shorthand, `source` (`cli`), `signed_in` (`op whoami --account <id>`, exit status only; `null` when the probe cannot run) and `selected`. Never a credential, session or field value.
- The document carries `discovery` (`ok`, `unavailable`, `op_missing`), `platform`, `cli_accounts_only` (true on Linux and WSL, where `op` keeps its own accounts; the text output then says that accounts only in a desktop app are not listed until added to this CLI), and `selected` `{account_id, by, source}` with `by` one of `flag`, `env`, `pointer`, `manifest`, `only` (exactly one account: reported, not chosen) or `null`.
- Findings with stable codes: `no_accounts`, `selected_account_absent`, `selected_signed_out`, `discovery_unavailable`, `op_missing`, each with `human_required` and one runnable next step that names the account when one is known.
- Advisory findings (#142), never blocking `ready`: `shared_sign_in_address` (several listed accounts on one sign-in address; each named by shorthand, email and ID), `session_for_other_account` and `stale_session_variable` (an `OP_SESSION_<name>` variable, read by name only, that belongs to another listed account than the selected one, or to none). `opv login` prints them before 1Password's prompt, never passes inherited `OP_SESSION_*` variables to `op signin`, and adds op's own scrubbed message to a refused sign-in.
- `opv account use <id|email|address|shorthand> [--json]` records the account in `.opv` deterministically (no prompt, no sign-in). An ambiguous match fails with code `account_ambiguous`, listing each candidate's account ID and address only, with `Next: opv account use <ID>`; an unknown one fails with `selected_account_absent` and the add-account step.
- `opv schema` lists both commands, their effects and the document.
- Project discovery (`opv projects`, `status --all`, #135) asks the selected account only (`--account`, else `OP_ACCOUNT`), else every account op knows, and reports each by account ID with `listed`/`failed`. An inventory with any failed account is `complete: false` and exits with `inventory_incomplete` (exit 4, human required); it is never presented as an empty inventory. A failed listing is diagnosed for its own account.

## FR-50 — Sign-In Experience

Design: `docs/design/accounts-and-readiness.md` §3 (#79).

- At a terminal, with no explicit selection (`--account`, `OP_ACCOUNT`, `.opv`, an environment's `account`), `opv login` shows an account menu even when one account is registered, always with "Add another 1Password account"; on WSL it says that the Windows app's accounts are not visible until added. Explicit selections and non-interactive runs never show a menu and never select another account.
- `op signin` and `op account add` keep 1Password's own prompts on the terminal; their stderr after the prompt is captured, scrubbed and classified into: `account_not_registered`, `op_not_signed_in`, `desktop_app_unavailable`, `credential_rejected`, `sign_in_cancelled`, `provider_unavailable` (exit 9), `op_unexpected`. Each names the selected account and one recovery step; an unclassified failure is never reported as a wrong password; a bare `opv login` is suggested only when no account is known.
- Vendor directions (`op signin --help`, `eval $(op signin)`, raw `op account add` lines) never appear in normal output; `--verbose` keeps the scrubbed excerpt. Messages name the command that was running, never a fixed `opv setup`.

## FR-51 — Readiness and Handoff Receipt

Design: `docs/design/accounts-and-readiness.md` §4 (#81).

- `opv ready [<env>] [--json] [--save <file>]` reports, read-only and deterministically, the configuration source, the selected account (FR-49), an environment × product matrix (keys, saved, findings, target, delivered) and a list of findings. Built from the existing sources (doctor checks, `status`, discovery, FR-49); no parallel state.
- Each finding: stable `code`, `scope` (account, environment, product, key), `blocking`, `actor` (`owner`, `agent`, `ci`), `effect` (`none`, `signs_in`, `writes_1password`, `writes_target`, `writes_config`), one `prerequisite` command and one `verify` command. Layers are distinct: CLI registration, sign-in, vault access, field completeness, target access. A stored value is never claimed to work.
- `receipt_id` is a digest of the inputs (configuration version, item versions, account, findings); `--save` writes the receipt (names, IDs and codes only) for resuming a handoff; `next` is the first blocking finding's prerequisite.
- It never tidies or writes; a pending tidy is a finding with `effect: writes_1password`.

## FR-52 — Fleet Bootstrap

Design: `docs/design/fleet-bootstrap-and-adoption.md` §1 (#77).

- `opv bootstrap [--dry-run] [--rebind <env>] [--ci-reader <env>] [--json]` (owner terminal) takes the configuration's environments from declared to ready in the selected account (FR-49, FR-50; never op's default): per environment and boundary (FR-57) it checks the recorded vault and item in that account, creates a missing vault (`<project>-<boundary>-<env>`) and item (`<project> · <boundary> · <env> values`), with notes saying what each holds and which configuration owns it, records their IDs where the configuration lives, adds every product's section and empty fields (`item skeleton`), and ends with the readiness receipt (FR-51). Every step is idempotent; an interrupted run resumes.
- IDs the selected account cannot see stop that environment with `ids_not_in_account`, naming the account and environment, with two explicit choices: `--rebind <env>` (new IDs in the selected account; values are not moved) or selecting the owning account. Nothing falls back to another account.
- A generated declaration (a `# generated` first line, or a manifest marked so) is never rewritten; the IDs to record are printed for the generator instead (`ids_for_generator`).
- `--ci-reader <env>` prints the owner's command to create a read-only service account for the boundary vaults that environment's CI jobs read (FR-59) and where to store its token; opv does not create it. Bootstrap also creates and records the state vault of every target that has none (FR-58); there is no separate flag.
- It never syncs, deploys or writes a value. `--dry-run` changes nothing.

## FR-53 — Adopting Existing Settings

Design: `docs/design/fleet-bootstrap-and-adoption.md` §2 (#78).

- `opv adopt <env> --from <dotenv file>|target [--replace <product/KEY>]... [--apply] [--json]` plans, and with `--apply` writes, values found elsewhere into the environment's boundary items (each value into its key's boundary, FR-57). Without `--apply` it is read-only.
- Sources: a dotenv file (literal assignments; the `legacy_env` parser and limits) or one of the environment's targets (`--from target:<name>`) through its ports where values can be read back (pinned stores; variable channels for config). Fly secrets and GitHub secrets cannot be read and are refused with the manual alternative.
- Each found name maps to one declared key (target name, else bare key name; ambiguity is a finding). A shared key's value goes to its source's field once; equal copies add nothing, differing copies are a conflict.
- Each key's rules and transforms normalise both sides before comparing: `match`, `format only`, `import` (1Password empty), `differs` (decision needed), `not declared`. A non-empty field is never replaced, and an immutable key never, unless named with `--replace` (immutable also needs `--rotate`); a replaced value is kept in `opv · kept`.
- `--apply` writes in one verified item edit (values on stdin only), re-reads and verifies, needs a person's own session, and is resumable. It never syncs, deploys, prunes, revokes or deletes the source.
- Output holds names, actions and findings only, never a value, a length or a fragment.

## FR-54 — Version Ledger (exact change detection on stores that hide values)

Resolves #36 (TRIZ: separation in time; preliminary action, copying, intermediary).

- **Since 0.7.0 (FR-58, D11) the ledger is the placement's delivery evidence: one line per name in the placement's state item, in the target's state vault, written by whoever delivers (the deploy identity in CI, or a person) under the item's evidence key. The values item's `opv · state` section, its `ledger key` and its writer are removed. The rest of this requirement describes how entries are judged.** After a staged sync writes values and lists the store again, the deliverer records, per written name and placement: the store's version of it (Fly digest, GitHub `updatedAt`) and `HMAC-SHA256(key, value)`, as a text field `v1:<version>:<fingerprint>`; the key is 32 random bytes, a concealed field `ledger key` in the same section, created on first use. One fresh item read and one item edit, through the tidy writer and under the tidy's gate (FR-43): never a service account, Connect, CI, deploy credentials or the project manifest. A failure to record is a note, never the sync's result.
- `plan`, `status` and `sync` (staged flow) judge a listed name by the ledger when the store still holds it at the recorded version: the same fingerprint is `same` (not staged again), another is `would_change`. A name listed at another version is reported as changed outside opv (`drift`, text and JSON). No ledger entry: `unknown`, as before.
- The section is reserved: never a product, never tidied, never an extra field. Fingerprints are compared in constant time and never printed; the key and entries never appear in output, errors or `Debug`.
## FR-55 — Personal Keys and Environment Presentation

Issue #86. Owner rulings 2026-10-13: personal keys are per product, and shared personal keys exist.

- A key may set `personal = true`: each person keeps their own value (a developer's own LLM API key, so spend is tracked per person). Personal keys are declared only for environments without a target; a personal key on a deployed environment is a configuration error, and `sync` never reads a personal item.
- Each person's values live in their own item: vault `personal_vault` (a title) or, by default, the person's own Private vault (titled `Private`, `Employee` or `Personal` by account type); item `personal_item` (a title) or, by default, `<project> · <env> (personal)`. The item mirrors the team layout (one section per product) and follows the convention (FR-43).
- Shared personal values: a personal key in a source-only product (FR-47) holds one value per person that other personal keys point at with `from`. A personal key's source must be personal and a team key's source must not be: personal and team values never mix (configuration errors).
- `run`, `check`, `ready` and `opv ui` read the team item for team keys and the signed-in person's own item for personal keys; a personal key never falls back to a team value. No one's personal item is read except the signed-in person's. `opv bootstrap` creates the signed-in person's personal item with empty fields (idempotent).
- Presentation: each environment may set `title` (display name; default its key), `audience` (free text: a person who cannot open the environment's vault is told it is not available to them, non-blocking, instead of a `vault_no_access` problem) and `order` (display order; default configuration order). The key stays the identifier for commands, IDs and links. `opv bootstrap` tags each item it creates `opv-env:<project>/<env>`.

## FR-56 — Named Targets

Issue #114. Design: `docs/design/placements-and-access-boundaries.md` §5. Owner decisions 2026-10-14 (D1, D3).

- An environment declares its deployment targets only as `[environments.<env>.targets.<name>]`, one table per target, also when there is one. A target holds one provider's options (`fly.*`, `azure.*`, `kubernetes.*`, `github.*`, as in FR-28 to FR-39 and FR-46), and `products`, `deploy_credentials` (FR-40) and `state_vault_id` (FR-58). None of these exists at the environment level: a provider table, `deploy_credentials` or `state_vault_id` directly under an environment is a configuration error with line and column that shows the `targets.<name>` form to write (FR-60). An environment with no target is run-only, as before.
- Target names match `^[a-z][a-z0-9-]*$` and are chosen by a person (`opv target add` asks; there is no generated or default name).
- `products = [...]` (FR-48) applies to every provider. Without it, a target delivers every non-source-only product with a key desired in the environment.
- Within one environment a `(provider, locator)` belongs to one target (the provider's `same_target` check runs between targets). Across environments today's rule stands. Name collisions inside a target are FR-30's.
- `opv target add <env> <name> --<provider options> [--products …] [--deploy-credentials …]` and `opv target list [--env] [--json]` write and show targets through the configuration editor (comments kept, validation, concurrency refusal). Each written table gets a one-line comment saying what it is and that `opv target add` wrote it. In the same confirmed step (owner's session), `target add` creates the target's state vault (`naming::state_vault`, or reuses the one with that title) and records its `state_vault_id`, so the configuration never names a target without one; it ends with `Next: opv access <env> --target <name>`.
- `plan` and `sync` without `--target` cover every target of the environment under one plan id that names the targets it covers (FR-41); `--target <name>` (repeatable) narrows them. `status`, `plan` and `sync` rows always carry the target (column `TARGET`, JSON `target`). `ready` reports a target as `grants_missing` until its deploy credentials, state vault and every boundary it reads can be opened.
- `opv explain` answers for a target: its provider and locator, products, deploy identity and state vault.

Acceptance: P delivered to targets A and B in one environment keeps two independent placements (FR-58); a configuration in the removed environment-level form fails at load and shows the replacement; `sync` without `--target` covers every target and `--target` narrows.

## FR-57 — Access Boundaries

Design: `docs/design/placements-and-access-boundaries.md` §4. Owner decisions 2026-10-14 (D5, D6).

- An environment's values live in one vault per access boundary, each holding exactly one opv values item: by default one boundary per product (vault `<project>-<product>-<env>`, item `<project> · <product> · <env> values`); a source-only product (FR-47) is its own boundary (conventionally `shared`); products that set `boundary = "<group>"` share the group's boundary (`<project>-<group>-<env>`). 1Password grants per vault, so a boundary is the smallest unit anyone can be given.
- Only team keys need a boundary: a product whose keys desired in an environment are all personal (FR-55) needs none there, since each person's values live in their own item.
- The configuration records `boundaries.<name> = { vault_id, item_id }` per environment (written by `opv bootstrap`, FR-52). Environment-level `vault_id`/`item_id` do not exist (FR-60). A product with a key desired in an environment whose boundary is not recorded is `boundary_missing` at load, next step `opv bootstrap`.
- Inside a boundary item each product keeps its `<product>` section; the convention (FR-43), field labels and `item skeleton` are unchanged per item.
- Every value has exactly one source: its key's own field, or the field named by `from` (FR-45). Nothing falls back, shadows or takes precedence. A field present under a referencing key is FR-45's extra-field finding.
- Commands read each boundary item they need once, by IDs (FR-13), and only the boundaries their products and `from` sources need.
- Account-wide boundaries shared by several projects are deferred until the implicit tidy never writes an item holding sections this configuration does not declare.
- Every vault and item opv creates carries notes saying what it holds, which configuration owns it, and what must not be done to it by hand.

Acceptance: a reader of one product's boundary cannot be required to read another product's values by any command scoped to the first product; `run --product p` reads only p's boundary and its sources; a missing boundary fails at load with its next step.

## FR-58 — Delivery Evidence per Placement

Design: `docs/design/placements-and-access-boundaries.md` §5.3, §6.3 and `delivery-receipts.md`. Owner decision 2026-10-14 (D4).

- A placement is `(account, environment, product, target)`. Its receipt scope is `(account_id, environment, product, target, provider, locator)`; a changed locator is `not_delivered`.
- Evidence for a placement is one item, `opv · delivery · <product> · <target>`, in the target's state vault (`state_vault_id` on the target, created by `opv target add` with the target, or by `opv bootstrap` for any target missing one), with notes saying what it is and that only its deploy identity writes it. Its ID is recorded in the configuration as `delivery_items.<product>` on the target, by `opv bootstrap` (any placement without one) and by `opv target add` (the new target's placements, in the same step); `sync` reads state items only by that ID and never looks them up by title (FR-13). A placement with no recorded item is reported as not recorded, with `Next: opv bootstrap`; the loader refuses an entry for a product the target does not deliver. Writing one placement's evidence never reads or changes another's.
- The item holds one evidence line per name (`v1|version|fingerprint|item_id|field`) under one evidence key, recorded by the deliverer after each confirmed write; these lines are also the version ledger (FR-54), so there is one store, not two (D11). A revision is minted once every name of the binding set has a line. Staged versus deployed, drift and revisions are computed per placement.
- `state_vault_id` is required on every target (D12): a target without one fails at load with `state_vault_missing`, next step `opv bootstrap`, which creates the target's state vault and records it.
- A state vault may be shared by several targets only when they deliver products from the same set of boundaries; otherwise the configuration fails at load with `state_vault_wider_than_values`, naming the vault, the targets as `<env>/<target>` and the boundary one of them cannot read, and the fix: delete that target's `state_vault_id` and run `opv bootstrap` (evidence lets its reader test guesses against values, so it is never readable more widely than the values).
- Receipt files: an entry is selected by its full scope, independent of order; two entries with the same full scope are refused with `duplicate_scope`.
- `opv delivery verify <env> --product <p> [--target <t>]` returns every placement of the product, each with its target and state; `--target` narrows and is never required.

Acceptance (synthetic fixtures): P recorded on A then B stays independently `verified` on both; a stale revision on B leaves A `verified`; staged/deployed, drift and ledger entries are per placement; receipt selection is order-independent and refuses a duplicate full scope; no value, digest or fingerprint appears in any output, receipt, error or argv.

## FR-59 — Access per Boundary and Target

Design: `docs/design/placements-and-access-boundaries.md` §6. Extends `opv access` (FR-52, #96).

- `opv access [<env>] [--target <t>] [--json]` computes from the configuration who needs what: each target's deploy identity reads exactly its products' boundaries and their `from` sources and reads and writes its state vault; a CI reader reads the boundaries its jobs need; no identity reads another environment. It prints only the missing grants, as the owner's exact commands (`op service-account create …`, `op vault user|group grant …`); opv never runs them.
- It compares the vaults' users (`op vault user list`, owner session) with that table and reports extra readers. Every result states what was checked and what could not be classified, never "clean".
- Measuring access under a service account (`cross_environment_access`, a problem; `overbroad_access`, a note) and group listing follow a recorded spike of `op`'s behaviour; until then they are not built.
- `opv ui` and `opv ready` show, per product, environment and target, readiness, each value's source and missing grants. `opv explain <key>` names the key's vault and item, its targets and who can read it.

## FR-60 — One Way Only (no backward compatibility)

Owner ruling 2026-10-14: opv is greenfield until declared live; there is one way to do each thing.

- Each concept has one runtime model and one configuration form. opv keeps no shorthand, alias, deprecated name or field, legacy reader, fallback or compatibility shim for its own earlier forms, in configuration, commands, flags, JSON documents, 1Password layouts or receipts.
- A change that replaces a form removes the old one in the same change: code, tests, docs, `opv schema`, `opv guide agent` and the agent skill. No release carries both.
- Input in a removed form fails fast: a configuration error with line and column (FR-2), or a usage error (exit 2), that names the replacement exactly (pasteable where it is configuration). Nothing reads or converts it.
- Nothing is migrated automatically. Data opv wrote in an earlier form (items, evidence) is reported as not matching the current form with the command that recreates it.
- Not covered: tolerance of the shapes external tools emit (`op`, `flyctl`, `az`, `kubectl`, `gh` field casing or optional fields) and importing values from other formats (FR-53); these are inputs from outside opv, not earlier forms of opv.
- Removed by this ruling in 0.7.0, besides FR-56 to FR-58's replacements: the simple profile and `[profile]` (FR-20; one product is a configuration with one product), the `pattern` rule (FR-24), the `fly_name` JSON field (use `target_name`), and `opv schema`'s `deprecated` list.
- The ruling is revisited when opv is declared live; until then this requirement wins over any earlier text that keeps a deprecated form.

## FR-61 — Assistant-Managed Structure, Person-Approved (#133)

Owner decision 2026-10-15: assistants manage declarations and structure through MCP; people sign in, approve structure in their own terminal, and enter values in 1Password.

- `opv_declare_key`, `opv_declare_environment` and `opv_declare_target` edit the local `secrets.toml` only (no 1Password call, no value). They work before bootstrap: a text is validated as it will load once the structural plan records its IDs. Shared and personal keys, deploy credentials, removals and changes to an existing target are not declarations. A generated configuration is never edited.
- `opv_structure_plan` computes, with reads only, what `opv bootstrap` creates (boundary vaults and items, state vaults, delivery items, empty fields) for the project's account, and an id `sp-<16 hex>` = SHA-256 over project, account ID, configuration text and every step. A recorded ID outside the account (`ids_not_in_account`) or a vault whose visibility cannot be told refuses the plan.
- `opv approve <plan_id>` (interactive terminal only; refused under CI or with a service-account or Connect credential) re-plans, refuses a stale id, shows every step and records a single-use approval (15 minutes; project, account and plan id) only when the person types the id back. No flag skips the question.
- `opv_structure_apply <plan_id>` re-plans (`stale_plan`), consumes the approval (`approval_required`; claimed by atomic rename, so it is used once), requires a person's session and refuses `OP_SESSION_*`, `OP_SERVICE_ACCOUNT_TOKEN` and `OP_CONNECT_*` in its environment, so writes go through the 1Password app's authorization. It records IDs as each phase completes (a partial run keeps them; objects are found again by title), only adds fields, and for a generated file returns `generator_ids` instead of writing it.
- The server is `opv mcp serve --project <dir>` in the released binary (0.9.0; the separate `opv-mcp` binary is removed, FR-60), registered with `opv mcp install`, which merges into the assistant's configuration and never writes a value, credential or environment variable.
- MCP answers are built from checked identifiers only: never a value, upstream text, or error message; errors are stable codes with fixed human guidance.
- These are the same operations as `opv bootstrap` and `opv add` (shared code), reached by an assistant through a person's approval; the owner-terminal commands remain the way for a person (FR-60 is about one form per concept, not one caller).

## FR-62 — Local Delivery Scope and Secret Files (#136, #137)

Design: `docs/design/local-delivery.md`.

- `[products.<p>.local]` makes `opv run` start opv's delivery step as `op run`'s child. `op run` stays the resolver and the masking parent; the step's argv holds names and paths only.
- No `OP_*` variable reaches the app. `environment = "declared_only"` limits it to the selected keys plus a fixed list of non-secret basics.
- A key with `file` is written, not exported: into a fresh 0700 directory under a user-owned, RAM-backed `$XDG_RUNTIME_DIR`, files 0400, created exclusively and never through a link, named by `secrets_dir_env`. The directory is removed on exit and on signal, and swept by the next run when its process is gone. Where no such directory exists the run is refused (`ram_dir_unavailable`), never written to disk.
- Products without `local`, and every target, behave as before.

## FR-63 — Remote Development Delivery (#139)

Design: `docs/design/remote-delivery.md`.

- `[products.<p>.remotes.<name>]` pins a remote profile: host, port, user, the host's public key, allowed environments and roles, the remote opv path, working directory and command. Every field is validated at load; nothing about the host, transport or command is chosen at run time.
- `opv run <env> --product <p> [--role <r>] --remote <name>` needs a person's interactive terminal, checks the profile's environment and role scope before any read, and delivers the local run's selection through `op run` → `opv remote-send` → pinned SSH (`-F none`, strict pinned host key, batch mode, no forwarding or multiplexing) → `opv remote-receive`. No MCP tool runs it; `opv_delivery_preview` previews it with identifiers only.
- Values travel only in SSH's stdin as one framed payload; the receiver validates it whole before writing or starting anything (no partial delivery). File keys go to a fresh RAM-backed 0700 directory on the remote host, never disk; the remote app's environment is declared-only and never holds an `OP_*` variable.
- A disconnect, 45 seconds without a heartbeat, or a signal stops the remote app's process group and removes its directory.

## FR-64 — One `--json` Document or a Loud Failure (#265)

Adopted for 0.17.3/0.18.0. Design: `docs/design/agent-signin-readiness.md` §2.1.

- A `--json` command prints exactly one JSON document on stdout, or fails loudly. A success that wrote no document (or not one JSON object) is opv's bug: `internal_error`, exit 70.
- A document that cannot be delivered to stdout (a write or flush error; `EPIPE` counts under `--json`) is `local_io_failed` with `op: stdout`, exit 74 (`EX_IOERR`), carrying the bytes written and the command's own outcome; the stderr line leads with that outcome. Text mode keeps `| head` at exit 0.
- `--verbose` adds `stdout: one JSON document, <n> bytes, delivered` on stderr.
- The exit-code help and `docs/usage.md` list every exit code opv returns (a test).

## FR-65 — Typed Account Remediation (#257)

Adopted for 0.18.0. Design: `docs/design/agent-signin-readiness.md` §2.3. Amends FR-49 and FR-51.

- `schema_version` 4: `next` may carry `argv`, `reach` and `choices`, each only when its producer knows it (a missing key reads as `null`), and the closed `kind` set gains `choose`.
- **`argv` is built only from a typed opv command**, never split from `command`'s display text. It is absent for a step that holds a placeholder (`-- <command>`), a shell refresh line, a vendor command and an MCP call. Producers migrated to it: `ready`, `account list`, and the session and account errors (`op_not_signed_in`, `account_not_registered`, `account_required`, `account_ambiguous`, `own_session_required`, `credential_rejected`). Every non-null `argv` parses with opv's own command tree (a test).
- **`choose`, never a guess.** Several 1Password accounts with none selected plan `next.kind: choose`, `actor: person`, `command: null`, with two or more `choices` in the order op listed the accounts: each names the account (`account_id`, `shorthand`, `email`, `address`, `signed_in`) and its steps. There is no "first candidate"; `signed_in` never selects one. One builder (`cause::step::account_choices`) serves the catalog's `account_required`, `ready`, `account list` and MCP.
- **Steps of a choice:** `opv account use <account ID>` (the assistant, `writes_config`, only after the person named the choice; never `op signin`, FR-50); then, unless the account is known to be signed in, the person's sign-in by `reach`: `app` unlock the 1Password app and approve its prompt, `shell` the shell's refresh line, `none` `opv login -- <command>` in the person's own terminal; then the assistant's re-run, except under `none` signed out, where the person's own run is the check. No typed step puts a session into an assistant's shell (decision D3).
- **`human_required` implies `next.actor: person`**, except for the decided list `cause::codes::ASSISTANT_READS_AFTER_PERSON` (error-catalog §6.3), where a person-only Do comes first and the assistant's read then shows whether it took. A test holds both the rule and the list.
- The document holds IDs, emails, shorthands, sign-in addresses and booleans only: no session, token, value, length or digest (SR-1).

## FR-66 — `.opv` Names the Configuration (#267)

Adopted for 0.18.0. Design: `docs/design/agent-signin-readiness.md` §2.4. Amends FR-25.

- `.opv` may hold `config = "<path>"`, relative to the `.opv`'s folder. At parse only its syntax is checked (relative, no `..`, not absolute, no NUL; not together with `project`), each failure `config_invalid`, so `opv login` and `opv account use` keep working in a clone whose generated configuration does not exist yet.
- At use the repository root and the file are both canonicalized; a missing file is `config_unreadable` with `given_by: dot_opv`; one outside the root (the `.opv`'s folder outside a repository) is `config_outside_repository`, naming the `.opv` and the path (#288).
- Discovery order: `--config`/`OPV_CONFIG`, `OPV_PROJECT`, a walk-up `secrets.toml` at or below the nearest `.opv`'s folder, that `.opv`'s `config`, its `project`, a walk-up `secrets.toml` above it (only when it names neither), then the git remote.
- When discovery fails, `config_not_found` gains `found`: the `secrets.toml` files below the repository root (at most 4 levels, 20 files and 2 000 folders visited; `.git`, `node_modules`, `target` and hidden folders skipped; names only), with whether the search stopped. One found: the Do names the `.opv` line (relative to the `.opv`) and the Next re-runs with `--config` (relative to the current folder). Several: the person picks (`next.kind: none`). A found file is never used without being named.

## FR-67 — Owner Provisioning of Matched Sets (#253, #262)

Adopted for 0.18.0. Design: `docs/design/owner-value-ingestion.md` (owner decisions D1-D13). User guide: `docs/provision.md`.

- The contract may declare `[sets.<name>]` (environments; members, each a declared stored team key made by a producer output, a generator or a template) and `[producers.<name>]` (argv `command`, `sha256` pin of the project file it names, `outputs`, `inputs`, `open_url_hosts`, `timeout` at most 15 minutes). A set's members are in **one boundary** (1Password has no cross-item transaction); a key is in at most one set; `command[0]` is never `op` or `opv`. Violations are `config_invalid`; a changed producer file is `producer_changed`.
- `opv provision <SET> --env <ENV> [--dry-run] [--replace] [--fill-missing] [--json]` is a person's command: refused in agent mode, CI, without a TTY, for a service account, Connect or deploy credentials, for a producer on native Windows, and in a production-tier or `confirm_env` environment with an exported session or token variable. `--dry-run` is a read and is the assistant's form; there is no MCP tool.
- Order: load, resolve, judge the caller, read the item fresh, classify (`absent`, `complete`, `partial`, `inconsistent`), plan, check the run budget, confirm by typing the environment back, produce (one attempt each, `opv.produce/1`), generate, render templates, validate every member, compare producer-made members across the set's environments, one checked edit, read back, receipt `opv.provision/1`. Nothing reaches a producer before the confirmation; nothing is written before the edit.
- A complete set is `unchanged` (no producer runs). `--replace` re-makes the whole set and keeps old values in `opv · kept`; refused for an immutable member. `--fill-missing` completes a partial set from stored template leaves, producers and generators without rotating a present member.
- `set`, `set --from-file`, `import` and generate plans refuse a set member. The writer they share with `provision` checks the item's version around the edit: for `provision`, a member changed since the plan's read refuses (`item_changed`); for every caller, a version that is not one past the fresh read is reported as `concurrent_edit` (detected, not prevented: `op` has no version precondition).
- `opv ready` reports each set's state per environment; `partial` and `inconsistent` are blocking `keys_blocking` findings naming `opv provision <set> --env <env>`.

## FR-68 — Sealed Delivery (#271, #275)

Adopted for 0.18.0. Design: `docs/design/sealed-target.md` (owner decisions D1-D13; residual risk R-U2 accepted). User guide: `docs/sealed-delivery.md`.

- A sealed target is a registered provider, `[environments.<env>.targets.<name>]` with `sealed.out`, `sealed.env_name`, `sealed.recipients` (age X25519 only), `sealed.signer` (one `ssh-ed25519` key) and optional `sealed.trust_group`, delivered by `opv sync` (FR-60: no separate seal command). `deploy_credentials` is required and is a 1Password SSH Key item; `sync` signs in process and refuses a key that is not `sealed.signer` (`input_invalid`) before any value read.
- Load rules: no recipient or signer shared across trust groups (`sealed_recipient_shared`, `sealed_signer_shared`; without a group, the environment is the group); `sealed.out` relative, holding `{product}` when the target delivers more than one product, unique across the configuration; no `OP_*` name; never an `age_identity` key, a key read from the signing item, or a `source = "infrastructure"` key (#275, `config_invalid`).
- `sync` writes one `opv-sealed/1` file per product: a format line, a signed canonical value-free header, an age block, an SSHSIG block (namespace `opv-sealed`), LF only, each part checkable with stock `age` and `ssh-keygen`. The bundle is a whole set: any change re-seals every desired name; a recipient, signer or name change marks it stale as a whole. One 1Password read per boundary item and one of the signing key per seal; the runtime makes none. Written atomically under a lock; `revision = max(previous + 1, now)`, previous only from a bundle that verified. `--sealed-root <dir>` writes under another checkout.
- `opv unseal` needs no configuration, `op` or network. It verifies the signature against a strict `allowed_signers` line whose principals include the header's environment, then environment, product and `--min-revision` (set by the deploy; no ratchet, no expiry), then recipient membership, before decrypting. `--verify-only` decrypts nothing; inspect prints names only; `--exec` delivers variables (replacing an inherited name, named on stderr) and file keys in a RAM directory, never `OP_*` or the `--identity-env` variable. The identity is a file or a variable, never an argument.
- `opv propose generate` of an `age_identity` key makes the identity in 1Password and prints only its recipient. No MCP tool runs `unseal`; an assistant may run `--verify-only` and inspect.
- R-U2: a leaked runtime identity cannot be revoked centrally; recovery is rotating the identity and every value it could open.

## FR-69 — CI Credential Expiry and Rotation (#296)

Adopted for 0.19.0.

- `opv access <env> [--target <t>] --create` and `opv target credentials <env> --target <t> --create` record a value-free expiry date beside the contract, in `secrets.bindings.toml`: `environments.<env>.ci_reader.expires_on`, `environments.<env>.targets.<t>.ci_identity.expires_on` and `environments.<env>.targets.<t>.deploy_credentials_expires_on` (today plus the requested 90 days; for the CI reader, the days given with `--expires-in <N>d`, 1 to 3650, with no "never"). A manifest project (FR-44) records none and reports none. A federated identity (FR-40) holds no secret and has no expiry.
- `opv ready` reports a credential expiring within 14 days as `credential_expiring` and an expired one as `credential_expired`: advisory, never blocking `--gate`. `opv doctor --env` shows one line per credential (expiring warns, expired fails) and `opv status <env>` one `credential` line. Each names one rotation command as its next step.
- `opv access <env> [--target <t>] --rotate --github <owner/repo> [--github-env <e>]` creates a successor service account `<old>-YYYYMMDD` with the same grants, replaces the existing GitHub secret on stdin (it never creates the first one: that is `--create`), verifies the token and records the new expiry. opv cannot delete a service account: every success ends with `Do:` revoke the old one in 1Password. Rotation is a person's step: their own terminal and 1Password session, one confirmation.
- `opv ci workflow --expiry-check` prints a daily workflow that runs `opv ready --json` with the CI reader token and opens or updates one issue when either finding is present. It only reports.

## FR-70 — Unlisted Service Accounts Are Not Missing (#314)

Adopted for 0.20.1. Spike: `docs/design/spike-304-findings.md` (Q3).

- 1Password never lists a service account in `op vault user list`. In `opv access`, a CI reader's or deploy identity's grant on a readable vault whose access list names no service account is `not_supported`, counted as unclassified, never `missing`, and no `Owner runs: op service-account create …` command is printed for it.
- A CI reader gets one `ci_reader_not_visible` finding per environment, stepping to `opv access <env> --verify-reader` (the reader grant receipts of #304, `docs/reader-grants.md`). A deploy identity gets one `deploy_identity_not_visible` finding per target, stepping to `opv delivery verify <env> --target <name>`.
- An access list that does name service accounts is used as it is: a needed one absent from it is `missing`.

## FR-71 — Agent Identity (#338)

Adopted for 0.22.0. Design: `docs/design/agent-identity.md` (owner decisions D1, D4, D6, D7, D8, D11, D12; vet `agent-identity-review.md`). Governing decision: ADR-0001. User guide: `docs/usage.md`, "Agent identities (read-only)".

- `opv access <env> --create --agent [--name <machine>] [--confirm <env>] [--json]` creates one 1Password service account per (project, environment, machine), `{project}-{env}-agent-{machine}`, with `read_items` on exactly the environment's boundary vaults (the CI reader's grants) and `--expires-in 90d`. A production-tier or `confirm_env` environment needs the typed `--confirm <env>` (`confirm_required`). It is a person's command: their own terminal and session, refused in agent mode, CI and under any service account.
- Before the token is kept, a token-only `op whoami` and `op vault list` must show the environment's account and exactly the requested vaults; otherwise nothing is stored and the person is told to remove the account. The token goes into the OS credential store (macOS Keychain, Windows Credential Manager, Linux Secret Service; on WSL, the Windows user's Windows Credential Manager through interop) through its API, is read back and checked, and is never shown, put in argv or written to a file. No usable store is `agent_store_unavailable`, with no file fallback; the kernel keyring is a declared volatile fallback (`agent_store_volatile`). A lost token is never re-created (X5).
- A value-free index, `agent-identities.toml` under the user's configuration directory (`$XDG_CONFIG_HOME/opv/` when set), lists the identities on the machine: names, ids, the store's kind and dates. Never a value, digest or length. An identity already recorded is `agent_identity_exists`.
- A run uses the identity only with `OPV_IDENTITY=agent`, resolved once per process before the first `op` call, after a token in `OP_SERVICE_ACCOUNT_TOKEN` or `OP_CONNECT_*`. `OPV_IDENTITY=person` or no value is the person's session; any other value is `usage`. An environment with no identity stops with `agent_identity_not_installed` and never falls back to the person's session.
- The token reaches only opv's own `op` children: captured calls through the token-only path, and `op run` with the person's session, Connect, `OP_ACCOUNT`, biometric unlock and the cache removed. It is never in the agent's environment, argv, the app's environment or a file. Store reads never prompt and are bounded at 5 seconds (`agent_store_locked`).
- Under the agent identity opv writes nothing to 1Password on any tier: every person write (`set`, `import`, `provision`, `apply`, `config import`, `target credentials`, `access --create/--rotate`, MCP `opv_import_local`) and `sync` are refused before any call with `own_session_required`, naming the agent identity. `sync`'s `Do:` hands the deploy to a person or CI's deploy job. 1Password enforces the read-only grant as well.
- `opv doctor` reports an `op identity` row (`agent`, `person`, `service_account`, `connect`, `agent_expiring`, `agent_expired`, `rate_limit_near`, `agent_reach_short`, `token_in_agent_env`, `assistant_on_person_session`, `agent_unscoped`, `agent_not_installed`, `agent_store_locked`, `agent_store_unavailable`, `agent_store_volatile`, `agent_rejected`). `opv ready --json` and MCP `opv_state` `ready` and `accounts` carry a top-level `identity` array with the same value-free object per environment; `schema_version` stays 4.
- Lifetime 90 days, warning at 14 (FR-69): `credential_expiring` and `credential_expired` with key `agent_identity`, advisory. `opv access [<env>] --rotate --agent [--revoked <name>] [--confirm <env>]` replaces one identity, or with no environment every identity of the project on the machine, with the #324 marker per identity. opv never revokes: one `Do:` names every old account to delete in 1Password.
- Documented residual (D11): an agent with a shell running as the same OS user can reach the token through the store or `op run`'s environment. A separate OS user or a container is optional hardening, not a requirement.
- Not in 0.22.0: selection in agent mode without `OPV_IDENTITY` (S17) and `--remove --agent` (S18).
- Constraints kept: ADR-0001 R1–R5, SR-1, SR-2, SR-3, SR-4, SR-5, SR-8, FR-11, FR-40, FR-69, NR-31.

# 4. Security Requirements

## SR-1 — No Secret Logging

Secret values shall never appear in:

- normal logs;
- debug logs;
- error messages;
- tracing output;
- panic output generated by project code.

Debug logging shall redact conservatively.

Child output: the stderr of every captured `op`, `flyctl`, `az` and `kubectl` call is held in memory only (never on disk) and shown only after the scrubber of NR-31 has masked secret values: at most 5 lines under the error of the call that failed, or every call's lines with `--verbose`. A child's stdout and anything opv sends on stdin (values, Kubernetes Secret manifests) are never shown; `--verbose` gives only stdout's size and JSON shape (NR-31). Registered values are masked on the raw text first, before control characters are stripped, and each value's stripped form and each line (4+ bytes) of a multi-line value are masked too. Every successful `op item get` registers its values, with or without `--verbose`.


**Documented exception (#92, settings health):** a health finding never holds a value, a part of one, its length or a digest, but it states one fact about a value it compares in memory: equality with another value (across environments or keys), membership in a fixed placeholder list, surrounding whitespace, a loopback address, or a `sk_test_`/`sk_live_` prefix. These facts are the point of the warning; `docs/usage.md` (Security model) says so for anyone publishing `ready --json`.

## SR-2 — Secret-Safe Types

Resolved secret values shall use a dedicated wrapper type whose `Debug` and `Display` implementations are redacted.

Example concept:

```rust
pub struct SecretValue(SecretString);

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<REDACTED>")
    }
}
```

Use a crate such as `secrecy` or an equivalent implementation where appropriate.

## SR-3 — No Secret CLI Arguments

Resolved secret values shall never be passed as subprocess command-line arguments.

Secret transmission to external tools shall use:

- stdin;
- environment variables;
- controlled in-memory APIs.

A producer (`opv provision`, FR-67) is argv exactly as committed in the contract, checked at load against the scrubber's secret patterns; its inputs and outputs travel only on its stdin and stdout, its environment is cleared to non-credential basics, and its stderr is wiped unread.

## SR-4 — No Plaintext Temporary Files

The CLI shall not create plaintext files containing resolved secrets, including temporary files.

One documented exception (FR-40): with Azure `deploy_credentials`, the Azure CLI itself stores the service principal's secret in opv's per-run `AZURE_CONFIG_DIR`. That directory is private to the user and removed when the run ends (success, error, Ctrl-C, SIGTERM, SIGHUP, SIGQUIT, and Windows console events; a killed run's directory is swept at the start of the next Azure run). Core dumps are disabled for opv and its children. Linux/WSL: RAM-only private dir (`$XDG_RUNTIME_DIR` on tmpfs, mode 0700). Windows: private dir (protected user-only ACL) with az's DPAPI-encrypted store; plaintext refuses. macOS: not supported for Azure deploy credentials. The exception does not apply to a federated Azure target (FR-40, #297): no Azure secret exists, and opv writes no Azure configuration directory; the CI job's own `azure/login` sign-in is removed by the workflow's `az logout` step.

The same exception covers docker's private `DOCKER_CONFIG` (`opv target op … registry-push`, design `provider-operations.md` §5.3): docker itself stores the target's deploy token in opv's per-run `DOCKER_CONFIG`. That directory is private to the user and removed when the run ends (success, error, Ctrl-C, SIGTERM; a killed run's directory is swept at the start of the next push). Linux only: RAM-only private dir (`$XDG_RUNTIME_DIR` on tmpfs, mode 0700, `config.json` mode 0600); a login docker stores anywhere else refuses. opv itself still writes no secret to any file.

## SR-5 — Least Privilege

A CI identity shall require only:

- read access to the required 1Password vault/items;
- the minimum Fly permissions required to manage secrets for the target application;
- on cloud targets, read and write on the opv-tagged store entries and update on the one runtime service. Read is needed for compare-before-write (FR-31); it adds no exposure, because the same values are readable through the CI 1Password token.

Deploy identities are per environment (FR-40): each environment's `deploy_credentials` item holds only what a sync of that environment needs (a Fly deploy token for one app; an Azure service principal limited to that Key Vault's opv-tagged secrets and that Container App), never a person's or an organisation-wide credential. Break-glass credentials (owner, admin, emergency access) are for people only, kept in 1Password, and never referenced by opv. In CI, one service-account token reads the environment's vaults; the target credential is a `deploy_credentials` item or the CI provider's OIDC federation. A federated Azure identity (FR-40, #297) is the CI deploy identity: it has only the target's deploy roles and trusts only the GitHub environment's subject (`repo:<owner>@<owner_id>/<repo>@<repo_id>:environment:<env>` by default, or the classic `repo:<owner>/<repo>:environment:<env>`), so the GitHub environment's protection rules decide who deploys. CI still only reads 1Password.

The CLI shall not require write access to 1Password for synchronization. Owner-guided `setup` may create a Secure Note or fill only missing declared fields after a concrete save confirmation. It preserves existing filled values and uses JSON stdin, never secret arguments or files. Because the owner may spend a long time at its prompts, `setup` reads the item again with `--cache=false` right before it writes: if the item's version moved since setup read it, nothing is overwritten; setup re-plans on the fresh item, keeps the values already entered in memory (they fill only fields that are still empty; a field filled elsewhere keeps its 1Password value and setup names it), says so and asks once more. A further change before the save writes nothing (`item_changed`). After the edit the same check as the tidy applies: exactly one version past the fresh read and every field setup wrote or kept present, else `item_changed` and a pointer to the item's history (final review, setup save). This write exception does not apply to synchronization or CI.

`opv provision` (FR-67) is a person's write too: refused for a service account, Connect, deploy credentials and CI, and in a production-tier or `confirm_env` environment also when `OP_SERVICE_ACCOUNT_TOKEN` or `OP_CONNECT_*` is set, or an `OP_SESSION_*` that this terminal's own `opv login` did not sign in (#353, [own-login-proof.md](own-login-proof.md)), so the write uses the 1Password app's authorization, a sign-in opv prompts for, or the person's own `opv login` in this terminal. CI never writes a set; vault access is the only permission.

A run by a signed-in person (not a service account, Connect or CI) may also tidy the item's layout (FR-43): one whole-item edit, JSON on stdin, nothing deleted, displaced values kept in `opv · kept`. Without write access the tidy is skipped with a note; no command needs write access to 1Password.

## SR-6 — Explicit Destructive Operations

Secret deletion shall require explicit user intent.

The CLI shall never infer that every secret present on a target but absent from configuration should be deleted.

## SR-7 — Shell Avoidance

The implementation shall not execute user-generated shell command strings.

Subprocesses shall use structured argument invocation via `std::process::Command` or `tokio::process::Command`.

## SR-8 — Memory Hygiene

Secret buffers should be zeroized when practical.

Copies of secret values should be minimized.

Security-sensitive dependencies should be kept small and audited.

# 4a. Resilience Requirements (NR-1 to NR-31)

Every realistic failure is a requirement (owner direction, 2026-10-08): designed for
resiliency, transparency, and to keep the user effective. The argument, mechanisms and tests
are in `docs/design/resilience.md`; each NR below is normative.

- **NR-1 Convergence.** Every command is safe to interrupt after any external call; re-running it reaches the same end state, and no intermediate state leaves a live reference to a missing or half-written value. Proven by an interruption-matrix test per flow.
- **NR-2 Unknown outcomes.** A write that fails, times out or is killed has an unknown outcome; opv reconciles by reading the state back before reporting. When it stays unknown, opv exits **9** ("outcome unknown; safe to re-run"), naming the step and the reconciled state. The runner records when the first target write started; after it, a read that times out or hits the spent run budget is exit 9 and never reports "nothing was changed", and a sign-in probe timeout is exit 9 too. An update the target refused with nothing applied (Azure: same revision, provisioning `Failed`) is exit 5 `update_refused` with `Next: opv doctor --env <env>`, so CI does not retry it. Extends FR-10.
- **NR-3 Bounded read retry.** Reads (never writes) are retried up to 3 attempts with jittered backoff (1 s, 2 s, 4 s) inside the run budget; a definite refusal (not found, auth) is never retried. The runner's API makes write-retry unrepresentable. Since v0.5 (UX review P16) the 1Password item read is diagnosed after its first failed attempt (`op whoami`, then `op vault get <vault_id>`) and retried only when the identity is signed in and can open the vault; otherwise the diagnosis is reported at once.
- **NR-4 Deadlines and progress.** Per-effect deadlines (probe 15 s, read 60 s, write 120 s, a write that waits for a rollout 15 min: `flyctl secrets deploy`, `az containerapp update`, `kubectl apply`/`replace`) and a run budget `--timeout` (default 1800 s, room for a 15-minute rollout write plus the reads and health waits around it). Waits poll with their own limit measured in elapsed monotonic time (never a sum of sleeps) and stop early when the run budget cannot hold one more poll, so their own message, naming the last state, comes before the budget error. Any wait, and a rollout write while it runs, prints progress on stderr at least every 15 s.
- **NR-5 Output cap.** Captured CLI output over 8 MiB is refused and the child killed.
- **NR-6 Validated outputs.** Every id, version and name read from a CLI is validated before reuse in argv or a document; unknown fields are ignored, missing required fields refused.
- **NR-7 Explicit scope, pinned environment.** Every call names its scope explicitly (Fly `--app`, Azure `--subscription` from the now-required `azure.subscription`, 1Password IDs) and runs with an environment that neutralises behaviour-changing user config and prompts.
- **NR-8 Detect, don't lock.** Concurrent edits and overlapping runs are detected (ownership tags, fingerprints, A/B compare, drift) and reported; opv takes no remote locks.
- **NR-9 Fewest calls.** One list per store, reads only for ready keys, writes only on difference, deploy only on change; `--json` reports calls per program and duration.
- **NR-10 Auth expiry.** Sign-in is probed before the first write; an auth failure after writes began is reported as such with the sign-in command and "re-run".
- **NR-11 No prompts.** No captured call can wait on a prompt (no TTY stdin, prompt-disabling env, no dynamic extension install); a would-be prompt surfaces as a timeout naming the sign-in fix.
- **NR-12 Signals.** SIGINT/SIGTERM/SIGHUP/SIGQUIT are forwarded to the running child (SIGQUIT as SIGTERM), which gets 5 s before it is killed; opv removes its private directories and exits 128 + the signal (130/143 for SIGINT/SIGTERM) naming the last completed step. On Windows a console control handler does the same and exits 130.
- **NR-13 Version drift.** `doctor` checks minimum versions of op, flyctl and az; adapter tests use recorded real outputs.
- **NR-14 OS differences.** Platform capabilities (stdin device, native op) are checked up front; value bytes are never re-encoded.
- **NR-15 Value edge cases.** Byte-exact round trip per adapter; values a target would mangle are refused before any call (FR-15, FR-22).
- **NR-16 Scale.** At most O(keys) calls; output starts with a one-line count summary (rows kept as they are, PR #63); `--product` scoping on status, plan and sync.
- **NR-17 All blockers at once.** A refusal names every blocking key and its next command in one run.
- **NR-18 Run summary.** Every mutating run ends with one summary (written, deployed, pruned, pending, unchanged, skipped, next step), mirrored in `--json`, consistent with the exit code.
- **NR-19 Next step on every error.** Every non-zero exit ends with exactly one `Next:` line holding a runnable command (extends FR-22), the last line on stderr; `run` is exempt only for its child's own exit code (amended 0.18.0: a failure before the child starts has its `Next:` like any other command). Every error carries an optional next step; one without falls back to its category's (the install or sign-in line for dependency and authentication, the same command for outcome unknown, `opv doctor` otherwise). Tested by error category and by CLI exit path.
- **NR-20 Guarded destruction.** Destructive flags stay explicit (SR-6); `--prune` lists names before acting (`will prune: <names>`); an environment with `confirm_env = true` requires `--confirm <env>` for `sync`, the only command that changes the target (`item skeleton` writes to 1Password and is exempt); a refusal is exit 6 before the first write, after the read-only checks so it also names any blocking keys (a `--confirm` naming another environment is refused before any call), with the exact command to re-run.
- **NR-21 No clock assumptions.** No decision compares wall-clock times across machines; deadlines use monotonic local time.
- **NR-22 Safe diagnostics.** `--verbose` adds program, argv, duration and outcome per call, followed by that call's scrubbed stderr and its stdout shape (NR-31). Child stderr is shown only scrubbed, stdout and stdin content never (SR-1).
- **NR-23 Preflight before the first write.** Mutating commands check every needed CLI, sign-in, provider reachability and target state read-only first; any failure stops the run with nothing written. The plan's own reads (the item read by IDs, the target's first list) are the CLI, sign-in and reachability checks, so preflight adds no second item read; tool versions stay with `doctor` (NR-13).
- **NR-24 Fly state.** Deleted (`dead`) apps are refused with the reason and next step. A deploy in progress is waited for (releases re-read every 5 s, a progress line at least every 15 s, within the run budget and at most 10 minutes) and refused with nothing written only if it is still running then. Suspended or pending apps (on the Machines platform: no machines), missing machines and stopped machines are a `warn` line; secrets are app-level so they still stage, and `--deploy` is skipped with `deploy skipped: <app> has no machines; staged secrets apply when machines start` (exit 0). `Partial` deploys are detected and reported with the exact command. Fixtures are recorded flyctl output (`tests/fixtures/fly/`).
- **NR-25 Azure state.** Soft-deleted or firewalled vaults, RBAC propagation delay (bounded wait with progress), resource locks, app provisioning in progress or failed, and revision mode are detected and handled or reported. Preflight has a mode: read commands (`status`, `plan`, `doctor`) run the same checks but never wait on an update in progress (provisioning `InProgress`, or any provider's equivalent); they print one note line on stderr and continue. Only `sync` waits, with progress, bounded by the run budget.
- **NR-26 1Password state.** Moved, archived or deleted items, removed vault access, rate limits and a locked desktop app are diagnosed by ID with the next command; never a title fallback (FR-13).
- **NR-27 Missing dependencies.** Each needed CLI is resolved once in preflight with the OS-specific install command; only the CLIs the chosen environment needs are required (FR-36).
- **NR-28 Provider outage.** Reads exhausted before any write ⇒ exit 9 "provider unavailable", naming the provider, the step and its status page (Azure: azure.status.microsoft, code `provider_unavailable`); nothing written. Applies to every read before a write, `status` and `plan` included. An outage after a write started is NR-2.
- **NR-29 Network glitches and proxies.** Covered by NR-3/NR-2; proxy and CA environment variables pass through to CLIs untouched.
- **NR-30 Eventual consistency.** After a write, the confirming read polls until it observes the written version or the deadline; a stale read is never reported as "unchanged".
- **NR-31 CLI output transparency.** Every failure shows what the CLI said, without leaking a secret. (1) Capture: the stderr of every captured call of every provider (`op`, `flyctl`, `az`, `kubectl`; reads, writes and probes) is read into a bounded, zeroized in-memory buffer (the last 64 KiB) and never written to disk; interactive calls (`run`, `setup`, `login`) keep the terminal. (2) Scrubbing: before any of it is shown, every registered value is replaced with `********`. Registered: all field values of every 1Password item read in the run and every `SecretValue` created (transformed by `ensure_prefix`, staged, read from a target). Each is matched raw, JSON-escaped (plain, ASCII-only `\uXXXX` as az writes it, and Go's form with `<`, `>`, `&` escaped, as kubectl writes it), Go-quoted (`%q`), Python-`repr`-quoted, standard base64 (the form a Kubernetes Secret manifest carries), base64url (padded and unpadded) and percent-encoded. Values under 4 bytes and their encodings are matched as whole tokens only. Then patterns mask secrets opv never handled: JWTs, `Authorization: Bearer <token>` (any value) and a bare `Bearer <token>` whose token has a digit or is at least 16 characters (prose such as "a Bearer header" is kept), `OP_SESSION_*=…`, `ops_…` service-account tokens, Azure `sig=`, `AccountKey=`, `SharedAccessSignature=` and `client_secret=`, PEM private-key blocks (also a block whose BEGIN line was cut off), well-known API key prefixes (`sk-`, `sk_live_`, `ghp_`, `xoxb-`, `AKIA…`), and `password=`, `token=`, `secret=`, `apikey=` assignments in `key=value` or `"key": "value"` form. Names and ids (a Key Vault secret id, a Secret name) stay readable. Escape sequences and control characters are removed and lines cut at 240 characters. The registry holds values in `Zeroizing` memory; its `Debug` shows a count. (3) On failure: when a call fails (a refused read, a write or probe exiting non-zero) and opv exits with a dependency, authentication, source, target or unknown-outcome error, the last ≤5 non-empty scrubbed lines follow the error's first line, labelled `  <program> said: <line>` (`op said:`, `flyctl said:`, `az said:`, `kubectl said:`), before the rest of the error's text and the single `Next:` line, which stays last (NR-19). An excerpt attaches only to the error made from its own call: every call takes a new call id and clears the excerpt when it starts, a failure is stored with its call id, and it is shown only if no later call started before opv exits. The one exception is the read-only diagnosis of that failure (`op whoami`, `op vault get`, `az account show`, `flyctl auth whoami`, kubectl's context and version checks, and the read-back after a failed write): those calls neither clear nor replace the excerpt. Configuration, policy and findings errors never show one. (4) With `--verbose`: each call line is followed by its scrubbed stderr (`    stderr: <line>`, at most 20) and its stdout shape (`    stdout: <n> bytes`, plus the top-level JSON keys or array length). (5) Never shown: stdout content, and what opv sends on stdin (values, Kubernetes Secret manifests, Container App and Deployment bodies). The error's `Display` is unchanged (tests and `--json` too). Limit: a value opv has not read yet (a failure before or during the item read) is masked only by the patterns.

---

# 5. CLI Surface

The surface of 0.5.0 (`opv --help`, `opv schema`; global options `--config`, `--timeout`, `--verbose`, `--color`):

```text
opv login [<env>] [-- <command>]
opv setup [--recipe <path>] [--account <a>] [--product <p>]
opv doctor [--env <env> [--product <p>]] [--json]
opv check <env> [--product <p>] [--json]
opv status [<env>] [--product <p>] [--all] [--json]
opv projects [--long] [--json]
opv run <env> [--product <p>] -- <command>
opv plan <env> [--product <p>] [--json]
opv sync <env> [--deploy] [--prune] [--confirm <env>] [--product <p>] [--expect-plan <id>] [--json]
         [--rotate <product/KEY>]... [--prune-immutable <product/KEY>]...
opv config export [<env>] [--json | --toml]
opv config import --vault <v> [--file <path>] [--project <p>] [--path <dir>]...
opv config edit
opv config check --file <path>
opv item skeleton <env> [--json]
opv explain <[product/]KEY> [--env <env>] [--json]
opv open <[product/]KEY> [--env <env>] [--print] [--json]
opv help [states | <command>]
opv init <env> --vault <title> --item <title> [--target <provider>] [--<provider>-<field> <v>]...
         [--add-env] [--force] [--file] [--project <p>] [--json]
opv add <[product/]KEY> [--kind secret|config] [--env <env>]... [--rule <name[=value]>]...
        [--guidance <text>] [--immutable] [--json]
opv completions <bash|zsh|fish|powershell>
opv schema
opv guide agent
```

History: v0.1 shipped `doctor`, `status`, `run`, `fly plan`, `fly sync`, `config export` and `item skeleton`; v0.2 added `--json` on `status` and `fly plan`, `explain`, `init` and config discovery (FR-25); v0.3 added `plan` and `sync` for every target (the `fly` aliases were removed in 0.4.0); v0.4 added `check` and `doctor --env`; v0.5 added the rest (`login` replaced `session` without an alias).

There is no generic `secret get` command, because printing raw values conflicts with the tool's primary safety goals.

---

# 6. Implementation Notes

## 6.1 Language

Rust is recommended because the project benefits from:

- static binaries;
- cross-platform distribution;
- strong type modeling;
- explicit resource ownership;
- safe subprocess handling;
- secret-safe wrapper types;
- low runtime dependency footprint.

## 6.2 Architecture

Prefer ports-and-adapters / hexagonal organization.

```text
src/
├── domain/
│   ├── environment.rs
│   ├── secret.rs
│   ├── secret_ref.rs
│   └── sync_plan.rs
│
├── application/
│   ├── doctor.rs
│   ├── plan.rs
│   ├── run.rs
│   └── sync.rs
│
├── ports/
│   ├── secret_source.rs
│   └── secret_target.rs
│
├── adapters/
│   ├── onepassword/
│   │   └── op_cli.rs
│   └── fly/
│       └── flyctl.rs
│
├── config/
│   └── toml.rs
│
└── cli/
    └── ...
```

Core orchestration must not know about subprocess syntax.

Decided in v0.3: the shipped layout keeps the flat `src/app`, `src/domain` and `src/adapters` modules. The target ports are synchronous, take the existing `CommandRunner`, and are `SecretStore` and `Runtime` as specified in FR-28 and the v0.3 design; the `SecretTarget` sketch below is superseded.

Example interfaces:

```rust
#[async_trait]
pub trait SecretSource {
    async fn resolve(
        &self,
        reference: &SecretRef,
    ) -> Result<SecretValue>;
}

#[async_trait]
pub trait SecretTarget {
    async fn metadata(&self) -> Result<SecretMetadataSet>;

    async fn stage(
        &self,
        secrets: &[ResolvedSecret],
    ) -> Result<StageResult>;

    async fn remove(
        &self,
        names: &[SecretName],
    ) -> Result<()>;
}
```

## 6.3 1Password Integration

Initial implementation should prefer the official `op` CLI rather than implementing 1Password authentication or API behavior.

Advantages:

- reuses supported 1Password authentication;
- supports interactive developer accounts and service accounts;
- reduces security-sensitive code in this project;
- preserves compatibility with `op://` references.

For `opv run`, prefer delegating directly to `op run` where possible rather than resolving secrets into the parent process.

## 6.4 Fly Integration

Prefer `flyctl` for normal Fly application secret operations.

Secret values must be transmitted through stdin.

Do not rely on undocumented Fly Machines API secret behavior unless Fly documents it as the supported application-secret interface.

The implementation should use Fly secret metadata/digests, when available, to avoid unnecessary deployment.

A safe synchronization sequence is approximately:

```text
read Fly metadata A
resolve desired secrets
stage desired secrets
read Fly metadata B

if A == B:
    report no change
else if --deploy:
    deploy/sync staged secrets
else:
    report staged changes
```

Exact behavior should be verified against the current Fly CLI semantics during implementation.

Decided in v0.1.0 (stage-and-compare): Fly digests cannot be computed locally, so `fly sync` stages, then compares the digests it read before and after. Names whose digest differs, or that had none before, count as changed. Deploy is gated: it runs only with `--deploy`, and only when something changed, a prune happened, or a managed name is still pending on Fly (status Staged or Partial) from an earlier run. Otherwise sync reports "nothing pending". A deploy on an app with no machines fails with exit 5.

## 6.5 Plan Model

Synchronization logic should produce a domain-level `SyncPlan` before mutation.

Example:

```rust
pub struct SyncPlan {
    pub additions: Vec<SecretName>,
    pub updates: Vec<SecretName>,
    pub removals: Vec<SecretName>,
    pub unmanaged: Vec<SecretName>,
}
```

The plan itself shall never contain resolved secret values.

This makes dry-run behavior and destructive-operation checks testable independently from Fly or 1Password.

## 6.6 Error Handling

Use typed errors.

Possible categories:

```text
ConfigError
DependencyError
AuthenticationError
SourceError
TargetError
PolicyError
ProcessError
```

User-facing errors should describe the operation and key name/reference where useful, but must never include secret values.

## 6.7 Testing

The project should require meaningful behavioral tests from the first release.

### Unit tests

Test:

- configuration parsing;
- secret reference validation;
- ownership/prune rules;
- synchronization planning;
- redaction;
- error mapping;
- no-op detection.

### Adapter tests

Mock subprocess execution for:

- `op`;
- `flyctl`.

Verify that secret values:

- do not enter command arguments;
- do not enter logs;
- are written only to intended stdin/environment channels.

### Integration tests

Where feasible, use disposable test accounts/apps or fixtures for:

- 1Password CLI behavior;
- Fly secret staging;
- digest/change detection.

Integration tests containing real credentials must run only in controlled CI contexts.

## 6.8 Observability

Logs should describe operations using names and counts only.

Good:

```text
Resolved 7 secret references.
3 Fly secrets will be updated.
No secrets require pruning.
```

Bad:

```text
DATABASE_URL=postgres://...
```

Structured JSON output may be provided for CI but must follow the same redaction rules.

## 6.9 Distribution

Initial distribution targets (v0.1.0 ships GitHub Releases and `cargo install --git`; Homebrew and crates.io arrive in v0.1.1):

- GitHub Releases;
- Homebrew;
- cargo install;
- prebuilt Linux/macOS binaries;
- Windows binary if practical.

Supply-chain practices should include:

- reproducible release workflow where feasible;
- checksums;
- signed release artifacts where practical;
- pinned GitHub Actions;
- Dependabot/Renovate;
- dependency auditing (`cargo audit`);
- release provenance/SLSA support when reasonable.

---

# 7. Non-Goals

The initial project shall not provide:

- a hosted service;
- a daemon;
- a database;
- a web UI;
- user management;
- its own encryption system;
- secret editing/storage;
- automatic credential rotation;
- PKI;
- dynamic database credentials;
- audit-log replacement for 1Password or Fly.

Those concerns remain the responsibility of the secret source or runtime platform.

---

# 8. MVP Acceptance Criteria

Version 0.1 is acceptable when:

1. `opv doctor` validates a developer/CI environment.
2. `opv run dev -- <command>` runs without plaintext secret files.
3. `opv fly plan prod` reports intended changes without exposing values.
4. `opv fly sync prod` stages configured secrets safely.
5. `--deploy` deploys only when secret state changed.
6. `--prune` can remove only explicitly managed secrets.
7. CI operation is fully non-interactive.
8. A read-only 1Password service account is sufficient.
9. Secret values do not appear in logs, debug output, CLI arguments, or temporary files.
10. Core planning and security behavior has automated test coverage.
11. A full fleet `fly sync` (§10) costs at most 4 1Password requests per environment.
12. `status` reports missing, extra and rule-failing keys for every product without printing values (a field of the other type is accepted, FR-14).
13. An immutable key that differs from the target is reported and not staged unless `--rotate` names it.
14. `config export` never emits a secret-kind field.

Version 0.2 is acceptable when, in addition to 1–14:

15. (Removed in 0.7.0 with the simple profile, FR-20.) A simple-profile file (FR-20) passed `status`, `fly plan` and `fly sync` against one item per environment, within the request budget of item 11, and `--prune` touches only declared keys.
16. Every fleet file accepted by v0.1.0 behaves the same in v0.2.
17. `status --json` and `fly plan --json` carry `schema_version`, contain no value (checked by a test that plants known values and searches the output), and exit with the same codes as the text output.
18. `opv explain` prints the reference, kind, Fly name, rules and guidance, and an `op item get` command without `--reveal`; it makes no 1Password or Fly call and emits no value or value fragment.
19. `doctor` ends with a "Next step" line naming a safe command, and never prompts.
20. `opv init` writes a `secrets.toml` with IDs, names and kinds only, refuses to overwrite without `--force`, writes to 1Password only as FR-43 allows a signed-in person, and no title lookup is reachable from `fly sync`, `fly plan`, `status` or `config export`.
21. `ensure_prefix` + `pattern` reproduce `transform = "signoz_ingestion_header"` exactly, and the alias still works with a deprecation warning.
22. Without `--config`, `secrets.toml` is found in a parent directory and its path is printed on stderr; `--config` overrides; files are never merged.
23. Items 9 and 10 hold for every new command and flag.
24. Every rule failure carries a reason from its rule's fixed set (FR-22); a marker-value test proves no reason contains any byte of the value, and `pem_private_key` reports each of its seven reasons.
25. Each FR-26 situation, simulated with a fake `op`, prints its platform-specific next command and exits with its category; an expired session reports exit 7 and the sign-in command, never "run op item get to see why".
26. `install.sh` installs, updates and pins versions on Linux (x86_64, aarch64, WSL) and macOS (x86_64, arm64, Rosetta), verifies the checksum before replacing anything, and fails closed on an unknown platform or a mismatch (FR-27).

## v0.2 scope

Rejected or deferred from the 2026-10-07 ergonomics review:

- **Pre-declared sync policy** (deploy or prune by configuration): rejected, because it replaces explicit per-run intent (FR-8, FR-9, SR-6).
- **Rotation epoch** (rotate immutable keys by bumping a counter): rejected, because rotation must stay a per-key explicit act (FR-16, SR-6).
- **Generic target trait** (formal `SecretTarget` for many targets): deferred until a second target is funded. Funded in v0.3 as the `SecretStore` and `Runtime` ports (FR-28).
- **Exact change detection in `fly plan`**: done in 0.6.0 by the version ledger (FR-54, #36): a person's sync records each written name's digest and a keyed fingerprint, so `plan` compares exactly without staging.
- **Merging `pattern` into `regex`**: done in 0.6.0 (FR-24, #37): `regex` checks the staged value. `pattern` is removed in 0.7.0 (FR-60).

Version 0.3 is acceptable, per phase, when in addition to 1–26:

27. Every Fly command produces byte-identical `flyctl` argv, stdin and output before and after the move onto the ports (characterization tests), and `app/` and `domain/` reach Fly only through the ports (`init`, which writes a Fly configuration, and `doctor`, which checks the installed vendor CLIs, excepted; `doctor` gains per-adapter checks in P1).
28. `opv plan` and `opv sync` behave as `fly plan` and `fly sync` on Fly targets; the `fly` forms still work and print a deprecation warning.
29. A secret is written to the store and bound by a pinned version reference; a config field is a plain runtime env var, or a store reference with `config = "store"`. No configuration routes a secret to plain env.
30. `sync` without `--deploy` changes nothing the running app can see, including after a restart; `status` reports the pending deploy.
31. A run where 1Password, the store and the bindings already agree writes nothing, deploys nothing and reports no change.
32. Store-name collisions and size-limit violations fail at configuration load or rule check, naming the key, before any cloud call.
33. A runtime change touches only managed names; a concurrent change to the unmanaged part fails with the changed paths and a re-run exit.
34. `--prune --deploy` deletes a store entry only after a healthy revision no longer references it, and refuses an entry without the ownership tag.
35. A missing runtime-identity grant blocks `--deploy` and names the identity and the entry.
36. Items 9 and 10 hold for every adapter, checked by a shared marker-value test that config values never reach argv either.

Version 0.4 is acceptable when, in addition to 1–36 (item 42 supersedes items 21 and 28, which described the deprecated forms):

37. `opv check` reports every selected key by name with no value, makes no target call, ignores other products' sections when `--product` is given, and exits 8 on blocking keys, 3 without `op` and 7 when signed out.
38. `opv run` removes other products' and mode-skipped declared names, keeps PATH and undeclared variables, passes the child's exit status through, and does not leak an outer product's key into a nested run (real child-process tests).
39. A key named `PATH`, `HOME`, `XDG_CONFIG_HOME` or `OP_*` is a configuration error.
40. `opv init` without `--fly-app` writes a run-only environment; with it, output is unchanged.
41. `doctor` reports `op local run` on every run off Windows: a Windows `op.exe` fails a local-only scope and warns otherwise, with every other check and a `Next step` line still printed.
42. `opv fly plan` / `opv fly sync` are removed (usage error, exit 2), and `transform = "signoz_ingestion_header"` is a configuration error naming the key and its replacement.
43. Items 9 and 10 hold for every new command and flag.

## v0.4 scope

- **Removed, as promised:** the `fly plan` / `fly sync` aliases (deprecated in v0.3) and the `signoz_ingestion_header` transform alias (deprecated in v0.2).
- **Owner-run, not automated:** live dogfooding receipts for #52, #53 and #54, with a disposable development item; those issues stay open until recorded.
- **Not provided:** remote credential forwarding (infra #524, zonetico-saas #565) and automatic Windows desktop-to-Linux execution.

## v0.3 scope

Rejected or deferred from the 2026-10-08 multi-cloud review:

- **AWS Lambda runtime**: deferred, because Lambda env vars cannot reference Secrets Manager, so FR-29 cannot hold without app-side code. Backlog: #34.
- **Separate Cloud Run functions adapter**: not needed, because current Cloud Run functions are Cloud Run services; confirmed in P4. Backlog: #35.
- **Value-entropy heuristic** to catch a secret stored as a text field: rejected as unproven and prone to false positives. The 1Password kind is explicit (FR-14) and every plan lists env-routed names.

---

# 9. Guiding Principle

The project should stay narrowly focused:

> **1Password owns secrets. The runtime platform consumes secrets. The CLI safely connects the two.**

If a feature requires the CLI to become a new source of truth, secrets database, identity provider, or secrets platform, it is probably outside the intended scope.

---

# 10. Fleet Profile (first consumer: `matt-cochran-products/infra`)

The first deployment runs many products inside **one Fly app per environment**, each product a container whose launcher maps only its own names. The general model in §2–§3 is one environment ↔ one Fly app ↔ a flat list of keys. The fleet profile adds a product dimension without adding product-specific code.

## 10.1 Store layout

```text
vault <name>-<environment>   item <name>   section <product>   field <KEY>
                                                               concealed = secret, text = config
```

One vault per environment is the isolation boundary: service accounts are granted whole vaults, not items. One item per environment keeps a release to one read (FR-13).

Nobody has to lay this out by hand: reads are tolerant and a signed-in person's run tidies the item to this layout (FR-43).

## 10.2 Configuration

```toml
[profile]
kind = "fleet"

[environments.prod]
vault_id = "…"            # IDs, not names (FR-13)
item_id  = "…"
fly.app  = "mcproductlabs-portfolio-production"
fly.secret_name = "FLEET__{PRODUCT}__{KEY}"   # naming template; defines the managed set (FR-8)

[environments.prod.modes]
allumata.payments = "off"                      # inputs to prefix_by_mode rules

[products.allumata.keys.OPENAI_API_KEY]
kind = "secret"
environments = ["prod"]
rules = { prefix = "sk-", not_prefix = "sk-or-" }
guidance = "OpenAI platform / API keys …"

[products.allumata.keys.INTEGRATION_ENC_KEY]
kind = "secret"
environments = ["staging", "prod"]
immutable = true
rules = { base64_bytes = 32 }

[products.allumata.keys.SIGNUP_POLICY]
kind = "config"
environments = ["staging", "prod"]
rules = { enum = ["open", "invite_only"] }
```

The consumer may generate this file from its own catalog; opv reads only this file. Product names are upper-cased into the template (`allumata` → `ALLUMATA`).

The `fly` section is optional per environment: an environment used only for `run`, `config export` and `item skeleton` (for example `dev`) omits it, and `status` and the `fly` commands refuse it with a configuration error. `vault_id`, `item_id` and `fly.app` must match `^[A-Za-z0-9][A-Za-z0-9._-]*$`.

Since 0.7.0 there is one configuration form (FR-60): the simple profile below was removed (FR-20). Historical note: since v0.2: fleet stays the default profile and is unchanged; every v0.1.0 fleet file keeps working. A second profile, `kind = "simple"` (FR-20), serves one app per environment with a flat `[keys]` map: no products, no template, and the field name is the Fly name. `profile.kind` stays required, so a file always says which profile it uses. Both profiles share the environment table, the rules, the one-item read (FR-13) and the managed-set rule (FR-8).

## 10.3 Coexistence with other automation

Other tools stage names outside the managed set on the same Fly app (database URLs from Terraform state, generated keys). opv must:

- stage with `--stage` semantics and never deploy unless `--deploy` is passed, so one later deploy applies everything staged by every tool;
- never read, compare or prune names outside its managed set.

## 10.4 Local development

Since v0.4: local-only environments, `opv check`, scoped `doctor`, managed-key isolation in `run` and WSL support are specified in FR-34 to FR-36.

`run` maps a product's keys to plain names for the child process (`OPENAI_API_KEY`, not the fleet name) and resolves `op://<vault>/<item>/<product>/<KEY>` references through `op run`.

---

# 11. Prior Art: `significa/1password-secrets`

[significa/1password-secrets](https://github.com/significa/1password-secrets) (Python, MIT per `setup.py`) solves a similar problem: 1Password secure notes holding `.env` text, pulled locally or imported to Fly. opv borrows its workflow, not its code. If any code is ported, keep its MIT notice.

**Keep:**

- the flow: read item → compute change → stage on Fly → `fly secrets deploy`;
- lookup by naming convention instead of a per-key mapping;
- a diff before any write, showing names only;
- share links for handing one item to someone.

**Reject**, because each one breaks a requirement above:

| Their behavior | Breaks |
|---|---|
| Debug log prints the parsed secrets (`logger.debug(f"Secrets loaded…{json.dumps(secrets)}")`) | SR-1 |
| `op item create/edit … notesPlain=<all secrets>` passes values as command-line arguments | SR-3 |
| `edit` writes secrets to a `NamedTemporaryFile` for the editor | SR-4 |
| `local pull` writes `./.env` | FR-4 |
| Deletes every Fly secret not in the note, after a y/n prompt | FR-8, FR-9, SR-6 |
| Writes "last imported at" back to 1Password on every import | FR-11, SR-5 |
| Finds items by `op item list` + title substring | FR-13 |
| One `.env` text blob per Fly app | FR-14, §10.1 (one typo breaks every product; coarse history) |

## CI reader immutable issuance proof (#304)

A restricted CI reader may verify an owner-approved immutable native issuance receipt
against its own native account/user UUID, exact read-only boundary vault set, access
contract and evidence validity. Requested flags, names and successful item reads are
not grant proof. Owner issuance is opt-in through the existing confirmed access flow;
no reader Manage permission or write-denial probes are permitted. The public metadata
contract and qualification boundary are specified in [reader-grants](../reader-grants.md).
