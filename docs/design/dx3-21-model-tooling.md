# DX3-21: DSL output, `py-authz test`, `check` and `diff`

**Status:** shipped (batch 5, 2026-12-02).

## Problem

Python models can be generated and synced, but not *reviewed* in the
notation OpenFGA users read (the DSL), or *asserted* in CI the way
`fga model test` suites allow. Checking one tuple or previewing a sync
also meant writing code.

## Design

- **`py_authz/modeling/dsl.py`**: `to_dsl(model_json) -> str`, a
  JSON → DSL renderer for schema 1.1.
  - Direct types: `[user, user:*, team#member, user with cond]`.
  - Rewrites: computed relations, `x from parent`, and `or`/`and`/
    `but not`, parenthesised when nested.
  - `condition name(p: type) { expr }` blocks.
  - Not a parser: DSL → JSON stays with the `fga` CLI.
  - `generate-model --format dsl` uses it.
- **`py-authz diff`** runs `ModelLifecycle.plan()` against the store: a
  type/relation summary of what a `sync` would change, with no upload.
  `--exit-code` exits 1 on a difference, for CI. `--json` is
  supported.
- **`py-authz check USER RELATION OBJECT`** is one check against a
  store.
  - Options: `--context JSON`, repeatable `--contextual-tuple U R O`,
    `--consistency higher|minimize` and `--json`.
  - Prints `allowed` or `denied`. `--fail-on-deny` exits 1 on denial,
    for scripts.
- **`py-authz test FILE...`** runs OpenFGA's model-test YAML format, the
  same files `fga model test` reads:
  - Supported fields: `model` (inline JSON), `model_file` (`.json`),
    top-level and per-test `tuples`/`tuple_file(s)` (conditional tuples
    included), and per test `check`, `list_objects` and `list_users`
    with `assertions`.
  - Without a model in the file, the model is generated from `--module`.
  - **Backends:**
    - With `--api-url` / `FGA_API_URL`: an ephemeral store per test on
      a real OpenFGA (model upload, tuples, assertions, then delete). This
      gives full fidelity, including conditions.
    - Otherwise: the in-memory testkit with the `--module` models, so it
      runs in CI with no server. The testkit can't evaluate conditions,
      so a suite using `context` or conditional tuples is refused there
      with a clear message, never run with wrong answers.
  - `.fga` DSL model files need a real server and the `fga` CLI to
    convert them, so the command says so instead of half-parsing DSL.
  - Output is one line per failure plus a summary, or `--verbose`/
    `--json`. It exits 1 if any assertion fails.
  - YAML needs PyYAML, which is now in the `cli` extra. JSON files work
    without it.

## Not doing

- A DSL parser. It is a grammar the `fga` CLI already maintains, and
  py-authz models are written in Python.
- `fga model test`'s `list_users` `excluded_users` field (rare). It is
  rejected with a message rather than ignored.
