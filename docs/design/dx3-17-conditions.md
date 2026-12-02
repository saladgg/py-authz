# DX3-17: conditions, wildcards and usersets in models and grants

**Status:** shipped (batch 5, 2026-12-02).

## Problem

Generated models couldn't declare OpenFGA conditions, so the `context`
passthrough on `enforce`/`can` had nothing to evaluate. Time-bound grants,
IP allow-lists and similar ABAC patterns need a raw model.
ARCH3-6 already added wildcard (`user:*`) and userset (`team#member`)
subjects to `Relation(subjects=...)` and the testkit. Conditions are the
remaining gap.

## Design

- **`py_authz.modeling.Condition(name, expression, parameters)`** declares
  a condition:
  - `parameters` maps names to OpenFGA type names (`"timestamp"`,
    `"duration"`, `"string"`, `"list<string>"`, `"map<int>"`...).
  - Names and types are checked when the condition is constructed.
  - `.to_openfga()` emits the model's `conditions` entry. The expression
    is CEL and is passed through unchanged; OpenFGA compiles it on
    upload.
- **Conditional subjects**:
  - `non_expired.on("user")` in `subjects=[...]` returns a `str` (so
    `Relation.subjects` stays `list[str]`) equal to
    `"user with non_expired"`, which still carries its `Condition`.
  - The generator emits
    `{"type": "user", "condition": "non_expired"}` and collects every
    referenced condition into the model's `conditions` block.
  - A plain string `"user with x"` is accepted only if some subject in
    the model declares `x` through `.on()`, so the definition is known.
  - Two different definitions with the same name raise an error.
  - As in OpenFGA, `[user, user with c]` allows both unconditional and
    conditional tuples.
- **Validator:** a subject's `condition` must name an entry in
  `model["conditions"]`.
- **Grants:**
  - `Authz.grant(..., condition=ConditionRef(name, context))`.
    `Condition.ref(**context)` is the shorthand.
  - `grant_many` takes an optional 4th tuple element.
  - `ContextualTuple(condition=...)` covers per-request tuples.
  - Revoking needs no condition: OpenFGA deletes by user, relation and
    object.
- **Testkit:**
  - Tuples remember their condition.
  - Strict mode checks a conditional write against `user with c`, as
    OpenFGA does.
  - CEL isn't evaluated in Python. Instead, `condition_evaluators=
    {"non_expired": lambda ctx: ...}` receives the merged context, with
    the tuple's own context taking precedence over the request's, as in
    OpenFGA.
  - A conditional tuple with no evaluator raises `ConfigurationError`
    rather than guessing.
  - A missing parameter (`KeyError`) is rejected the way OpenFGA rejects
    it.
- **Cache:** already safe. Requests carrying `context` or contextual
  tuples bypass the decision cache.

## Not done

- No CEL evaluation in the testkit. `py-authz test --api-url` runs
  conditional model tests on a real OpenFGA.
- Revoke-and-regrant to change a tuple's condition. OpenFGA has no
  in-place update, and neither does this library.
