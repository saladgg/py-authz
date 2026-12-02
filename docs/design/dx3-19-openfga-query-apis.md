# DX3-19: consistency, ListUsers, BatchCheck, Expand, ReadChanges

**Status:** shipped (batch 5, 2026-12-02). `expand` already shipped
with ARCH3-8.

## Client (`OpenFGAClient`)

- **Consistency.** A `Consistency` enum (`MINIMIZE_LATENCY`,
  `HIGHER_CONSISTENCY`).
  - Every read takes a per-call `consistency=`, falling back to the
    client's or connection's `consistency=` default: `check`,
    `batch_check`, `list_objects`, `list_users`, `expand` and
    `read_tuples`.
  - `None` (the default) leaves the field off the request, so the server
    keeps its own default and older servers see no change.
- **`list_users(object, relation, user_filters, ...)`** wraps
  `POST /list-users`. OpenFGA's typed results (`object`, `userset`,
  `wildcard`) are flattened to tuple-style strings: `user:alice`,
  `group:eng#member` and `user:*`.
- **`batch_check(checks, ...)`** wraps `POST /batch-check` (OpenFGA
  1.8+).
  - `checks` is a list of `{user, relation, object, contextual_tuples?,
    context?}`. The result is `list[bool | Exception]` in input order.
  - A per-item error is returned as an `UpstreamRequestRejected` in that
    item's slot. A whole-request failure raises.
  - Calls are chunked at 50, the server's default
    `max-checks-per-batch-check`, and correlation ids are list indexes.
- **`read_changes(type=None, page_size=None, continuation_token=None,
  start_time=None)`** wraps `GET /changes`. It returns `{"changes":
  [{operation, user, relation, object, timestamp}], "continuation_token"}`.

## Engine and `Authz`

- **`AuthzRequest.consistency`** is a new optional field. A
  `HIGHER_CONSISTENCY` request skips the cache **read**, so you can
  `grant()` and then check right away and see the new tuple. It still
  writes the fresh result back. `Authz.enforce/can/require` take
  `consistency=`.
- **`bulk_enforce`** now answers cache hits first and sends the misses
  through `batch_check` when the client has it (the testkit doesn't).
  - Each result is cached, audited and counted in metrics exactly as
    `enforce()` would.
  - If the server lacks `/batch-check` (404), the engine falls back to
    the old bounded fan-out and remembers that.
  - Results now come back **in input order**. They used to come back in
    completion order, despite the docstring.
  - New `Authz.bulk_enforce(checks)` takes `(action, identity,
    resource)` triples.
- **`Authz.list_users`, `Authz.expand` and `Authz.read_changes`** are
  thin pass-throughs, like `read_tuples`.
- **`Authz.invalidate_from_changes(continuation_token, *, type=None)`**
  turns ReadChanges into cache invalidation for tuples written by other
  systems.
  - It reads every page since the token. For each changed plain user it
    drops that identity's cached decisions (`identity_prefix`).
  - A userset or wildcard subject (`group:eng#member`, `user:*`) can
    affect anyone, so that purges the engine's whole namespace.
  - It returns the token to pass next time. Run it on a timer. Persisting
    the token is up to the caller.

## Testkit

`InMemoryFGAClient.list_users` evaluates `check` for each subject seen
in its tuples, so the testkit stays a faithful oracle for unit tests.
`consistency` is accepted and ignored. There is no `batch_check`, which
exercises the engine's fan-out path.

## Not doing

- `StreamedListObjects`. `list_objects` already caps and times out
  (REL3-17).
- Read-after-write consistency by default. `HIGHER_CONSISTENCY` costs
  latency on every check, so it stays opt-in per call or per client.
