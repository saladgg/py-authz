"""
Carry out an onboarding plan, or undo it.

Neither Keycloak nor OpenFGA has a transaction that spans the other, so
each step registers how to undo itself before the next one runs. On any
failure (including a `checks` entry that doesn't hold) the completed steps
are undone in reverse. Only what this run created is undone: objects the
plan found already in place are never touched.

Order: tenant store, Keycloak, relationships, checks, control-plane roles,
invites. An interrupted run therefore leaves accounts that can do nothing
rather than access nobody verified, and emails go out only on success.
"""

import json
import logging
from collections import Counter
from collections.abc import Awaitable, Callable
from typing import Any

from py_authz.clients.keycloak import KeycloakAdminClient
from py_authz.clients.openfga import OpenFGAConnection
from py_authz.control_plane.auth import CurrentPrincipal
from py_authz.control_plane.errors import public_message
from py_authz.control_plane.onboarding.planner import (
    Action,
    OnboardingPlan,
    OnboardingPlanner,
    role_name,
)
from py_authz.control_plane.onboarding.template import TemplateTuple, resolve_ref
from py_authz.control_plane.rbac_model import Tenant
from py_authz.core.exceptions import ServiceTimeout
from py_authz.core.tenant_manager import TenantManager
from py_authz.core.tuple_rules import split_object
from py_authz.core.types import Consistency, Identity, Resource
from py_authz.modeling.conditions import ConditionRef

logger = logging.getLogger("py_authz.control_plane.onboarding")

#: OpenFGA's per-request limit; one batch is written (or not) atomically.
_TUPLE_BATCH = 100

PLAN_CHANGED = "Something changed since the preview. Preview the template again before applying it"


class OnboardingProvisioner:
    """
    Args:
        lock_manager: Serializes runs for one tenant. Redis-backed when
            the control plane has more than one replica.
        send_invites: Email new users a set-password link once everything
            succeeded. Needs SMTP on the realm.
    """

    def __init__(
        self,
        *,
        planner: OnboardingPlanner,
        tenant_manager: TenantManager,
        model_registry,
        multi_tenant_authz,
        rbac_authz,
        connection: OpenFGAConnection,
        lock_manager,
        send_invites: bool = False,
    ):
        self._planner = planner
        self.tenant_manager = tenant_manager
        self.model_registry = model_registry
        self.multi_tenant_authz = multi_tenant_authz
        self.rbac_authz = rbac_authz
        self.connection = connection
        self._lock_manager = lock_manager
        self.send_invites = send_invites

    @property
    def keycloak(self) -> KeycloakAdminClient | None:
        return self._planner.keycloak

    async def apply(
        self,
        text: str,
        *,
        tenant_id: str,
        digest: str,
        reason: str,
        principal: CurrentPrincipal,
    ) -> dict[str, Any]:
        """
        Apply the plan identified by `digest` and return the job result.
        A result with `failed` means nothing was kept, except what
        `rollback_failed` lists.
        """
        try:
            async with self._lock_manager.lock(f"py_authz:onboard:{tenant_id}"):
                # Planned again under the lock: another run may have finished
                # between the request and now, and undoing this one must not
                # remove what that one created.
                plan = await self._planner.plan(text, principal)
                if plan.digest != digest:
                    return _failure(tenant_id, "plan", PLAN_CHANGED)
                return await _Run(self, plan, tenant_id, reason, principal.identity).execute()
        except Exception as exc:  # planning or locking; a run reports its own
            logger.exception(_event("onboarding_failed", tenant_id))
            return _failure(tenant_id, "plan", public_message(exc))


class _StepFailed(Exception):
    """A failure whose message is already fit for the operator."""


class _Run:
    """One execution of one plan."""

    def __init__(
        self,
        owner: OnboardingProvisioner,
        plan: OnboardingPlan,
        tenant_id: str,
        reason: str,
        actor: Identity,
    ):
        assert plan.template is not None  # noqa: S101 — only valid plans have a digest
        self.owner = owner
        self.plan = plan
        self.template = plan.template
        self.tenant_id = tenant_id
        self.reason = reason
        self.actor = actor
        self.tenant = Resource(type=Tenant.type, id=tenant_id)
        self.store_id = plan.store_id
        self.user_ids = dict(plan.user_ids)
        self.group_ids = dict(plan.group_ids)
        self.roles = dict(plan.roles)
        self.new_users: list[str] = []
        self._undo: list[tuple[str, Callable[[], Awaitable[Any]]]] = []

    async def execute(self) -> dict[str, Any]:
        todo = [a for a in self.plan.actions if a.status == "create"]
        step = self.tenant_id
        try:
            # Even an existing tenant may have been resolved before by a
            # cached client bound to an older store (REL3-4).
            await self.owner.multi_tenant_authz.evict(self.tenant_id)
            pending: list[Action] = []
            for action in todo:
                if action.kind == "relationship":
                    pending.append(action)
                    if len(pending) < _TUPLE_BATCH:
                        continue
                step = action.target
                if pending:
                    step = pending[0].target
                    await self._write_relationships(pending)
                    pending = []
                if action.kind != "relationship":
                    step = action.target
                    await getattr(self, f"_do_{action.kind}")(*action.args)
            if pending:
                step = pending[0].target
                await self._write_relationships(pending)
        except BaseException as exc:
            undone, stuck = await self._roll_back()
            if not isinstance(exc, Exception):
                raise  # shutdown: the job is recorded as cancelled
            if isinstance(exc, ServiceTimeout) and exc.service == "keycloak":
                # Keycloak may have done it anyway, and there's no id to undo.
                stuck.append(f"{step} (timed out, check it in Keycloak)")
            if isinstance(exc, _StepFailed):
                message = str(exc)
            else:
                logger.exception(_event("onboarding_failed", self.tenant_id))
                message = public_message(exc)
            return _failure(self.tenant_id, step, message, rolled_back=undone, stuck=stuck)

        created = Counter(a.kind for a in todo if a.kind != "check")
        logger.info(_event("onboarding_succeeded", self.tenant_id, created=dict(created)))
        return {
            "tenant_id": self.tenant_id,
            "store_id": self.store_id,
            "created": dict(created),
            "already_existed": len(self.plan.actions) - len(todo),
            "checks_passed": len(self.template.checks),
            # Keycloak changes aren't in audit_logs; this is their record.
            "identity_changes": [a.target for a in todo if a.kind.startswith("keycloak_")],
            "warnings": await self._invite(),
        }

    # ------------------------------------------------------------------
    # Steps: `_do_<action kind>(*action.args)`
    # ------------------------------------------------------------------

    async def _do_tenant(self) -> None:
        result = await self.owner.tenant_manager.ensure(self.tenant_id)
        if not result.created:
            raise _StepFailed(PLAN_CHANGED)  # someone else's: not ours to undo
        self.store_id = result.store_id

        async def undo() -> None:
            await self.owner.tenant_manager.deprovision(
                self.tenant_id, model_registry=self.owner.model_registry
            )
            await self.owner.multi_tenant_authz.evict(self.tenant_id)

        self._undo.append((f"tenant {self.tenant_id}", undo))

    async def _do_keycloak_role(self, name: str) -> None:
        full = role_name(self.tenant_id, name)
        entry = next(r for r in self.template.roles if r.name == name)
        await self._kc.create_role(full, tenant_id=self.tenant_id, description=entry.description)
        self._undo.append((f"realm role {full}", lambda: self._kc.delete_role(full)))
        created = await self._kc.get_role(full)
        if created is None:
            raise _StepFailed(PLAN_CHANGED)
        self.roles[name] = created

    async def _do_keycloak_group(self, name: str) -> None:
        group_id = await self._kc.create_group(
            name or self.tenant_id,
            tenant_id=self.tenant_id,
            parent_id=self.group_ids[""] if name else None,
        )
        self.group_ids[name] = group_id
        self._undo.append(
            (f"group /{self.tenant_id}/{name}", lambda: self._kc.delete_group(group_id))
        )

    async def _do_keycloak_group_role(self, group: str, role: str) -> None:
        group_id, ref = self.group_ids[group], self.roles[role]
        await self._kc.add_group_role(group_id, ref)
        self._undo.append(
            (f"role {role} on group {group}", lambda: self._kc.remove_group_role(group_id, ref))
        )

    async def _do_keycloak_user(self, username: str) -> None:
        entry = next(u for u in self.template.users if u.username.lower() == username)
        user_id = await self._kc.create_user(
            username=username,
            email=entry.email,
            first_name=entry.first_name,
            last_name=entry.last_name,
        )
        self.user_ids[username] = user_id
        self.new_users.append(username)
        self._undo.append((f"user {username}", lambda: self._kc.delete_user(user_id)))

    async def _do_keycloak_membership(self, username: str, group: str) -> None:
        user_id, group_id = self.user_ids[username], self.group_ids[group]
        await self._kc.add_user_to_group(user_id, group_id)
        self._undo.append(
            (
                f"{username} in group {group}",
                lambda: self._kc.remove_user_from_group(user_id, group_id),
            )
        )

    async def _do_keycloak_user_role(self, username: str, role: str) -> None:
        user_id, ref = self.user_ids[username], self.roles[role]
        await self._kc.add_user_role(user_id, ref)
        self._undo.append(
            (f"role {role} on {username}", lambda: self._kc.remove_user_role(user_id, ref))
        )

    async def _write_relationships(self, actions: list[Action]) -> None:
        authz = await self.owner.multi_tenant_authz.for_tenant(self.tenant_id)
        batch = [self._grant(self.plan.tuples[a.args[0]]) for a in actions]
        if self.plan.store_id is not None:
            # Registered first: a write that timed out may still have been
            # applied. (A tenant this run created is deleted whole.)
            self._undo.append(
                (
                    f"OpenFGA relationships ({len(batch)})",
                    lambda: authz.revoke_many(
                        [grant[:3] for grant in batch],
                        reason=f"onboarding rolled back: {self.reason}",
                        actor=self.actor,
                    ),
                )
            )
        await authz.grant_many(batch, reason=self.reason, actor=self.actor)

    async def _do_check(self, index: int) -> None:
        check = self.template.checks[index]
        allowed = await self.owner.connection.client(self.store_id).check(
            resolve_ref(check.user, self.user_ids),
            check.relation,
            resolve_ref(check.object, self.user_ids),
            context=check.context or None,
            consistency=Consistency.HIGHER_CONSISTENCY,
        )
        if allowed != check.allowed:
            raise _StepFailed(
                f"checks[{index}] expected {'allowed' if check.allowed else 'denied'}, but it is "
                f"{'allowed' if allowed else 'denied'}"
            )

    async def _do_operator_role(self, subject: str, role: str) -> None:
        identity = Identity(id=resolve_ref(subject, self.user_ids))
        # Before writing, as for relationships: deleting is idempotent.
        self._undo.append(
            (
                f"{role} role of {subject}",
                lambda: self.owner.rbac_authz.revoke(
                    identity,
                    role,
                    self.tenant,
                    reason=f"onboarding rolled back: {self.reason}",
                    actor=self.actor,
                ),
            )
        )
        await self.owner.rbac_authz.grant(
            identity, role, self.tenant, reason=self.reason, actor=self.actor
        )

    # ------------------------------------------------------------------

    @property
    def _kc(self) -> KeycloakAdminClient:
        assert self.owner.keycloak is not None  # noqa: S101 — else no keycloak_* action is planned
        return self.owner.keycloak

    def _grant(self, item: TemplateTuple) -> tuple[Any, ...]:
        user, relation, object_ = item.key(self.user_ids)
        type_name, object_id = split_object(object_)
        condition = (
            ConditionRef(item.condition.name, item.condition.context) if item.condition else None
        )
        return (Identity(id=user), relation, Resource(type=type_name, id=object_id), condition)

    async def _roll_back(self) -> tuple[int, list[str]]:
        """Undo every completed step, newest first; one that fails is
        reported and doesn't stop the rest."""
        undone, stuck = 0, []
        for description, undo in reversed(self._undo):
            try:
                await undo()
                undone += 1
            except Exception:
                logger.exception(
                    _event("onboarding_rollback_failed", self.tenant_id, step=description)
                )
                stuck.append(description)
        return undone, stuck

    async def _invite(self) -> list[str]:
        """Best effort: the accounts exist either way, and an email can't
        be unsent."""
        if not self.new_users:
            return []
        if not self.owner.send_invites:
            count = len(self.new_users)
            subject = "1 new account has" if count == 1 else f"{count} new accounts have"
            return [f"{subject} no password yet. Set one, or send a reset email, in Keycloak"]
        warnings = []
        emails = {u.username.lower(): u.email for u in self.template.users}
        for username in self.new_users:
            if not emails[username]:
                warnings.append(f"{username} has no email address, so no invite was sent")
                continue
            try:
                await self._kc.send_invite(self.user_ids[username])
            except Exception:
                logger.exception(_event("onboarding_invite_failed", self.tenant_id))
                warnings.append(f"Keycloak couldn't send an invite to {username}")
        return warnings


def _failure(
    tenant_id: str,
    step: str,
    message: str,
    *,
    rolled_back: int = 0,
    stuck: list[str] | None = None,
) -> dict[str, Any]:
    # `failed` is what makes `JobRunner` record the job as failed.
    return {
        "tenant_id": tenant_id,
        "error": message,
        "failed": {step: message},
        "rolled_back": rolled_back,
        "rollback_failed": stuck or [],
    }


def _event(event: str, tenant_id: str, **fields: Any) -> str:
    return json.dumps({"event": event, "tenant": tenant_id, **fields})
