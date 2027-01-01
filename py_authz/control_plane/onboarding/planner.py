"""
Work out what applying a template would do, without writing anything.

A plan lists one `Action` per object the template asks for, each `create`
or `exists`. Its `digest` covers the template, every action and the ids
they resolve to; apply re-plans and refuses to run if the digest differs,
so what runs is exactly what was previewed.

Permissions are checked before any lookup, so a caller can't use the
preview to find out which accounts or relationships exist.
"""

import asyncio
import hashlib
import json
import logging
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, Literal

from py_authz.clients.keycloak import KeycloakAdminClient, owned_by_tenant
from py_authz.clients.openfga import OpenFGAConnection
from py_authz.control_plane.auth import CurrentPrincipal, check_service_account_scope
from py_authz.control_plane.onboarding.issues import IssueLog
from py_authz.control_plane.onboarding.template import (
    TemplateTuple,
    TenantTemplate,
    UserEntry,
    expand_tuples,
    parse_template,
    resolve_ref,
)
from py_authz.control_plane.rbac_model import SYSTEM_OBJECT_ID, System, Tenant
from py_authz.control_plane.role_grants import can_manage_tenant_role
from py_authz.control_plane.scopes import Scope
from py_authz.core.exceptions import AuthorizationDenied, ConfigurationError, InvalidAuthzRequest
from py_authz.core.model_diff import ModelDiffer
from py_authz.core.model_lifecycle import ModelLifecycle
from py_authz.core.tenant_manager import TenantManager
from py_authz.core.tenant_store import TenantStore
from py_authz.core.tuple_rules import relation_rejection, split_object, tuple_rejection
from py_authz.core.types import Resource

logger = logging.getLogger("py_authz.control_plane.onboarding")

ActionKind = Literal[
    "tenant",
    "keycloak_role",
    "keycloak_group",
    "keycloak_group_role",
    "keycloak_user",
    "keycloak_membership",
    "keycloak_user_role",
    "relationship",
    "check",
    "operator_role",
]

#: Concurrent lookups against Keycloak or OpenFGA during one preview.
_CONCURRENCY = 10


@dataclass(frozen=True)
class Action:
    kind: ActionKind
    #: What it affects, for people (`/acme/engineering`, `user:jane viewer ...`).
    target: str
    status: Literal["create", "exists"]
    detail: str = ""
    #: What the provisioner needs to carry it out (template names or an index).
    args: tuple[Any, ...] = ()


@dataclass
class OnboardingPlan:
    log: IssueLog
    template: TenantTemplate | None = None
    #: The tenant's store, if it already exists.
    store_id: str | None = None
    actions: list[Action] = field(default_factory=list)
    tuples: list[TemplateTuple] = field(default_factory=list)
    #: Lowercased username -> id, for users that already exist.
    user_ids: dict[str, str] = field(default_factory=dict)
    #: Group name -> Keycloak id ("" is the tenant's root group).
    group_ids: dict[str, str] = field(default_factory=dict)
    #: Role name -> Keycloak representation.
    roles: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def valid(self) -> bool:
        return self.template is not None and not self.log.has_errors

    @property
    def tenant_id(self) -> str | None:
        return self.template.tenant.id if self.template else None

    @property
    def digest(self) -> str | None:
        """Identifies this exact plan; `None` when it can't be applied."""
        if self.template is None or self.log.has_errors:
            return None
        content = {
            "template": self.template.model_dump(mode="json"),
            "store_id": self.store_id,
            "actions": [[a.kind, a.target, a.status] for a in self.actions],
            "users": self.user_ids,
            "groups": self.group_ids,
            "roles": {name: role["id"] for name, role in self.roles.items()},
        }
        canonical = json.dumps(content, sort_keys=True, default=str)
        return hashlib.sha256(canonical.encode()).hexdigest()

    def add(self, kind: ActionKind, target: str, exists: bool, *args: Any, detail="") -> None:
        self.actions.append(Action(kind, target, "exists" if exists else "create", detail, args))


class OnboardingPlanner:
    """
    Args:
        keycloak: `None` when this deployment doesn't provision Keycloak:
            users then only name subjects, and groups and roles only
            produce relationships.
        operators_share_realm: Whether operators sign in to the realm
            `keycloak` provisions. Only then is a new user's id also their
            operator id.
    """

    def __init__(
        self,
        *,
        tenant_store: TenantStore,
        tenant_manager: TenantManager,
        model_lifecycle: ModelLifecycle,
        connection: OpenFGAConnection,
        rbac_authz,
        keycloak: KeycloakAdminClient | None = None,
        operators_share_realm: bool = True,
    ):
        self._tenant_store = tenant_store
        self._tenant_manager = tenant_manager
        self._lifecycle = model_lifecycle
        self._connection = connection
        self._rbac = rbac_authz
        self.keycloak = keycloak
        self._operators_share_realm = operators_share_realm

    async def plan(self, text: str, principal: CurrentPrincipal) -> OnboardingPlan:
        template, log = parse_template(text)
        plan = OnboardingPlan(log=log, template=template)
        if template is None:
            return plan
        try:
            self._tenant_manager.validate_tenant_id(template.tenant.id)
        except InvalidAuthzRequest as exc:
            log.error("schema", str(exc), "tenant.id")
            return plan

        plan.tuples = expand_tuples(template, log)
        consistent = not log.has_errors
        plan.store_id = await self._tenant_store.get(template.tenant.id)
        allowed = await self._check_permissions(template, plan, principal)
        # A new tenant gets the registered model, which any caller may see
        # (it's in the starter template); an existing one's is its admins'.
        if plan.store_id is None or await self._rbac.can(
            "admin", principal.identity, Resource(type=Tenant.type, id=template.tenant.id)
        ):
            self._check_against_model(template, plan, await self._model(plan), consistent)
        if not (allowed and consistent):
            return plan  # what it would do is only meaningful once that's fixed

        plan.add("tenant", template.tenant.id, plan.store_id is not None)
        await self._plan_identities(template, plan)
        await self._plan_relationships(plan)
        for i, check in enumerate(template.checks):
            verb = "can" if check.allowed else "cannot"
            plan.add("check", f"{check.user} {verb} {check.relation} {check.object}", False, i)
        await self._plan_operators(template, plan)
        return plan

    # ------------------------------------------------------------------
    # Permissions
    # ------------------------------------------------------------------

    async def _check_permissions(
        self, template: TenantTemplate, plan: OnboardingPlan, principal: CurrentPrincipal
    ) -> bool:
        """
        Whether the caller may see and make this plan; if not, says why.

        The route already required `system#operator`, enough to create a
        tenant. Anything more needs the same role (and, for a service
        account, scope) as doing it by hand:

        - adding to an existing tenant: that tenant's `admin`, as for
          `POST /tenants/{id}/grants`;
        - Keycloak accounts, groups and roles: `system#admin`, since they
          live in a realm every tenant shares;
        - control-plane roles: as for `POST /operators/roles`.
        """
        log = plan.log
        tenant = Resource(type=Tenant.type, id=template.tenant.id)
        allowed = True

        def refuse(message: str, path: str) -> None:
            nonlocal allowed
            allowed = False
            log.error("forbidden", message, path)

        def scope(needed: Scope, path: str) -> None:
            try:
                check_service_account_scope(principal, needed)
            except AuthorizationDenied as exc:
                refuse(str(exc), path)

        async def role(name: str, resource: Resource, why: str, path: str) -> None:
            if not await self._rbac.can(name, principal.identity, resource):
                refuse(f"{why} needs {resource.type}#{name}", path)

        if plan.store_id is not None:
            if template.tenant.if_exists == "fail":
                log.error(
                    "tenant_exists",
                    f"Tenant {template.tenant.id!r} already exists. Set if_exists: merge to add "
                    "to it",
                    "tenant.id",
                )
                return False
            await role("admin", tenant, "Adding to an existing tenant", "tenant.id")
        if plan.tuples:
            scope(Scope.TUPLES_WRITE, "relationships")
        if template.has_identities and self.keycloak is not None:
            scope(Scope.IDENTITY_WRITE, "users")
            system = Resource(type=System.type, id=SYSTEM_OBJECT_ID)
            await role("admin", system, "Creating Keycloak users, groups or roles", "users")
        if template.operators:
            scope(Scope.OPERATORS_WRITE, "operators")
        for i, operator in enumerate(template.operators):
            if not await can_manage_tenant_role(
                self._rbac, principal.identity, tenant, operator.role
            ):
                refuse(
                    f"Granting {operator.role!r} needs system#owner, or a higher role on this "
                    "tenant",
                    f"operators[{i}].role",
                )
        return allowed

    # ------------------------------------------------------------------
    # OpenFGA
    # ------------------------------------------------------------------

    async def _model(self, plan: OnboardingPlan) -> dict[str, Any]:
        """The model the tenant's tuples will be written against: a new
        tenant gets the registered one, an existing one keeps its own."""
        registered = self._lifecycle.build()
        if plan.store_id is None:
            return registered
        current = await self._connection.client(plan.store_id).get_latest_model()
        if current is None or not ModelDiffer.is_equal(registered, current):
            plan.log.warn(
                "model_drift",
                "This tenant runs a different model than the one registered now. The template is "
                "checked against the tenant's own; sync the model first to use the new one",
                "tenant.id",
            )
        return current or {"type_definitions": []}

    def _check_against_model(
        self,
        template: TenantTemplate,
        plan: OnboardingPlan,
        model: dict[str, Any],
        consistent: bool,
    ) -> None:
        log = plan.log
        seen: set[tuple[str, str]] = set()
        for item in plan.tuples:
            condition = item.condition
            problem = tuple_rejection(
                model,
                user=item.user,
                relation=item.relation,
                object=item.object,
                condition=condition.name if condition else None,
                condition_context=condition.context if condition else None,
            )
            # A bad role permission would otherwise repeat for every holder.
            if problem and (item.path, problem) not in seen:
                seen.add((item.path, problem))
                log.error("model", problem, item.path)
            if item.user.endswith(":*"):
                log.warn(
                    "public_access",
                    f"Gives every {split_object(item.user)[0]} {item.relation} on {item.object}",
                    item.path,
                )
        for i, check in enumerate(template.checks):
            problem = relation_rejection(model, check.relation, check.object)
            if problem:
                log.error("model", problem, f"checks[{i}]")

        if not consistent:
            return  # `users` may be missing the entries that were malformed
        declared = template.usernames()
        for i, relationship in enumerate(template.relationships):
            type_name, name = split_object(relationship.user)
            if type_name == "user" and name != "*" and name.lower() not in declared:
                log.warn(
                    "undeclared_user",
                    f"{name!r} isn't in users, so it is used as the token subject itself",
                    f"relationships[{i}].user",
                )

    async def _plan_relationships(self, plan: OnboardingPlan) -> None:
        async def existing(item: TemplateTuple) -> dict[str, Any] | None:
            names = (r.removeprefix("user:").lower() for r in (item.user, item.object))
            if plan.store_id is None or any(n in new_users for n in names):
                return None
            user, relation, object_ = item.key(plan.user_ids)
            page = await self._connection.client(plan.store_id).read_tuples(
                user=user, relation=relation, object=object_
            )
            return page["tuples"][0] if page["tuples"] else None

        assert plan.template is not None  # noqa: S101 — set before planning starts
        new_users = plan.template.usernames() - set(plan.user_ids)
        if plan.log.has_errors:
            return  # e.g. relations OpenFGA would answer with a 400
        found = await _gather(existing, plan.tuples)
        for i, (item, current) in enumerate(zip(plan.tuples, found, strict=True)):
            condition = item.condition
            if current is not None and _condition(current.get("condition")) != (
                (condition.name, condition.context) if condition else None
            ):
                plan.log.error(
                    "conflict",
                    "This relationship already exists with a different condition. Revoke it first",
                    item.path,
                )
            plan.add(
                "relationship",
                f"{item.user} {item.relation} {item.object}",
                current is not None,
                i,
                detail=f"if {condition.name}" if condition else "",
            )

    # ------------------------------------------------------------------
    # Keycloak
    # ------------------------------------------------------------------

    async def _plan_identities(self, template: TenantTemplate, plan: OnboardingPlan) -> None:
        if not template.has_identities:
            return
        if self.keycloak is None:
            plan.log.warn(
                "keycloak_disabled",
                "Keycloak provisioning isn't configured: no accounts, groups or roles are "
                "created. Users without an `id` are written as user:<username>",
                "users",
            )
            plan.user_ids = {u.username.lower(): u.id or u.username for u in template.users}
            return
        try:
            await self._plan_roles(self.keycloak, template, plan)
            await self._plan_groups(self.keycloak, template, plan)
            await self._plan_users(self.keycloak, template, plan)
        except ConfigurationError as exc:
            logger.error(json.dumps({"event": "onboarding_keycloak_refused", "error": str(exc)}))
            plan.log.error(
                "keycloak_access",
                "Keycloak refused the provisioning client. Check its credentials, its "
                "realm-management roles and, from Keycloak 26.8.2, its kc-admin-api client scope",
                "users",
            )

    async def _plan_roles(
        self, keycloak: KeycloakAdminClient, template: TenantTemplate, plan: OnboardingPlan
    ) -> None:
        tenant_id = template.tenant.id
        names = [role_name(tenant_id, r.name) for r in template.roles]
        for i, (role, found) in enumerate(
            zip(template.roles, await _gather(keycloak.get_role, names), strict=True)
        ):
            if found is not None:
                if not owned_by_tenant(found, tenant_id):
                    _not_ours(plan.log, f"realm role {names[i]!r}", f"roles[{i}].name")
                elif plan.store_id is None:
                    plan.log.warn(
                        "leftover_role",
                        f"Keycloak role {names[i]!r} is left over from an earlier tenant; whoever "
                        "holds it keeps it",
                        f"roles[{i}].name",
                    )
                plan.roles[role.name] = found
            plan.add("keycloak_role", names[i], found is not None, role.name)

    async def _plan_groups(
        self, keycloak: KeycloakAdminClient, template: TenantTemplate, plan: OnboardingPlan
    ) -> None:
        if not template.groups:
            return
        tenant_id = template.tenant.id
        root = await keycloak.get_group(tenant_id)
        if root is not None:
            if not owned_by_tenant(root, tenant_id):
                _not_ours(plan.log, f"group '/{tenant_id}'", "tenant.id")
                return
            if plan.store_id is None:
                plan.log.warn(
                    "leftover_group",
                    f"Keycloak group '/{tenant_id}' is left over from an earlier tenant; its "
                    "current members stay in it",
                    "tenant.id",
                )
            plan.group_ids[""] = root["id"]
        plan.add("keycloak_group", f"/{tenant_id}", root is not None, "")

        async def find(name: str) -> tuple[dict[str, Any] | None, set[str]]:
            group = await keycloak.get_group(tenant_id, name) if root is not None else None
            return group, await keycloak.group_role_names(group["id"]) if group else set()

        found = await _gather(find, [g.name for g in template.groups])
        for entry, (group, held) in zip(template.groups, found, strict=True):
            path = f"/{tenant_id}/{entry.name}"
            if group is not None:
                plan.group_ids[entry.name] = group["id"]
            plan.add("keycloak_group", path, group is not None, entry.name)
            for role in entry.roles:
                full = role_name(tenant_id, role)
                plan.add(
                    "keycloak_group_role", f"{path} has {full}", full in held, entry.name, role
                )

    async def _plan_users(
        self, keycloak: KeycloakAdminClient, template: TenantTemplate, plan: OnboardingPlan
    ) -> None:
        tenant_id = template.tenant.id

        async def find(
            user: UserEntry,
        ) -> tuple[dict[str, Any] | None, bool, set[str], set[str]]:
            account = await keycloak.find_user(username=user.username)
            if account is None:
                taken = user.email and await keycloak.find_user(email=user.email)
                return None, bool(taken), set(), set()
            groups = await keycloak.user_group_ids(account["id"]) if user.groups else set()
            roles = await keycloak.user_role_names(account["id"]) if user.roles else set()
            return account, False, groups, roles

        found = await _gather(find, template.users)
        for i, (user, (account, email_taken, groups, roles)) in enumerate(
            zip(template.users, found, strict=True)
        ):
            name = user.username.lower()
            if account is not None:
                self._check_account(user, account, plan.log, f"users[{i}]")
                plan.user_ids[name] = account["id"]
            elif email_taken:
                plan.log.error(
                    "email_taken",
                    f"{user.email} already belongs to a different Keycloak account",
                    f"users[{i}].email",
                )
            elif user.id is not None:
                plan.log.error(
                    "unknown_user",
                    "`id` is set, but Keycloak has no such user. Remove it to create one",
                    f"users[{i}].id",
                )
            plan.add(
                "keycloak_user",
                name,
                account is not None,
                name,
                detail="Links the existing account" if account else "Must set a password",
            )
            for group in user.groups:
                target = f"{name} in /{tenant_id}/{group}"
                member = plan.group_ids.get(group) in groups
                plan.add("keycloak_membership", target, member, name, group)
            for role in user.roles:
                full = role_name(tenant_id, role)
                plan.add("keycloak_user_role", f"{name} has {full}", full in roles, name, role)

    @staticmethod
    def _check_account(user: UserEntry, account: dict[str, Any], log: IssueLog, path: str) -> None:
        """Refuse to hand access to an account that isn't clearly the
        person the template means. Says *that* it differs, not how."""
        if user.email and user.email.lower() != (account.get("email") or "").lower():
            log.error(
                "account_mismatch",
                f"Keycloak user {user.username!r} exists with a different email address",
                f"{path}.email",
            )
        if user.id is not None and user.id != account["id"]:
            log.error(
                "account_mismatch",
                f"Keycloak user {user.username!r} exists with a different id",
                f"{path}.id",
            )
        if not account.get("enabled", True):
            log.warn(
                "account_disabled",
                f"Keycloak user {user.username!r} is disabled and can't sign in",
                f"{path}.username",
            )

    # ------------------------------------------------------------------
    # Control-plane roles
    # ------------------------------------------------------------------

    async def _plan_operators(self, template: TenantTemplate, plan: OnboardingPlan) -> None:
        tenant = Resource(type=Tenant.type, id=template.tenant.id).to_fga_object()
        by_name = {u.username.lower(): u for u in template.users}
        for i, operator in enumerate(template.operators):
            path = f"operators[{i}].subject"
            user = by_name.get(operator.subject.lower())
            if user is None:
                plan.log.warn(
                    "undeclared_user",
                    f"{operator.subject!r} isn't in users, so it is used as the token subject "
                    "itself",
                    path,
                )
            elif (user.id is None) if self.keycloak is None else (not self._operators_share_realm):
                plan.log.error(
                    "operator_identity",
                    "Operators sign in through a different identity provider than these users. "
                    "Use the operator's token subject instead of a username",
                    path,
                )
            subject = resolve_ref(f"user:{operator.subject}", plan.user_ids)
            exists = False
            if user is None or operator.subject.lower() in plan.user_ids:
                page = await self._rbac.read_tuples(
                    user=subject, relation=operator.role, object=tenant
                )
                exists = bool(page["tuples"])
            plan.add(
                "operator_role",
                f"{operator.subject} is {operator.role} of {tenant}",
                exists,
                f"user:{operator.subject}",
                operator.role,
            )


def role_name(tenant_id: str, role: str) -> str:
    """Realm roles are shared by the whole realm, so each is prefixed with
    its tenant (whose id can't contain `:`)."""
    return f"{tenant_id}:{role}"


def _not_ours(log: IssueLog, what: str, path: str) -> None:
    log.error(
        "not_managed",
        f"Keycloak {what} already exists and wasn't created by onboarding for this tenant. "
        "Reusing it could hand out whatever it grants; rename it or choose another name",
        path,
    )


def _condition(raw: dict[str, Any] | None) -> tuple[str, dict[str, Any]] | None:
    return (raw["name"], raw.get("context") or {}) if raw else None


async def _gather[T, R](func: Callable[[T], Awaitable[R]], items: Iterable[T]) -> list[R]:
    """`func` over `items`, a few at a time, in order."""
    limit = asyncio.Semaphore(_CONCURRENCY)

    async def one(item: T) -> R:
        async with limit:
            return await func(item)

    return await asyncio.gather(*(one(item) for item in items))
