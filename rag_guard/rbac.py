"""Role-based access control (RBAC) for rag-guard (1.14.0).

A small, dependency-free policy model intended to sit behind the SSO gate
(``rag_guard.sso``) or any trusted authenticator that supplies a subject and
group list.  The management console consumes it natively; application code can
call :meth:`RBACPolicy.authorize` directly.

Policy JSON shape::

    {
      "version": 1,
      "roles": {
        "viewer": ["console:view", "policy:read", "metrics:read"],
        "auditor": ["console:view", "audit:read", "audit:verify", "audit:export"],
        "admin": ["*"]
      },
      "user_bindings": {"alice": "admin"},
      "group_bindings": {"rag-admins": ["admin"], "security": "auditor"},
      "default_role": null
    }

* Permissions are explicit strings; ``"*"`` grants every permission (use it
  only for an admin role).
* Bindings accept one role name or a list; group bindings also accept ``"*"``
  to grant a role to any authenticated subject.
* No role means deny.  ``default_role`` is opt-in and must name a defined role.
* Subject and group comparisons are exact, case-sensitive strings.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

RBAC_VERSION = 1

PERMISSIONS: tuple[str, ...] = (
    "console:view",
    "policy:read",
    "policy:write",
    "metrics:read",
    "audit:read",
    "audit:verify",
    "audit:export",
    "rbac:manage",
)

DEFAULT_RBAC_DICT: dict[str, Any] = {
    "version": RBAC_VERSION,
    "roles": {
        "viewer": ["console:view", "policy:read", "metrics:read"],
        "auditor": [
            "console:view",
            "policy:read",
            "metrics:read",
            "audit:read",
            "audit:verify",
            "audit:export",
        ],
        "operator": ["console:view", "policy:read", "metrics:read", "policy:write"],
        "admin": ["*"],
    },
    "user_bindings": {},
    "group_bindings": {},
    "default_role": None,
}

_TOP_LEVEL_KEYS = {"version", "roles", "user_bindings", "group_bindings", "default_role"}


class RBACError(ValueError):
    """Raised for malformed RBAC policy data or invalid configuration."""


def _role_list(value: Any, field: str, roles: Mapping[str, Any]) -> tuple[str, ...]:
    if isinstance(value, str):
        items: list[Any] = [value]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise RBACError(f"{field} must be a role name or a list of role names")
    if not items:
        raise RBACError(f"{field} must not be empty")
    result: list[str] = []
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise RBACError(f"{field} contains an empty or non-string role name")
        if item not in roles:
            raise RBACError(f"{field} references unknown role {item!r}")
        if item not in result:
            result.append(item)
    return tuple(result)


class RBACPolicy:
    """Validated roles, role bindings and permission checks."""

    def __init__(
        self,
        roles: Mapping[str, Iterable[str]],
        *,
        user_bindings: Mapping[str, Any] | None = None,
        group_bindings: Mapping[str, Any] | None = None,
        default_role: str | None = None,
    ) -> None:
        if not isinstance(roles, Mapping) or not roles:
            raise RBACError("roles must be a non-empty object")
        parsed_roles: dict[str, frozenset[str]] = {}
        for name, grants in roles.items():
            if not isinstance(name, str) or not name.strip():
                raise RBACError("role names must be non-empty strings")
            if name == "*":
                raise RBACError("role name '*' is reserved")
            if isinstance(grants, (str, bytes)) or not isinstance(grants, Iterable):
                raise RBACError(f"role {name!r} must be a list of permissions")
            grant_list: list[str] = []
            for grant in grants:
                if not isinstance(grant, str) or not grant.strip():
                    raise RBACError(f"role {name!r} contains an empty or non-string permission")
                if grant != "*" and grant not in PERMISSIONS:
                    raise RBACError(f"role {name!r} has unknown permission {grant!r}")
                grant_list.append(grant)
            if not grant_list:
                raise RBACError(f"role {name!r} must grant at least one permission")
            parsed_roles[name] = frozenset(grant_list)
        self.roles: dict[str, frozenset[str]] = parsed_roles
        self.user_bindings: dict[str, tuple[str, ...]] = self._parse_bindings(user_bindings, "user_bindings")
        self.group_bindings: dict[str, tuple[str, ...]] = self._parse_bindings(group_bindings, "group_bindings")
        if default_role is not None:
            if not isinstance(default_role, str) or default_role not in self.roles:
                raise RBACError(f"default_role references unknown role {default_role!r}")
        self.default_role = default_role

    def _parse_bindings(self, raw: Mapping[str, Any] | None, field: str) -> dict[str, tuple[str, ...]]:
        if raw is None:
            return {}
        if not isinstance(raw, Mapping):
            raise RBACError(f"{field} must be an object")
        parsed: dict[str, tuple[str, ...]] = {}
        for key, value in raw.items():
            if not isinstance(key, str) or not key.strip():
                raise RBACError(f"{field} keys must be non-empty strings")
            parsed[key] = _role_list(value, f"{field}[{key!r}]", self.roles)
        return parsed

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RBACPolicy":
        if not isinstance(data, Mapping):
            raise RBACError("RBAC policy must be a JSON object")
        unknown = set(data) - _TOP_LEVEL_KEYS
        if unknown:
            raise RBACError(f"unknown RBAC policy keys: {sorted(unknown)}")
        version = data.get("version", RBAC_VERSION)
        if isinstance(version, bool) or version != RBAC_VERSION:
            raise RBACError(f"unsupported RBAC policy version {version!r}; expected {RBAC_VERSION}")
        roles = data.get("roles", DEFAULT_RBAC_DICT["roles"])
        return cls(
            roles,
            user_bindings=data.get("user_bindings"),
            group_bindings=data.get("group_bindings"),
            default_role=data.get("default_role"),
        )

    @classmethod
    def default(cls) -> "RBACPolicy":
        return cls.from_dict(DEFAULT_RBAC_DICT)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": RBAC_VERSION,
            "roles": {name: sorted(grants) for name, grants in sorted(self.roles.items())},
            "user_bindings": {key: list(value) for key, value in sorted(self.user_bindings.items())},
            "group_bindings": {key: list(value) for key, value in sorted(self.group_bindings.items())},
            "default_role": self.default_role,
        }

    # -- resolution ---------------------------------------------------------
    def roles_for(self, subject: str | None, groups: Iterable[str] = ()) -> tuple[str, ...]:
        cleaned_subject = subject.strip() if isinstance(subject, str) else ""
        if not cleaned_subject:
            return ()
        granted: set[str] = set()
        if cleaned_subject in self.user_bindings:
            granted.update(self.user_bindings[cleaned_subject])
        group_set = {str(group).strip() for group in groups if isinstance(group, str) and group.strip()}
        for group in group_set:
            if group in self.group_bindings:
                granted.update(self.group_bindings[group])
        if "*" in self.group_bindings:
            granted.update(self.group_bindings["*"])
        if not granted and self.default_role is not None:
            granted.add(self.default_role)
        return tuple(sorted(granted))

    def permissions_for(self, subject: str | None, groups: Iterable[str] = ()) -> frozenset[str]:
        roles = self.roles_for(subject, groups)
        grants: set[str] = set()
        for role in roles:
            grants.update(self.roles[role])
        if "*" in grants:
            return frozenset(PERMISSIONS)
        return frozenset(grants)

    def authorize(self, subject: str | None, groups: Iterable[str], permission: str) -> dict[str, Any]:
        if not isinstance(permission, str) or not permission.strip():
            raise RBACError("permission must be a non-empty string")
        group_tuple = tuple(str(group).strip() for group in groups if isinstance(group, str) and group.strip())
        roles = self.roles_for(subject, group_tuple)
        grants = self.permissions_for(subject, group_tuple)
        allowed = permission in grants
        if allowed:
            reason = "ok"
        elif not roles:
            reason = "no_role"
        else:
            reason = "missing_permission"
        return {
            "allowed": allowed,
            "permission": permission,
            "subject": subject.strip() if isinstance(subject, str) and subject.strip() else None,
            "groups": list(group_tuple),
            "roles": list(roles),
            "permissions": sorted(grants),
            "reason": reason,
        }


def load_rbac_policy(source: str | Path | Mapping[str, Any] | RBACPolicy) -> RBACPolicy:
    """Load an RBAC policy from a path, JSON object, or existing policy instance."""
    if isinstance(source, RBACPolicy):
        return source
    if isinstance(source, Mapping):
        return RBACPolicy.from_dict(source)
    if isinstance(source, (str, Path)):
        path = Path(source)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise RBACError(f"cannot read RBAC policy {path}: {exc}") from exc
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise RBACError(f"invalid RBAC policy JSON in {path}: {exc}") from exc
        return RBACPolicy.from_dict(data)
    raise RBACError("RBAC policy must be a path, mapping or RBACPolicy")