"""
UEBA-VELOX: Entity Identification and Classification Engine.

Resolves normalized events into typed behavioral entities without merging
unrelated identities or treating IP addresses as permanent user identities.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Optional

from normalization.ecs_mapper import NormalizedEvent
from normalization.validators import is_internal_ip


class EntityType(str, Enum):
    HUMAN_USER = "human_user"
    SERVICE_ACCOUNT = "service_account"
    PRIVILEGED_ACCOUNT = "privileged_account"
    WORKSTATION = "workstation"
    SERVER = "server"
    APPLICATION = "application"
    PROCESS = "process"
    NETWORK_ENDPOINT = "network_endpoint"
    FILE_RESOURCE = "file_resource"


COARSE_TYPE_MAP: dict[EntityType, str] = {
    EntityType.HUMAN_USER: "user",
    EntityType.SERVICE_ACCOUNT: "user",
    EntityType.PRIVILEGED_ACCOUNT: "user",
    EntityType.WORKSTATION: "host",
    EntityType.SERVER: "host",
    EntityType.APPLICATION: "application",
    EntityType.PROCESS: "process",
    EntityType.NETWORK_ENDPOINT: "network",
    EntityType.FILE_RESOURCE: "file",
}

DEFAULT_SERVICE_ACCOUNTS = frozenset({
    "system",
    "local service",
    "network service",
    "anonymous logon",
    "dwm-1",
    "dwm-2",
    "umfd-0",
    "umfd-1",
})

DEFAULT_PRIVILEGED_ACCOUNTS = frozenset({
    "administrator",
    "root",
    "krbtgt",
})


@dataclass(frozen=True)
class ResolvedEntity:
    """Resolved behavioral entity derived from a NormalizedEvent."""

    entity_type: EntityType
    canonical_id: str
    coarse_type: str
    role: str
    attributes: dict[str, object] = field(default_factory=dict)


class EntityResolver:
    """
    Classifies and extracts entities from NormalizedEvent instances.
    Supports configurable service/privileged/server lists without hardcoded assumptions.
    """

    def __init__(
        self,
        privileged_accounts: Optional[Iterable[str]] = None,
        service_accounts: Optional[Iterable[str]] = None,
        server_hosts: Optional[Iterable[str]] = None,
    ):
        self.privileged_accounts = {
            acct.strip().casefold()
            for acct in (privileged_accounts or DEFAULT_PRIVILEGED_ACCOUNTS)
            if isinstance(acct, str) and acct.strip()
        }
        self.service_accounts = {
            acct.strip().casefold()
            for acct in (service_accounts or DEFAULT_SERVICE_ACCOUNTS)
            if isinstance(acct, str) and acct.strip()
        }
        self.server_hosts = {
            host.strip().casefold()
            for host in (server_hosts or ())
            if isinstance(host, str) and host.strip()
        }

    def classify_user(self, user_name: str, user_domain: Optional[str] = None) -> EntityType:
        """Classify a normalized account name into human, service, or privileged."""

        uname = user_name.strip().casefold()
        qualified = f"{user_domain.casefold()}\\{uname}" if user_domain else uname

        if (
            uname in self.service_accounts
            or qualified in self.service_accounts
            or uname.endswith("$")
            or uname.startswith(("svc_", "svc-", "service_"))
            or uname.endswith("_svc")
        ):
            return EntityType.SERVICE_ACCOUNT

        if (
            uname in self.privileged_accounts
            or qualified in self.privileged_accounts
            or uname.startswith("adm_")
            or uname.endswith("_admin")
        ):
            return EntityType.PRIVILEGED_ACCOUNT

        return EntityType.HUMAN_USER

    def classify_host(
        self,
        host_name: str,
        host_os_family: Optional[str] = None,
        source_id: Optional[str] = None,
    ) -> EntityType:
        """Classify a host as server or workstation."""

        hname = host_name.strip().casefold()
        if (
            hname in self.server_hosts
            or hname.startswith(("dc", "srv", "ad-", "dns", "iis", "sql"))
            or "-srv" in hname
            or (host_os_family == "linux" and source_id in {"linux_audit", "linux_audit_manager"})
            or source_id in {"dns_server", "active_directory", "iis_access", "iis_error"}
        ):
            return EntityType.SERVER

        return EntityType.WORKSTATION

    def resolve(self, event: NormalizedEvent) -> list[ResolvedEntity]:
        """Extract all distinct entities present on a NormalizedEvent."""

        entities: list[ResolvedEntity] = []
        seen: set[tuple[EntityType, str]] = set()

        def _add(entity_type: EntityType, canonical_id: str, role: str, **attrs: object) -> None:
            key = (entity_type, canonical_id)
            if key in seen:
                return
            seen.add(key)
            entities.append(
                ResolvedEntity(
                    entity_type=entity_type,
                    canonical_id=canonical_id,
                    coarse_type=COARSE_TYPE_MAP[entity_type],
                    role=role,
                    attributes=dict(attrs),
                )
            )

        # 1. User / account entity (never inferred from IP alone)
        if event.user_name:
            user_type = self.classify_user(event.user_name, event.user_domain)
            canonical_user = event.qualified_user or event.user_name
            _add(
                user_type,
                canonical_user,
                role="actor",
                has_domain=bool(event.user_domain),
                is_machine_account=event.user_name.endswith("$"),
            )

        # 2. Host entity
        if event.host_name:
            host_type = self.classify_host(
                event.host_name,
                host_os_family=event.host_os_family,
                source_id=event.source_id,
            )
            _add(
                host_type,
                event.host_name,
                role="host",
                os_family=event.host_os_family,
            )

        # 3. Process / Application entities
        if event.process_name:
            host_scope = event.host_name or "unknown_host"
            _add(
                EntityType.PROCESS,
                f"{host_scope}:{event.process_name}",
                role="process",
                process_name=event.process_name,
                has_pid=event.process_pid is not None,
            )
            _add(
                EntityType.APPLICATION,
                event.process_name,
                role="application",
            )

        # 4. Network endpoints (distinct from user identities)
        if event.source_ip:
            _add(
                EntityType.NETWORK_ENDPOINT,
                event.source_ip,
                role="source_ip",
                is_internal=is_internal_ip(event.source_ip),
            )

        if event.destination_ip:
            _add(
                EntityType.NETWORK_ENDPOINT,
                event.destination_ip,
                role="destination_ip",
                is_internal=is_internal_ip(event.destination_ip),
                destination_port=event.destination_port,
            )

        if event.destination_domain:
            _add(
                EntityType.NETWORK_ENDPOINT,
                event.destination_domain,
                role="destination_domain",
            )

        if event.dns_question_name:
            _add(
                EntityType.NETWORK_ENDPOINT,
                event.dns_question_name,
                role="dns_domain",
            )

        # 5. File / resource entity
        if event.file_path:
            host_scope = event.host_name or "unknown_host"
            _add(
                EntityType.FILE_RESOURCE,
                f"{host_scope}:{event.file_path.casefold()}",
                role="file",
            )

        return entities
