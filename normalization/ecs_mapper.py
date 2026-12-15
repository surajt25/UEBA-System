"""
UEBA-VELOX: ECS-Compatible Unified Event Schema and Source Adapters.

Transforms heterogeneous Elasticsearch source documents into a validated
NormalizedEvent representation without retaining raw event payloads or secrets.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional

from normalization.validators import (
    extract_basename,
    normalize_ip,
    normalize_list_of_lower,
    normalize_lower,
    normalize_text,
    parse_int,
    parse_utc_timestamp,
    split_domain_user,
)


def _get_nested(data: dict[str, Any], *keys: str, default: Any = None) -> Any:
    current: Any = data
    for key in keys:
        if not isinstance(current, dict):
            return default
        current = current.get(key)
        if current is None:
            return default
    return current


@dataclass(frozen=True)
class NormalizedEvent:
    """Unified behavioral event representation aligned with ECS conventions."""

    # Provenance & core metadata
    source_id: str
    data_stream: str
    document_id: str
    timestamp: datetime

    event_code: Optional[str] = None
    event_category: tuple[str, ...] = ()
    event_type: tuple[str, ...] = ()
    event_action: Optional[str] = None
    event_outcome: Optional[str] = None

    # Identity & host
    user_name: Optional[str] = None
    user_domain: Optional[str] = None
    user_id: Optional[str] = None
    logon_id: Optional[str] = None
    logon_type: Optional[str] = None
    substatus: Optional[str] = None

    host_name: Optional[str] = None
    host_id: Optional[str] = None
    host_os_family: Optional[str] = None
    agent_id: Optional[str] = None

    # Network
    source_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    destination_domain: Optional[str] = None
    network_protocol: Optional[str] = None
    network_direction: Optional[str] = None

    # Process
    process_name: Optional[str] = None
    process_pid: Optional[int] = None
    process_executable: Optional[str] = None
    process_command_line: Optional[str] = None
    process_parent_name: Optional[str] = None
    process_parent_pid: Optional[int] = None
    process_parent_executable: Optional[str] = None
    process_guid: Optional[str] = None
    parent_process_guid: Optional[str] = None

    # File & DNS
    file_path: Optional[str] = None
    file_name: Optional[str] = None
    file_size: Optional[int] = None
    dns_question_name: Optional[str] = None
    dns_question_type: Optional[str] = None
    dns_response_code: Optional[str] = None

    # Web / IIS Error
    http_status_code: Optional[int] = None
    http_substatus_code: Optional[int] = None
    http_request_method: Optional[str] = None
    url_path: Optional[str] = None
    error_code: Optional[str] = None

    # Syslog
    syslog_facility: Optional[str] = None
    syslog_facility_code: Optional[int] = None
    syslog_severity: Optional[str] = None
    syslog_severity_code: Optional[int] = None

    @property
    def qualified_user(self) -> Optional[str]:
        if not self.user_name:
            return None
        if self.user_domain:
            return f"{self.user_domain}\\{self.user_name}"
        return self.user_name

    def to_ecs_dict(self) -> dict[str, Any]:
        """Serialize non-empty fields into an ECS-structured dictionary."""

        doc: dict[str, Any] = {
            "@timestamp": self.timestamp.isoformat(),
            "event": {
                "id": self.document_id,
                "dataset": self.data_stream,
            },
        }
        if self.event_code:
            doc["event"]["code"] = self.event_code
        if self.event_category:
            doc["event"]["category"] = list(self.event_category)
        if self.event_type:
            doc["event"]["type"] = list(self.event_type)
        if self.event_action:
            doc["event"]["action"] = self.event_action
        if self.event_outcome:
            doc["event"]["outcome"] = self.event_outcome

        if self.user_name or self.user_domain or self.user_id:
            doc["user"] = {}
            if self.user_name:
                doc["user"]["name"] = self.user_name
            if self.user_domain:
                doc["user"]["domain"] = self.user_domain
            if self.user_id:
                doc["user"]["id"] = self.user_id

        if self.host_name or self.host_id or self.host_os_family:
            doc["host"] = {}
            if self.host_name:
                doc["host"]["name"] = self.host_name
            if self.host_id:
                doc["host"]["id"] = self.host_id
            if self.host_os_family:
                doc["host"]["os"] = {"family": self.host_os_family}

        if self.agent_id:
            doc["agent"] = {"id": self.agent_id}

        if self.source_ip or self.source_port is not None:
            doc["source"] = {}
            if self.source_ip:
                doc["source"]["ip"] = self.source_ip
            if self.source_port is not None:
                doc["source"]["port"] = self.source_port

        if self.destination_ip or self.destination_port is not None or self.destination_domain:
            doc["destination"] = {}
            if self.destination_ip:
                doc["destination"]["ip"] = self.destination_ip
            if self.destination_port is not None:
                doc["destination"]["port"] = self.destination_port
            if self.destination_domain:
                doc["destination"]["domain"] = self.destination_domain

        if self.network_protocol or self.network_direction:
            doc["network"] = {}
            if self.network_protocol:
                doc["network"]["protocol"] = self.network_protocol
            if self.network_direction:
                doc["network"]["direction"] = self.network_direction

        if self.process_name or self.process_pid is not None or self.process_executable:
            doc["process"] = {}
            if self.process_name:
                doc["process"]["name"] = self.process_name
            if self.process_pid is not None:
                doc["process"]["pid"] = self.process_pid
            if self.process_executable:
                doc["process"]["executable"] = self.process_executable
            if self.process_command_line:
                doc["process"]["command_line"] = self.process_command_line
            if (
                self.process_parent_name
                or self.process_parent_pid is not None
                or self.process_parent_executable
            ):
                parent: dict[str, Any] = {}
                if self.process_parent_name:
                    parent["name"] = self.process_parent_name
                if self.process_parent_pid is not None:
                    parent["pid"] = self.process_parent_pid
                if self.process_parent_executable:
                    parent["executable"] = self.process_parent_executable
                doc["process"]["parent"] = parent

        if self.file_path or self.file_name or self.file_size is not None:
            doc["file"] = {}
            if self.file_path:
                doc["file"]["path"] = self.file_path
            if self.file_name:
                doc["file"]["name"] = self.file_name
            if self.file_size is not None:
                doc["file"]["size"] = self.file_size

        if self.dns_question_name or self.dns_question_type or self.dns_response_code:
            doc["dns"] = {}
            if self.dns_question_name or self.dns_question_type:
                q: dict[str, Any] = {}
                if self.dns_question_name:
                    q["name"] = self.dns_question_name
                if self.dns_question_type:
                    q["type"] = self.dns_question_type
                doc["dns"]["question"] = q
            if self.dns_response_code:
                doc["dns"]["response_code"] = self.dns_response_code

        if (
            self.http_status_code is not None
            or self.http_substatus_code is not None
            or self.http_request_method
        ):
            http_doc: dict[str, Any] = {}
            if self.http_request_method:
                http_doc["request"] = {"method": self.http_request_method}
            if self.http_status_code is not None or self.http_substatus_code is not None:
                resp_doc: dict[str, Any] = {}
                if self.http_status_code is not None:
                    resp_doc["status_code"] = self.http_status_code
                if self.http_substatus_code is not None:
                    resp_doc["substatus"] = self.http_substatus_code
                http_doc["response"] = resp_doc
            doc["http"] = http_doc

        if self.url_path:
            doc["url"] = {"path": self.url_path}

        if self.error_code:
            doc["error"] = {"code": self.error_code}

        if (
            self.syslog_facility
            or self.syslog_facility_code is not None
            or self.syslog_severity
            or self.syslog_severity_code is not None
        ):
            syslog_doc: dict[str, Any] = {}
            if self.syslog_facility or self.syslog_facility_code is not None:
                fac: dict[str, Any] = {}
                if self.syslog_facility:
                    fac["name"] = self.syslog_facility
                if self.syslog_facility_code is not None:
                    fac["code"] = self.syslog_facility_code
                syslog_doc["facility"] = fac
            if self.syslog_severity or self.syslog_severity_code is not None:
                sev: dict[str, Any] = {}
                if self.syslog_severity:
                    sev["name"] = self.syslog_severity
                if self.syslog_severity_code is not None:
                    sev["code"] = self.syslog_severity_code
                syslog_doc["severity"] = sev
            doc["log"] = {"syslog": syslog_doc}

        return doc


_WFP_PROTOCOL_MAP = {
    "6": "tcp",
    "17": "udp",
    "1": "icmp",
    "58": "ipv6-icmp",
}

_WFP_DIRECTION_MAP = {
    "%%14592": "inbound",
    "%%14593": "outbound",
    "inbound": "inbound",
    "outbound": "outbound",
}


class BaseECSAdapter:
    """Default ECS-compatible adapter for standard Elastic Agent telemetry."""

    def map_event(
        self,
        source_id: str,
        data_stream: str,
        document_id: str,
        raw_source: dict[str, Any],
    ) -> NormalizedEvent:
        timestamp = parse_utc_timestamp(raw_source.get("@timestamp"))

        event_code = normalize_text(
            str(_get_nested(raw_source, "event", "code", default=""))
        )
        event_category = normalize_list_of_lower(_get_nested(raw_source, "event", "category"))
        event_type = normalize_list_of_lower(_get_nested(raw_source, "event", "type"))
        event_action = normalize_lower(_get_nested(raw_source, "event", "action"))
        event_outcome = normalize_lower(_get_nested(raw_source, "event", "outcome"))

        user_domain, user_name = split_domain_user(
            _get_nested(raw_source, "user", "name"),
            _get_nested(raw_source, "user", "domain"),
        )
        user_id = normalize_text(_get_nested(raw_source, "user", "id"))

        host_name = normalize_lower(
            _get_nested(raw_source, "host", "name")
            or _get_nested(raw_source, "host", "hostname")
        )
        host_id = normalize_text(_get_nested(raw_source, "host", "id"))
        host_os_family = normalize_lower(_get_nested(raw_source, "host", "os", "family"))
        agent_id = normalize_text(_get_nested(raw_source, "agent", "id"))

        source_ip = normalize_ip(_get_nested(raw_source, "source", "ip"))
        source_port = parse_int(_get_nested(raw_source, "source", "port"), 0, 65535)
        destination_ip = normalize_ip(_get_nested(raw_source, "destination", "ip"))
        destination_port = parse_int(_get_nested(raw_source, "destination", "port"), 0, 65535)
        destination_domain = normalize_lower(_get_nested(raw_source, "destination", "domain"))
        network_protocol = normalize_lower(
            _get_nested(raw_source, "network", "protocol")
            or _get_nested(raw_source, "network", "transport")
        )
        network_direction = normalize_lower(_get_nested(raw_source, "network", "direction"))

        process_executable = normalize_text(_get_nested(raw_source, "process", "executable"))
        process_name = normalize_lower(_get_nested(raw_source, "process", "name")) or extract_basename(
            process_executable
        )
        process_pid = parse_int(_get_nested(raw_source, "process", "pid"), 0)
        process_command_line = normalize_text(_get_nested(raw_source, "process", "command_line"))

        parent_executable = normalize_text(
            _get_nested(raw_source, "process", "parent", "executable")
        )
        parent_name = normalize_lower(
            _get_nested(raw_source, "process", "parent", "name")
        ) or extract_basename(parent_executable)
        parent_pid = parse_int(_get_nested(raw_source, "process", "parent", "pid"), 0)

        file_path = normalize_text(_get_nested(raw_source, "file", "path"))
        file_name = normalize_lower(_get_nested(raw_source, "file", "name")) or extract_basename(
            file_path
        )
        file_size = parse_int(_get_nested(raw_source, "file", "size"), 0)

        dns_question_name = normalize_lower(_get_nested(raw_source, "dns", "question", "name"))
        dns_question_type = normalize_lower(_get_nested(raw_source, "dns", "question", "type"))
        dns_response_code = normalize_lower(_get_nested(raw_source, "dns", "response_code"))

        return NormalizedEvent(
            source_id=source_id,
            data_stream=data_stream,
            document_id=document_id,
            timestamp=timestamp,
            event_code=event_code,
            event_category=event_category,
            event_type=event_type,
            event_action=event_action,
            event_outcome=event_outcome,
            user_name=user_name,
            user_domain=user_domain,
            user_id=user_id,
            host_name=host_name,
            host_id=host_id,
            host_os_family=host_os_family,
            agent_id=agent_id,
            source_ip=source_ip,
            source_port=source_port,
            destination_ip=destination_ip,
            destination_port=destination_port,
            destination_domain=destination_domain,
            network_protocol=network_protocol,
            network_direction=network_direction,
            process_name=process_name,
            process_pid=process_pid,
            process_executable=process_executable,
            process_command_line=process_command_line,
            process_parent_name=parent_name,
            process_parent_pid=parent_pid,
            process_parent_executable=parent_executable,
            file_path=file_path,
            file_name=file_name,
            file_size=file_size,
            dns_question_name=dns_question_name,
            dns_question_type=dns_question_type,
            dns_response_code=dns_response_code,
        )


class WindowsSecurityAdapter(BaseECSAdapter):
    """
    Adapter for `logs-system.security-default` covering Windows authentication
    (4624/4625/4634/4647/4648/4672/4768/4769/4771/4776), process creation (4688),
    and Windows Filtering Platform connection/drop events (5156/5152).
    """

    _AUTH_TARGET_CODES = {"4624", "4625", "4634", "4647", "4648", "4768", "4769", "4771", "4776"}
    _SUBJECT_ACTOR_CODES = {"4672", "4688", "4689"}

    def map_event(
        self,
        source_id: str,
        data_stream: str,
        document_id: str,
        raw_source: dict[str, Any],
    ) -> NormalizedEvent:
        base = super().map_event(source_id, data_stream, document_id, raw_source)
        event_data = _get_nested(raw_source, "winlog", "event_data", default={})
        if not isinstance(event_data, dict):
            event_data = {}

        code = base.event_code
        user_name = base.user_name
        user_domain = base.user_domain
        logon_id = None

        if code in self._AUTH_TARGET_CODES:
            raw_target_user = event_data.get("TargetUserName")
            raw_target_domain = event_data.get("TargetDomainName")
            if normalize_text(raw_target_user):
                user_domain, user_name = split_domain_user(raw_target_user, raw_target_domain)
            logon_id = normalize_lower(event_data.get("TargetLogonId"))
        elif code in self._SUBJECT_ACTOR_CODES:
            raw_subj_user = event_data.get("SubjectUserName")
            raw_subj_domain = event_data.get("SubjectDomainName")
            if normalize_text(raw_subj_user):
                user_domain, user_name = split_domain_user(raw_subj_user, raw_subj_domain)
            logon_id = normalize_lower(event_data.get("SubjectLogonId"))

        logon_type = normalize_text(
            str(event_data.get("LogonType")) if event_data.get("LogonType") is not None else None
        )
        substatus = normalize_lower(event_data.get("SubStatus"))

        source_ip = base.source_ip or normalize_ip(event_data.get("IpAddress"))
        network_protocol = base.network_protocol
        network_direction = base.network_direction
        event_outcome = base.event_outcome
        event_category = base.event_category
        process_pid = base.process_pid

        if code in {"5156", "5152"}:
            if not event_category:
                event_category = ("network",)
            raw_dir = normalize_lower(event_data.get("Direction"))
            if network_direction is None and raw_dir in _WFP_DIRECTION_MAP:
                network_direction = _WFP_DIRECTION_MAP[raw_dir]
            raw_proto = normalize_text(
                str(event_data.get("Protocol")) if event_data.get("Protocol") is not None else None
            )
            if network_protocol is None and raw_proto in _WFP_PROTOCOL_MAP:
                network_protocol = _WFP_PROTOCOL_MAP[raw_proto]
            if event_outcome is None:
                event_outcome = "success" if code == "5156" else "failure"
            if process_pid is None:
                process_pid = parse_int(
                    event_data.get("ProcessID") or event_data.get("ProcessId"), 0
                )

        if code == "4624" and event_outcome is None:
            event_outcome = "success"
        elif code == "4625" and event_outcome is None:
            event_outcome = "failure"
        elif code in {"4634", "4647"} and event_outcome is None:
            event_outcome = "success"

        return NormalizedEvent(
            source_id=base.source_id,
            data_stream=base.data_stream,
            document_id=base.document_id,
            timestamp=base.timestamp,
            event_code=base.event_code,
            event_category=event_category,
            event_type=base.event_type,
            event_action=base.event_action,
            event_outcome=event_outcome,
            user_name=user_name,
            user_domain=user_domain,
            user_id=base.user_id,
            logon_id=logon_id,
            logon_type=logon_type,
            substatus=substatus,
            host_name=base.host_name,
            host_id=base.host_id,
            host_os_family=base.host_os_family or "windows",
            agent_id=base.agent_id,
            source_ip=source_ip,
            source_port=base.source_port,
            destination_ip=base.destination_ip,
            destination_port=base.destination_port,
            destination_domain=base.destination_domain,
            network_protocol=network_protocol,
            network_direction=network_direction,
            process_name=base.process_name,
            process_pid=process_pid,
            process_executable=base.process_executable,
            process_command_line=base.process_command_line,
            process_parent_name=base.process_parent_name,
            process_parent_pid=base.process_parent_pid,
            process_parent_executable=base.process_parent_executable,
            file_path=base.file_path,
            file_name=base.file_name,
            file_size=base.file_size,
            dns_question_name=base.dns_question_name,
            dns_question_type=base.dns_question_type,
            dns_response_code=base.dns_response_code,
        )


class SysmonWindowsAdapter(BaseECSAdapter):
    """
    Adapter for `logs-windows.sysmon_operational-default`, mapping `winlog.event_data`
    fields (Event IDs 1, 3, 5, 11, 22, etc.) into the unified ECS representation.
    """

    _EVENT_CATEGORY_MAP = {
        "1": ("process",),
        "3": ("network",),
        "5": ("process",),
        "11": ("file",),
        "22": ("network", "dns"),
        "26": ("file",),
    }

    def map_event(
        self,
        source_id: str,
        data_stream: str,
        document_id: str,
        raw_source: dict[str, Any],
    ) -> NormalizedEvent:
        base = super().map_event(source_id, data_stream, document_id, raw_source)
        event_data = _get_nested(raw_source, "winlog", "event_data", default={})
        if not isinstance(event_data, dict):
            event_data = {}

        code = base.event_code
        event_category = base.event_category or self._EVENT_CATEGORY_MAP.get(code or "", ("host",))

        user_domain, user_name = (base.user_domain, base.user_name)
        if not user_name and normalize_text(event_data.get("User")):
            user_domain, user_name = split_domain_user(event_data.get("User"))

        logon_id = normalize_lower(event_data.get("LogonId"))

        process_executable = base.process_executable or normalize_text(event_data.get("Image"))
        process_name = base.process_name or extract_basename(process_executable)
        process_pid = base.process_pid if base.process_pid is not None else parse_int(
            event_data.get("ProcessId"), 0
        )
        process_command_line = base.process_command_line or normalize_text(
            event_data.get("CommandLine")
        )
        process_guid = normalize_lower(event_data.get("ProcessGuid"))

        parent_executable = base.process_parent_executable or normalize_text(
            event_data.get("ParentImage")
        )
        parent_name = base.process_parent_name or extract_basename(parent_executable)
        parent_pid = (
            base.process_parent_pid
            if base.process_parent_pid is not None
            else parse_int(event_data.get("ParentProcessId"), 0)
        )
        parent_guid = normalize_lower(event_data.get("ParentProcessGuid"))

        source_ip = base.source_ip or normalize_ip(event_data.get("SourceIp"))
        source_port = (
            base.source_port
            if base.source_port is not None
            else parse_int(event_data.get("SourcePort"), 0, 65535)
        )
        destination_ip = base.destination_ip or normalize_ip(event_data.get("DestinationIp"))
        destination_port = (
            base.destination_port
            if base.destination_port is not None
            else parse_int(event_data.get("DestinationPort"), 0, 65535)
        )
        destination_domain = base.destination_domain or normalize_lower(
            event_data.get("DestinationHostname")
        )
        network_protocol = base.network_protocol or normalize_lower(event_data.get("Protocol"))

        network_direction = base.network_direction
        if network_direction is None and "Initiated" in event_data:
            initiated = normalize_lower(str(event_data.get("Initiated")))
            if initiated == "true":
                network_direction = "outbound"
            elif initiated == "false":
                network_direction = "inbound"

        file_path = base.file_path or normalize_text(event_data.get("TargetFilename"))
        file_name = base.file_name or extract_basename(file_path)

        dns_question_name = base.dns_question_name or normalize_lower(event_data.get("QueryName"))
        dns_response_code = base.dns_response_code or normalize_lower(
            str(event_data.get("QueryStatus")) if event_data.get("QueryStatus") is not None else None
        )

        return NormalizedEvent(
            source_id=base.source_id,
            data_stream=base.data_stream,
            document_id=base.document_id,
            timestamp=base.timestamp,
            event_code=base.event_code,
            event_category=event_category,
            event_type=base.event_type,
            event_action=base.event_action,
            event_outcome=base.event_outcome,
            user_name=user_name,
            user_domain=user_domain,
            user_id=base.user_id,
            logon_id=logon_id,
            host_name=base.host_name,
            host_id=base.host_id,
            host_os_family=base.host_os_family or "windows",
            agent_id=base.agent_id,
            source_ip=source_ip,
            source_port=source_port,
            destination_ip=destination_ip,
            destination_port=destination_port,
            destination_domain=destination_domain,
            network_protocol=network_protocol,
            network_direction=network_direction,
            process_name=process_name,
            process_pid=process_pid,
            process_executable=process_executable,
            process_command_line=process_command_line,
            process_parent_name=parent_name,
            process_parent_pid=parent_pid,
            process_parent_executable=parent_executable,
            process_guid=process_guid,
            parent_process_guid=parent_guid,
            file_path=file_path,
            file_name=file_name,
            file_size=base.file_size,
            dns_question_name=dns_question_name,
            dns_question_type=base.dns_question_type,
            dns_response_code=dns_response_code,
        )


class PowerShellAdapter(BaseECSAdapter):
    """Adapter for `logs-windows.powershell_operational-default`."""

    def map_event(
        self,
        source_id: str,
        data_stream: str,
        document_id: str,
        raw_source: dict[str, Any],
    ) -> NormalizedEvent:
        base = super().map_event(source_id, data_stream, document_id, raw_source)
        event_category = base.event_category or ("process",)
        return NormalizedEvent(
            source_id=base.source_id,
            data_stream=base.data_stream,
            document_id=base.document_id,
            timestamp=base.timestamp,
            event_code=base.event_code,
            event_category=event_category,
            event_type=base.event_type,
            event_action=base.event_action,
            event_outcome=base.event_outcome,
            user_name=base.user_name,
            user_domain=base.user_domain,
            user_id=base.user_id,
            host_name=base.host_name,
            host_id=base.host_id,
            host_os_family=base.host_os_family or "windows",
            agent_id=base.agent_id,
            process_name=base.process_name or "powershell.exe",
            process_executable=base.process_executable,
            process_command_line=base.process_command_line,
            process_parent_name=base.process_parent_name,
            process_parent_pid=base.process_parent_pid,
            process_parent_executable=base.process_parent_executable,
        )


def _sanitize_url_path(raw: Any) -> Optional[str]:
    """Extract a sanitized URL path, stripping query strings, fragments, and control chars."""

    text = normalize_text(raw)
    if not text:
        return None
    # Strip scheme/host if a full URL was provided
    if "://" in text:
        after_scheme = text.split("://", 1)[1]
        slash_idx = after_scheme.find("/")
        text = after_scheme[slash_idx:] if slash_idx != -1 else "/"
    # Strip query strings and fragments to avoid leaking tokens/credentials
    text = text.split("?", 1)[0].split("#", 1)[0].strip()
    if not text:
        return None
    if not text.startswith("/"):
        text = "/" + text
    return text[:256]


class IISErrorAdapter(BaseECSAdapter):
    """Adapter for `logs-iis.error-default` without retaining raw message payloads."""

    def map_event(
        self,
        source_id: str,
        data_stream: str,
        document_id: str,
        raw_source: dict[str, Any],
    ) -> NormalizedEvent:
        base = super().map_event(source_id, data_stream, document_id, raw_source)
        event_category = base.event_category or ("web",)

        source_ip = (
            base.source_ip
            or normalize_ip(_get_nested(raw_source, "client", "ip"))
            or normalize_ip(_get_nested(raw_source, "iis", "error", "client_ip"))
        )
        http_status = parse_int(
            _get_nested(raw_source, "http", "response", "status_code")
            if _get_nested(raw_source, "http", "response", "status_code") is not None
            else _get_nested(raw_source, "iis", "error", "status"),
            100,
            599,
        )
        http_substatus = parse_int(
            _get_nested(raw_source, "http", "response", "substatus")
            if _get_nested(raw_source, "http", "response", "substatus") is not None
            else _get_nested(raw_source, "iis", "error", "substatus"),
            0,
            999,
        )
        raw_method = normalize_text(_get_nested(raw_source, "http", "request", "method"))
        http_method = raw_method.upper()[:16] if raw_method and raw_method.isalpha() else None
        url_path = _sanitize_url_path(
            _get_nested(raw_source, "url", "path")
            or _get_nested(raw_source, "url", "original")
            or _get_nested(raw_source, "iis", "error", "url")
        )
        error_code = normalize_lower(
            _get_nested(raw_source, "error", "code")
            or _get_nested(raw_source, "iis", "error", "reason")
        )
        if error_code:
            error_code = error_code[:64]

        return NormalizedEvent(
            source_id=base.source_id,
            data_stream=base.data_stream,
            document_id=base.document_id,
            timestamp=base.timestamp,
            event_code=base.event_code,
            event_category=event_category,
            event_type=base.event_type,
            event_action=base.event_action,
            event_outcome=base.event_outcome or ("failure" if http_status and http_status >= 400 else None),
            user_name=base.user_name,
            user_domain=base.user_domain,
            user_id=base.user_id,
            host_name=base.host_name,
            host_id=base.host_id,
            host_os_family=base.host_os_family or "windows",
            agent_id=base.agent_id,
            source_ip=source_ip,
            source_port=base.source_port,
            destination_ip=base.destination_ip,
            destination_port=base.destination_port,
            network_protocol=base.network_protocol,
            http_status_code=http_status,
            http_substatus_code=http_substatus,
            http_request_method=http_method,
            url_path=url_path,
            error_code=error_code,
        )


class SyslogAdapter(BaseECSAdapter):
    """Adapter for `logs-generic.syslog-default` without retaining raw syslog messages."""

    def map_event(
        self,
        source_id: str,
        data_stream: str,
        document_id: str,
        raw_source: dict[str, Any],
    ) -> NormalizedEvent:
        base = super().map_event(source_id, data_stream, document_id, raw_source)
        event_category = base.event_category or ("host",)

        facility_name = normalize_lower(_get_nested(raw_source, "log", "syslog", "facility", "name"))
        facility_code = parse_int(_get_nested(raw_source, "log", "syslog", "facility", "code"), 0, 23)
        severity_name = normalize_lower(
            _get_nested(raw_source, "log", "syslog", "severity", "name")
            or _get_nested(raw_source, "log", "level")
        )
        severity_code = parse_int(_get_nested(raw_source, "log", "syslog", "severity", "code"), 0, 7)

        process_name = base.process_name or normalize_lower(
            _get_nested(raw_source, "log", "syslog", "appname")
        )
        process_pid = (
            base.process_pid
            if base.process_pid is not None
            else parse_int(_get_nested(raw_source, "log", "syslog", "procid"), 0)
        )

        return NormalizedEvent(
            source_id=base.source_id,
            data_stream=base.data_stream,
            document_id=base.document_id,
            timestamp=base.timestamp,
            event_code=base.event_code,
            event_category=event_category,
            event_type=base.event_type,
            event_action=base.event_action,
            event_outcome=base.event_outcome,
            user_name=base.user_name,
            user_domain=base.user_domain,
            user_id=base.user_id,
            host_name=base.host_name,
            host_id=base.host_id,
            host_os_family=base.host_os_family,
            agent_id=base.agent_id,
            source_ip=base.source_ip,
            source_port=base.source_port,
            destination_ip=base.destination_ip,
            destination_port=base.destination_port,
            network_protocol=base.network_protocol,
            process_name=process_name,
            process_pid=process_pid,
            process_executable=base.process_executable,
            process_command_line=base.process_command_line,
            process_parent_name=base.process_parent_name,
            process_parent_pid=base.process_parent_pid,
            process_parent_executable=base.process_parent_executable,
            syslog_facility=facility_name,
            syslog_facility_code=facility_code,
            syslog_severity=severity_name,
            syslog_severity_code=severity_code,
        )


ADAPTER_REGISTRY: dict[str, BaseECSAdapter] = {
    "authentication": WindowsSecurityAdapter(),
    "sysmon_windows": SysmonWindowsAdapter(),
    "powershell": PowerShellAdapter(),
    "iis_error": IISErrorAdapter(),
    "generic_syslog": SyslogAdapter(),
}

_DEFAULT_ADAPTER = BaseECSAdapter()


def get_adapter(source_id: str) -> BaseECSAdapter:
    """Return the source-specific normalizer adapter, falling back to BaseECSAdapter."""
    return ADAPTER_REGISTRY.get(source_id, _DEFAULT_ADAPTER)
