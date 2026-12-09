# UEBA-VELOX Entity Model

## 1. Entity Classifications (`entities/entity_resolver.py`)

| `EntityType` | `coarse_type` | Identification Basis |
| :--- | :--- | :--- |
| `human_user` | `user` | Normalized `domain\username` not matching service or privileged rules |
| `service_account` | `user` | Machine accounts (`*$`), built-ins (`system`, `local service`, `network service`), `svc_*`/`*_svc`, or configured `service_accounts` |
| `privileged_account` | `user` | `administrator`, `root`, `krbtgt`, `adm_*`, `*_admin`, or configured `privileged_accounts` |
| `workstation` | `host` | Default normalized `host.name` |
| `server` | `host` | Explicit `server_hosts`, naming conventions (`dc*`, `srv*`, `*-srv*`, `sql*`, `dns*`), or server-role telemetry (`dns_server`, `active_directory`, `iis_*`, Linux audit hosts) |
| `application` | `application` | Normalized process/application binary name |
| `process` | `process` | Host-scoped `<host_name>:<process_name>` |
| `network_endpoint` | `network` | Validated `source.ip`, `destination.ip`, `destination.domain`, or `dns.question.name` |
| `file_resource` | `file` | Host-scoped `<host_name>:<file_path>` |

## 2. Identity Separation Guarantees

1. **IP Addresses Never Become User Identities:** An IP address alone produces only `network_endpoint` (and `host` if `host.name` is present). Links between a user and a source IP are explicitly tagged `confidence="contextual"` (`observed_from_ip`) rather than `direct`.
2. **Host-Scoped Process, File, and Session Keys:** Windows Logon IDs (`TargetLogonId`), process names, and file paths are scoped by `host.name` before HMAC hashing so identical identifiers on separate workstations never collide.
3. **Pseudonymous Storage:** `EntityRegistry` and `EntityRelationshipEngine` store HMAC-SHA256 digests under the `"entity"` purpose namespace (matching `FeatureStore`), preventing raw usernames, hostnames, file paths, or IPs from persisting in SQLite.

## 3. Relationship Graph (`entities/entity_relationships.py`)

| Source Entity | Relation Type | Target Entity | Confidence |
| :--- | :--- | :--- | :--- |
| User | `authenticated_on` / `active_on` | Host | `direct` |
| User | `executed_process` | Process | `direct` |
| User | `touched_file` | File Resource | `direct` |
| User | `observed_from_ip` | Network Endpoint | `contextual` |
| Host | `ran_process` | Process | `direct` |
| Host / Process | `connected_to_ip` / `connected_to_domain` | Network Endpoint | `direct` |
| Host / Process | `queried_domain` | Network Endpoint | `direct` |
| Process | `accessed_file` | File Resource | `direct` |
| Network Endpoint | `contacted_host` | Host | `contextual` |
