# UEBA-VELOX Behavioral Feature Engineering

## 1. Aggregation Windows (`storage/schema.py`)

`FeatureAggregator` and `FeatureStore.process_behavioral_batch` aggregate observations simultaneously across 5 configurable UTC-aligned window durations:
- **5 minutes** (`5`) — burst / brute-force / port-scan signals
- **15 minutes** (`15`) — primary short-horizon behavioral unit
- **1 hour** (`60`) — sustained session & transfer behaviors
- **24 hours** (`1440`) — daily behavioral profile
- **7 days** (`10080`) — weekly baseline & drift tracking

Non-additive diversity features (unique IPs, ports, domains, processes, hosts, files) are tracked via HMAC-hashed values in `entity_window_distinct_sets`, yielding exact distinct counts per window without storing raw strings.

---

## 2. Domain Feature Extractors (`features/`)

### A. Authentication (`features/authentication.py`, `features/authentication_sessions.py`, `features/feature_aggregator.py`)
- **Supported Event IDs:** `4624` (logon), `4625` (failed logon), `4634` (logoff), `4647` (user logoff), `4648` (explicit creds), `4672` (special privileges), `4768`/`4769`/`4771` (Kerberos TGT/TGS/pre-auth failure), `4776` (NTLM validation).
- **Counters & Ratios:** `successful_logons`, `failed_logons`, `failed_password_attempts` (`0xc000006a`), `logoff_events`, 12 logon-type & 12 logoff-type breakdowns (Interactive `2`, Network `3`, Batch `4`, Service `5`, RDP `10`, etc.), `explicit_credential_logons`, `privileged_logons`, Kerberos/NTLM counts, `failed_auth_ratio`.
- **Distinct Sets:** `unique_source_ips`, `unique_hosts`, `unique_logon_types`, `unique_users` (host scope).
- **Session Tracking:** Matches Windows `4624` and `4634` on `TargetLogonId` scoped by `(source_id, host_key_hash)` chronologically, calculating `duration_seconds` while preserving unmatched `4634` retries and supporting Logon ID reuse after session completion.

### B. Network (`features/network.py`)
- **Counters & Ratios:** `network_connections`, `outbound_connections`, `inbound_connections`, `internal_connections`, `external_connections`, `failed_connections`, `unusual_port_connections`, `external_connection_ratio`.
- **Distinct Sets:** `unique_destination_ips`, `unique_external_ips`, `unique_internal_destinations`, `unique_destination_ports`, `unique_protocols`, `unique_destination_domains`.

### C. Firewall (`features/firewall.py`)
- **Separation:** Handles Windows Filtering Platform (`5156` allow / `5152` drop) and `logs-windows.firewall-default` policy changes (`2003`–`2099`) separately from generic network connections.
- **Counters & Ratios:** `firewall_events`, `firewall_allowed`, `firewall_blocked`, `firewall_outbound_allowed`, `firewall_outbound_blocked`, `firewall_inbound_blocked`, `firewall_policy_changes`, `firewall_allow_ratio`, `firewall_deny_ratio`.
- **Distinct Sets:** `unique_blocked_destination_ips`, `unique_allowed_destination_ips`, `unique_blocked_ports`, `unique_source_ips`.

### D. DNS (`features/dns.py`)
- **Counters & Ratios:** `dns_queries`, `dns_nxdomain_responses` (including Windows Sysmon `9003`), `dns_failed_queries`, `dns_long_domain_queries`, `nxdomain_ratio`.
- **Distinct Sets:** `unique_queried_domains`, `unique_query_types`, `unique_response_codes`.

### E. File & FIM (`features/file_access.py`)
- **Counters & Extremes:** Distinguishes `fim_events` from `file_access_events`; tracks `file_creates`, `file_modifies`, `file_deletes`, `file_renames`, `file_access_failures`, `sensitive_path_touches`, `total_file_bytes`, and `max_file_size`.
- **Distinct Sets:** `unique_file_paths`, `unique_file_directories`.

### F. Endpoint & Process (`features/endpoint.py`)
- **Counters:** `process_events`, `process_executions`, `process_terminations`, `powershell_events`, `script_interpreter_executions`, `suspicious_parent_child_chains`.
- **Distinct Sets:** `unique_processes`, `unique_executables`, `unique_parent_child_chains`.
