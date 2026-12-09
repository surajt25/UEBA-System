# UEBA-VELOX Log Source Inventory

- **Generated (UTC):** `2026-12-01T09:22:47.321533+00:00`
- **Lookback Window:** 90 days
- **Cluster:** `velox-siem` (Elasticsearch `8.19.23`, node `velox-node-1`)
- **Discovered Non-System Data Streams:** 48

> All metrics below were collected strictly via read-only metadata, `field_caps`, and `size=0` aggregations. No raw user, host, or IP values were persisted.

---

## 1. Key Behavioral Telemetry Findings

1. **`logs-system.security-default` (`authentication`) is mixed Windows Security telemetry (25,301,230 docs):**
   - Contains Windows Filtering Platform / Firewall events (`5156` `windows-firewall-connection`: 3,293,145; `5152` `windows-firewall-packet-drop`: 3,278,399), IAM/privilege calls (`4673`: 3,764,293; `4799`: 3,394,518), and process lifecycle events (`4688`: 3,304,686; `4689`: 3,071,819), alongside `authentication` category events (21,957 docs).
   - **Extraction implication:** Authentication extractors must filter explicitly by `event.code` / `event.category` and use `source_includes` rather than scanning all 25M+ documents unfiltered.
2. **`logs-windows.firewall-default` (`firewall`, 12,774 docs) contains firewall configuration/policy events, not connection allow/deny logs:**
   - Top codes are `2097`, `2006`, `2052`, `2099`, `2010`, `2003` (`event.action: None`). Actual host-level firewall connection allow/drop telemetry resides in `logs-system.security-default` (`5156`/`5152`) and network perimeter telemetry in `logs-sophos.xg-default` (6,771,359 docs).
3. **`logs-windows.sysmon_operational-default` (`sysmon_windows`, 2,631,897 docs) stores behavioral fields in `winlog.event_data.*`:**
   - Top-level ECS `process.*` and `source.*`/`destination.*` are not mapped here; process creation (`1`), network connections (`3`), file creation/deletion (`11`/`26`), and DNS queries (`22`, via `winlog.event_data.QueryName`) must be mapped from `winlog.event_data`.
4. **Linux sources (`logs-sysmon_linux.log-default`, `logs-auditd.log-default`, `logs-auditd_manager.auditd-default`) contain rich historical telemetry (through `2026-11-03`)** with ECS `user.*`, `host.*`, `process.*`, `network.*`, `file.*`, and `dns.*` mappings, suitable for historical behavioral testing/baselining.
5. **Low-volume / sparse registered sources:** `active_directory` (63 docs), `dns_server` (18 docs), `generic_syslog` (7 docs), `iis_access` (2 docs), and `iis_error` (59 docs) are currently too sparse to serve as primary behavioral baselines.
6. **High-volume unregistered streams worth evaluating in later phases:** `logs-generic-default` (17,344,982 docs, includes `destination.domain`), `logs-windows.powershell-default` (12,294,086 docs), `logs-sophos.xg-default` (6,771,359 docs, active), and `logs-windows.group_policy-default` (149,692 docs).

---

## 2. Registered UEBA Sources Summary

| Source ID | Data Stream | Category | Priority | Docs (90d) | Earliest `@timestamp` | Latest `@timestamp` | Readiness | Primary UEBA Use Cases |
| :--- | :--- | :--- | :--- | ---: | :--- | :--- | :--- | :--- |
| `authentication` | `logs-system.security-default` | `authentication` | `critical` | 25,301,230 | `2026-11-04T15:03:25.122Z` | `2026-12-01T09:22:31.834Z` | `READY` (filter by `event.code`) | Logon/logoff behavior, failed logons, session tracking, WFP firewall (`5156`/`5152`), process creation (`4688`), privilege calls (`4673`) |
| `sysmon_windows` | `logs-windows.sysmon_operational-default` | `network_process` | `critical` | 2,631,897 | `2026-10-07T02:03:59.380Z` | `2026-12-01T09:22:33.150Z` | `READY` (`winlog.event_data` adapter) | Process trees (`1`), network connections (`3`), DNS queries (`22`), file create/delete (`11`/`26`) |
| `file_integrity` | `logs-fim.event-default` | `file` | `critical` | 11,564,840 | `2026-10-30T09:23:44.126Z` | `2026-12-01T09:22:37.851Z` | `READY` (FIM only, not read auditing) | File create/modify/delete/move bursts, unexpected path changes |
| `firewall` | `logs-windows.firewall-default` | `network` | `critical` | 12,774 | `2026-10-09T06:16:15.481Z` | `2026-12-01T04:31:12.204Z` | `READY` (policy/config only) | Firewall rule/profile change monitoring (not connection logs) |
| `powershell` | `logs-windows.powershell_operational-default` | `process` | `high` | 10,159,219 | `2026-09-04T22:31:32.944Z` | `2026-12-01T09:22:31.904Z` | `READY` | Script block (`4104`) and pipeline (`4103`) execution baselines |
| `linux_audit` | `logs-auditd.log-default` | `system_audit` | `high` | 6,924,834 | `2026-10-31T06:34:47.732Z` | `2026-11-03T04:48:38.384Z` | `READY` (historical through Nov 3) | Linux process `execve`, authentication/session, syscall auditing |
| `linux_audit_manager` | `logs-auditd_manager.auditd-default` | `system_audit` | `high` | 1,336,560 | `2026-10-31T05:45:17.852Z` | `2026-11-03T04:48:38.384Z` | `READY` (historical through Nov 3) | Linux network `connected-to`, file rename/chmod/chown, process execution |
| `linux_sysmon` | `logs-sysmon_linux.log-default` | `network_process` | `high` | 403,815 | `2026-10-31T06:59:05.176Z` | `2026-11-03T04:48:23.913Z` | `READY` (historical through Nov 3) | Linux process/network/DNS telemetry |
| `windows_defender` | `logs-windows.windows_defender-default` | `endpoint_security` | `high` | 17,404 | `2026-09-02T09:23:20.977Z` | `2026-12-01T09:14:22.575Z` | `READY` | Endpoint AV detections, config changes (`5007`), scan telemetry |
| `active_directory` | `logs-windows.ad_directory_service-default` | `identity` | `high` | 63 | `2026-10-28T19:09:25.132Z` | `2026-10-30T17:52:55.860Z` | `LIMITED_VOLUME` | Directory service operations (low volume) |
| `dns_server` | `logs-windows.dns_server-default` | `dns` | `medium` | 18 | `2026-10-28T19:09:53.567Z` | `2026-10-29T18:06:48.946Z` | `LIMITED_VOLUME` | Server DNS events (use Sysmon Event 22 for DNS coverage) |
| `iis_error` | `logs-iis.error-default` | `web` | `medium` | 59 | `2026-11-12T05:34:12.406Z` | `2026-12-01T05:47:20.339Z` | `LIMITED_VOLUME` | Web error anomalies |
| `iis_access` | `logs-iis.access-default` | `web` | `medium` | 2 | `2026-11-18T04:56:06.150Z` | `2026-11-18T04:56:06.150Z` | `LIMITED_VOLUME` | Web access (insufficient volume) |
| `generic_syslog` | `logs-generic.syslog-default` | `system` | `low` | 7 | `2026-11-19T06:26:50.390Z` | `2026-11-30T16:31:00.894Z` | `PARTIAL_ENTITY_MAPPING` | Unstructured syslog (missing user/host ECS fields) |

---

## 3. Field Mapping & Behavioral Coverage (Registered Sources)

### `authentication` (`logs-system.security-default`)
- **Timestamp:** `@timestamp`
- **User fields:** `user.name`, `user.domain`, `user.id`, `winlog.event_data.TargetUserName`, `winlog.event_data.TargetDomainName`, `winlog.event_data.TargetLogonId`, `winlog.event_data.SubjectUserName`, `winlog.event_data.SubjectDomainName`, `winlog.event_data.SubjectLogonId`
- **Host fields:** `host.name`, `host.hostname`, `host.id`, `host.os.family`, `host.os.platform`, `winlog.event_data.WorkstationName`
- **Network fields:** `source.ip`, `source.port`, `destination.ip`, `destination.port`, `network.transport`, `network.direction`, `winlog.event_data.IpAddress`
- **Process / File / Rule fields:** `process.name`, `process.pid`, `process.executable`, `process.command_line`, `process.parent.*`, `file.path`, `file.name`, `file.directory`, `rule.name`, `rule.id`
- **Auth detail fields:** `winlog.event_data.LogonType`, `winlog.event_data.Status`, `winlog.event_data.SubStatus`, `winlog.event_data.AuthenticationPackageName`
- **Top `event.category`:** `network` (9,615,745), `iam` (8,225,749), `process` (6,830,276), `configuration` (1,067,311), `authentication` (21,957), `file` (11,221)
- **Top `event.code`:** `4673` (3,764,293), `4799` (3,394,518), `4688` (3,304,686), `5156` (3,293,145), `5152` (3,278,399), `4689` (3,071,819)
- **Top `event.outcome`:** `success` (15,302,332), `failure` (9,998,898)

### `sysmon_windows` (`logs-windows.sysmon_operational-default`)
- **Timestamp:** `@timestamp`
- **Available ECS / Winlog fields:** `event.code`, `event.action`, `event.dataset`, `event.provider`, `host.name`, `host.hostname`, `host.id`, `host.os.*`, `winlog.event_data.QueryName`, `winlog.event_data.QueryStatus`, `agent.id`, `agent.type` (plus event-specific fields inside `winlog.event_data.*`)
- **Missing top-level ECS fields:** `user.*`, `process.*`, `source.*`, `destination.*`, `file.*` (requires a `winlog.event_data` normalizer adapter in Phase 3)
- **Top `event.code`:** `26` (1,186,393), `1` (680,756), `3` (506,067), `11` (140,335), `5` (90,065), `13` (12,465)

### `file_integrity` (`logs-fim.event-default`)
- **Available fields:** `@timestamp`, `event.{category,type,action,outcome,dataset}`, `user.{name,id}`, `host.{name,hostname,id,os.*}`, `source.ip`, `network.direction`, `process.{name,pid,executable,parent.pid}`, `file.{path,size}`, `agent.{id,type}`
- **Top `event.action`:** `created` (4,107,001), `attributes_modified` (4,082,447), `updated` (2,941,812), `deleted` (2,695,902), `moved` (393,434), `initial_scan` (15,403)
- **Data quality note:** Tracks file integrity state changes, not user file-read access.

### `powershell` (`logs-windows.powershell_operational-default`)
- **Available fields:** `@timestamp`, `event.{code,action,dataset,provider}`, `host.{name,hostname,id,os.*}`, `agent.{id,type}` (plus script/command context in `winlog.event_data.*`)
- **Top `event.code`:** `4103` (5,393,466), `4104` (2,270,560), `40961` (830,117), `53504` (830,109), `40962` (830,073), `4100` (4,850)

### `linux_audit` (`logs-auditd.log-default`) & `linux_audit_manager` (`logs-auditd_manager.auditd-default`)
- **Available fields:** `@timestamp`, `event.{category,type,action,outcome,dataset}`, `user.{name,id}`, `host.{name,hostname,id,os.*}`, `source.ip`, `network.direction`, `process.{name,pid,executable,parent.pid}`, `agent.{id,type}` (`linux_audit_manager` additionally maps `source.port`, `destination.{ip,port}`, and `file.path`)
- **Data quality note:** Historical data ends `2026-11-03T04:48:38.384Z`.

### `linux_sysmon` (`logs-sysmon_linux.log-default`)
- **Available fields:** `@timestamp`, `event.*`, `user.*`, `host.*`, `source.*`, `destination.{ip,port,domain}`, `network.*`, `process.*`, `file.*`, `dns.question.{name,type}`, `dns.response_code`, `agent.*`
- **Data quality note:** Historical data ends `2026-11-03T04:48:23.913Z`.

### `windows_defender` (`logs-windows.windows_defender-default`) & `firewall` (`logs-windows.firewall-default`)
- **Available fields:** `@timestamp`, `event.{code,action,dataset,provider}`, `host.{name,hostname,id,os.*}`, `agent.{id,type}`
- **Data quality note:** `event.action` is `None` across inspected documents; behavioral parsing must key on `event.code` and `winlog.event_data`.

---

## 4. Additional Discovered Data Streams & Standalone Indices

### Notable Unregistered Non-Metrics Data Streams
| Data Stream | Docs (90d) | Earliest `@timestamp` | Latest `@timestamp` | Readiness | Notes |
| :--- | ---: | :--- | :--- | :--- | :--- |
| `logs-generic-default` | 17,344,982 | `2026-11-04T12:57:01.107Z` | `2026-12-01T09:22:39.627Z` | `READY` | High-volume; includes `destination.domain` |
| `logs-windows.powershell-default` | 12,294,086 | `2026-09-02T16:56:07.277Z` | `2026-12-01T09:22:38.999Z` | `READY` | Classic PowerShell engine/host logs |
| `logs-sophos.xg-default` | 6,771,359 | `2026-11-30T07:24:01.311Z` | `2026-12-01T09:22:42.071Z` | `PARTIAL_ENTITY_MAPPING` | Active firewall telemetry; needs custom parser inspection |
| `logs-windows.group_policy-default` | 149,692 | `2026-10-07T10:06:34.198Z` | `2026-12-01T09:21:04.976Z` | `READY` | Group Policy operational events |
| `logs-system.application-default` | 84,371 | `2026-11-04T12:58:25.885Z` | `2026-12-01T09:22:41.216Z` | `READY` | Windows Application event log |
| `logs-velox.drop_audit-default` | 30,090 | `2026-11-19T06:26:33.292Z` | `2026-11-19T06:53:15.602Z` | `PARTIAL_ENTITY_MAPPING` | Custom Velox drop audit stream |
| `logs-linux.other-default` | 26,687 | `2026-10-31T05:45:17.684Z` | `2026-11-03T04:48:41.565Z` | `READY` | Supplemental Linux logs |
| `logs-system.system-default` | 18,791 | `2026-09-02T09:27:29.393Z` | `2026-12-01T09:21:28.144Z` | `READY` | Windows System event log (service state changes, etc.) |
| `logs-nessus.vulnerability-default` | 683 | `2026-11-13T12:22:17.454Z` | `2026-11-13T12:22:18.076Z` | `READY` | Vulnerability context enrichment |
| `logs-entityanalytics_ad.entity-default` | 92 | `2026-10-30T09:23:40.892Z` | `2026-10-31T04:55:26.212Z` | `LIMITED_VOLUME` | AD entity metadata |
| `logs-ti_custom.indicator-default` | 0 | `-` | `-` | `LOW_VOLUME_OR_EMPTY` | Empty in 90d window |

*(Plus `logs-elastic_agent.*` operational logs and `metrics-*` telemetry streams.)*

### Standalone Open Indices
| Index | Document Count | Store Size | Health | Potential UEBA Use |
| :--- | ---: | :--- | :--- | :--- |
| `device_ip_index` | 41 | `27.1kb` | `green` | Device-to-IP enrichment lookup |
| `siem_alerts` | 50 | `1022.7kb` | `yellow` | Reference SIEM alert correlation |
| `soc-dashboard-results-187` | 950,897 | `273.1mb` | `green` | Existing SOC results (read-only reference) |
| `vulnerability` | 2,535 | `1.7mb` | `yellow` | Asset vulnerability risk weighting |
| `win-vulnerability3` | 187 | `326.1kb` | `yellow` | Windows asset vulnerability enrichment |
| `velox-vuln-logs` | 1,393,886 | `6gb` | `yellow` | Vulnerability telemetry |
| `velox-vuln-findings` | 3 | `12.3kb` | `green` | Vulnerability findings |
| `velox-drop-rules` | 1 | `7.3kb` | `yellow` | Drop rule metadata |
| `velox-vuln-mappings` | 1 | `20.5kb` | `yellow` | Vulnerability mapping metadata |
| `velox-nvd-cve` | 0 | `249b` | `yellow` | Empty |

---

## 5. Refreshing This Inventory

Run the strictly read-only discovery module:

```powershell
.\venv\Scripts\python.exe -m extraction.discovery
```
