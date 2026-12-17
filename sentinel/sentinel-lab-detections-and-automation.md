# Microsoft Sentinel Lab: Two MITRE-Mapped Detections with Automated Response

**Author:** Shankar Ajjamada · **Dates:** 15–18 December 2026 · **Context:** SC-200 hands-on, Microsoft Sentinel in the Defender portal

## Summary

Built a cloud SOC lab in Microsoft Sentinel. A Windows Server VM sends security events through the Azure Monitor Agent. Two detections are mapped to MITRE ATT&CK, and each has an automated response: an automation rule for one, a Logic App playbook for the other. Both were tested end to end by generating the attacks on the VM and checking every stage of the pipeline.

The lab also turned into a real troubleshooting case. The playbook didn't run, and the Defender portal's views didn't match the backend. I resolved it by checking evidence (the Azure Activity log, `SentinelHealth` and the Sentinel REST API) rather than by trial and error.

| | Rule 1 | Rule 2 |
|---|---|---|
| Detection | Password spraying (multiple users, failed network logon) | Local user account created |
| Data | `SecurityEvent` EventID 4625, LogonType 3 | `SecurityEvent` EventID 4720 |
| MITRE ATT&CK | Credential Access, T1110.003 Password Spraying | Persistence, T1136.001 Create Account: Local Account |
| Response | Automation rule: add tag `password-spraying`, set status Active | Playbook: comment on the incident with L1 triage guidance |
| Result | ✅ Verified | ✅ Verified (incident 20, comment posted by the playbook) |

---

## 1. Environment

| Component | Detail |
|---|---|
| Subscription | Pay-As-You-Go (personal), region Australia Southeast |
| Workspace | Log Analytics `civic`, Microsoft Sentinel enabled, connected to the Defender portal |
| VM | `simple-vm`, Windows Server 2022 Datacenter (Gen2), Standard_D2as_v7, no public IP |
| Collection | Azure Monitor Agent + data collection rule (Windows Security Events via AMA) |
| Activity logs | Subscription diagnostic setting → `civic` (`AzureActivity`) |
| Health | Sentinel auditing and health monitoring enabled (`SentinelHealth`) |

### Deployment issues fixed (old SC-200 lab template)

| Problem | Evidence | Fix |
|---|---|---|
| No subscription available | Subscriptions page: 0 of 0 | Created a Pay-As-You-Go subscription |
| `QuotaExceeded` for Basv2 family | Usage + quotas: Basv2 limit 0 | Used a family with quota (Dasv7); checked Total Regional vCPUs too |
| Quota page empty | "Provider not registered" banner | Registered `Microsoft.Compute` and related providers |
| `Account Kind Storage is not supported` | Template used API `2015-06-15` (classic GPv1 storage) and an unmanaged VHD disk | Rewrote the template: removed the storage account, used a managed OS disk, newer Compute API, Gen2 image, NVMe disk controller |
| Hard-coded admin password in template | `adminPassword` visible in template JSON | Reset the VM's local admin password after deployment |

---

## 2. Data pipeline verification

Before writing any detections, I confirmed each stage of the pipeline separately:

1. **Agent reporting:** `Heartbeat` showed `simple-vm` within a minute of the current time.
2. **Event created on the host:** a failed logon was triggered with `net use` and confirmed locally with `Get-WinEvent` (4625).
3. **Event arrived in Sentinel:** the same event was queried in `SecurityEvent`, with matching TargetUserName, LogonType and SubStatus.

Comparing the host's own log with the SIEM separates "the event was never generated" from "the event wasn't shipped".

---

## 3. Rule 1: Password spraying (T1110.003)

```kql
SecurityEvent
| where EventID == 4625 and LogonType == 3
| summarize Attempts = count(),
            DistinctUsers = dcount(TargetUserName),
            Users = make_set(TargetUserName, 20),
            FirstSeen = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
            by Computer, IpAddress
| where DistinctUsers >= 5
```

- **Logic:** one source failing network logons for 5 or more *different* usernames. `dcount()` instead of `count()` matters here, because a single `net use` attempt produced two 4625 events (6 usernames, 11 events).
- **Triage tip in the rule description:** SubStatus `0xC0000064` = username doesn't exist (enumeration); `0xC000006A` = wrong password for a real account.
- **Schedule:** every 5 min, look back 30 min · **Entities:** Host, IP
- **Automation rule:** add tag `password-spraying`, set status Active.

**Test:** `1..6 | ForEach-Object { net use \\localhost\c$ /user:"spraytest$_" wrongpass 2>$null }`
**Result:** incident created, tagged and set to Active by the automation rule.

### Tuning: alert fatigue
The first test produced **4 incidents for one attack**. A 5-minute schedule with a 30-minute lookback re-detected the same events on every run. Fixed with **suppression (30 min)** and **alert grouping (all alerts from the rule into one incident within 5 hours)**. A later test produced exactly one incident.

---

## 4. Rule 2: Local account created (T1136.001) + playbook

```kql
SecurityEvent
| where EventID == 4720
| project TimeGenerated, Computer,
          CreatedAccount = TargetUserName,
          CreatedBy = SubjectUserName,
          CreatedByDomain = SubjectDomainName
```

- **Entities:** Host, Account.
- **Playbook `pb-comment-new-account`** (Logic App, incident trigger): *Add comment to incident (V3)* with L1 guidance to confirm with the system owner whether the account creation was authorised.
- **Identity:** system-assigned managed identity with **Microsoft Sentinel Responder** on the workspace (least privilege: it can update incidents, not rules or settings).

**Test:**
```powershell
net user labtest03 'Lab!Test2026#x' /add
Start-Sleep 5
net user labtest03 /delete
```
One add/delete produced the full account lifecycle: **4720** created → 4722 enabled → 4738 changed → 4724 password set → 4798 group membership enumerated → **4726** deleted. A create-and-delete within seconds is a detection idea in its own right (cleaning up after using a temporary account).

**Result:** incident 20 created at 09:42; comment posted by `Playbook-pb-comment-new-account` at 09:42.

---

## 5. Troubleshooting case: playbook not running

### Symptom
Rule 2 created incidents, but the Logic App showed **0 runs**, and the playbook was greyed out when I tried to add it to an automation rule.

### Investigation and findings

| # | Check | Evidence | Finding |
|---|---|---|---|
| 1 | Playbook permissions in the Defender portal | Badge: "Missing updated permission required to run playbook"; **Update permissions** failed | The Defender portal checks a Microsoft first-party app, **UnifiedActions**, which had no service principal in the tenant |
| 2 | Service principal check | `az ad sp show … appOwnerOrganizationId` → Microsoft tenant | Created the SP and verified it belongs to Microsoft before granting it anything |
| 3 | Role assignment | Portal update still failed | Assigned **Logic App Contributor** and **Website Contributor** on the playbook resource group via Azure CLI; the badge cleared |
| 4 | Automation rule condition | Portal showed a **Title contains** condition | Microsoft recommends against Title conditions in the Defender portal, because the correlation engine can rename incidents |
| 5 | Why no run for incident 19 | `SentinelHealth`: analytics rules logged, **no automation rule rows at all** | The automation rule never ran, so this wasn't a playbook failure |
| 6 | Backend vs portal | Sentinel REST API `automationRules` (GET) | The rule that runs the playbook was **created 12 hours after** incident 19. When the incident was created, no backend rule linked Rule 2 to the playbook |
| 7 | Analytic rule picker | API GET on the listed rules → **NotFound** | The portal's picker listed two rules that no longer exist and none of the five that do |

### Root cause
Two independent problems:
1. **Permissions:** the UnifiedActions service principal was missing, so Defender wouldn't run playbooks.
2. **Portal/backend mismatch:** automation rules created from the Automation page's Standard rules form didn't appear in the Sentinel automation rules API, while rules created from inside the analytics rule wizard did. The portal list also showed stale names and deleted rules. The rule that actually runs the playbook (linked by analytics rule **ID**, action RunPlaybook) only came into existence the morning of 18 Dec.

### Resolution and verification
- Confirmed through the API that the backend rule is enabled, linked to Rule 2's ID, and runs the right playbook.
- Retested after closing the open incident (alert grouping would otherwise have added the new alert to it, and the *incident created* trigger wouldn't fire).
- **Verified:** new incident 20 → playbook comment posted within the same minute.
- Deleted two leftover backend automation rules (wrong tag, pointing at the VM-deletion rule) via the API.
- Reported the portal mismatch to Microsoft through Defender portal feedback, with rule IDs and NotFound evidence.

### Lessons
- **Treat the API as the source of truth** when a portal view and actual behaviour disagree.
- **Check that the test can actually show what you're testing:** the config has to exist *before* the triggering event, and alert grouping changes which trigger fires.
- **Health data turns "it didn't work" into a specific failure:** `SentinelHealth` showed the automation rule never ran, which narrowed the problem immediately.
- **Verify identities before granting roles:** checking the service principal's owner tenant before giving it access.

---

## 6. Hygiene and clean-up

- Closed lab incidents as **Benign Positive** (documented test activity).
- Removed orphaned role assignments (deleted managed identities shown as "Unknown").
- Reviewed the remaining role assignments: owner, Sentinel service principals, playbook identity, UnifiedActions, Defender's MTP Unified RBAC.
- Reset the template's public admin password; VM has no public IP and is stopped (deallocated) when not in use.
- Cost controls: VM deallocated manually between sessions.

## 7. Next steps
- Detection for 4720 followed by 4726 on the same account within 1 hour (short-lived account).
- Enrich the playbook (e.g. look up the creating account, notify by email).
- Map both rules into the wider homelab detection catalogue (Splunk / Zeek equivalents).
