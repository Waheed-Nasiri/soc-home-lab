# Active Directory Threat Detection & Incident Investigation

## Overview

This project focuses on detecting and investigating suspicious activity in a Windows Active Directory environment using Splunk and Windows Security Event Logs.

The objective is to build practical defensive security skills through event analysis, detection engineering, alert configuration, and incident investigation.

## Lab Environment

- **SIEM:** Splunk Enterprise
- **Identity infrastructure:** Windows Server / Active Directory
- **Endpoint:** Windows client with Windows Security Event Logs
- **Telemetry:** Windows Security Events
- **Detection language:** Splunk Processing Language (SPL)

## Detection Use Cases

| ID | Detection | Windows Event ID | Status |
|---|---|---|---|
| AD-001 | Password Spraying Detection | 4625 | See individual detection documentation |
| AD-002 | Failed Logon Investigation | 4625 | See individual detection documentation |
| AD-003 | Kerberoasting Detection | 4769 | See individual detection documentation |
| AD-004 | Privileged Logon Detection | 4672 | Tested — scheduled alert triggered |
| AD-005 | RDP Logon Detection | 4624 (Logon Type 10) | Tested — query validated |
| AD-006 | Failed Logon Detection | 4625 | Tested — query validated |
| AD-007 | Potential Brute Force Detection | 4625 | Tested — 13 failed attempts observed |

*Detection status and event mappings should be confirmed against each implemented SPL rule.*

## AD-004 — Privileged Logon Detection

### Objective

Identify Windows events indicating that special privileges were assigned to a new logon, then investigate the associated account, host, and logon session.

### Event of Interest

- **Windows Security Event ID:** 4672
- **Description:** Special privileges assigned to new logon.
- **Related event:** 4624 — An account was successfully logged on.

Event 4672 does not necessarily indicate malicious activity. Legitimate administrative accounts and services may generate this event.

### Detection Logic

The Splunk search identifies Event ID 4672 and returns the event timestamp, host, event ID, and raw event data for investigation.

The alert is configured to run every five minutes and trigger when the search returns more than zero results.

### Investigation Workflow

1. Identify the affected host and account.
2. Review the privileges assigned in Event ID 4672.
3. Correlate the logon ID with relevant Event ID 4624 records on the same host.
4. Examine the logon type, account context, and associated process where available.
5. Determine whether the activity is expected or requires further investigation.

### Validation

The SPL search returned recent Event ID 4672 events in the lab. The scheduled alert was subsequently observed in Splunk's triggered-alerts view.

### Limitations

This detection is a starting point for investigation, not a standalone indicator of compromise. Further tuning may be needed to reduce noise from legitimate administrative activity and services.

## Evidence


## Evidence

### 1. Splunk Search Results

The search identifies Windows Event ID 4672 events in the lab.

![AD-004 Splunk Search](screenshots/AD-004-splunk-search.png)

### 2. Alert Configuration

The alert is scheduled to run every five minutes and triggers when the number of results is greater than zero.

![AD-004 Alert Configuration](screenshots/AD-004-alert-configuration.png)

### 3. Triggered Alert

The screenshot shows the AD-004 alert after successful automatic triggering in Splunk.

![AD-004 Triggered Alert](screenshots/AD-004-triggered-alert.png)

## AD-005 — RDP Logon Detection

### Objective

Identify successful Remote Desktop Protocol (RDP) logons on the monitored Windows endpoint.

### Event of Interest

- **Windows Security Event ID:** 4624
- **Description:** An account was successfully logged on.
- **Logon Type:** 10 — RemoteInteractive (RDP)

### Detection Logic

The SPL query filters successful logon events on `W10-1` and identifies Logon Type 10. It extracts the account and source IP address where available.

### Severity

Medium.

### Validation

The detection query was tested in the lab using a successful RDP logon event.

### Detection Query

[`AD-005-rdp-logon-detection.spl`](detections/AD-005-rdp-logon-detection.spl)

---

### Evidence

![AD-005 — RDP Logon Detection](screenshots/AD-005-rdp-logon-detection.png)


## AD-006 — Failed Logon Detection

### Objective

Identify failed Windows authentication attempts for investigation.

### Event of Interest

- **Windows Security Event ID:** 4625
- **Description:** An account failed to log on.

### Detection Logic

The SPL query searches failed logon events on `W10-1` and extracts the account and source IP address where available.

### Severity

Low.

### Investigation Workflow

1. Identify the affected account and endpoint.
2. Review the source IP address when available.
3. Examine the event details and failure reason.
4. Correlate repeated failures with other authentication activity.
5. Determine whether the activity is expected or suspicious.

### Validation

The query was tested against available Event ID 4625 records in the lab. The search time range must be appropriate for the available event data.

### Detection Query

[`AD-006-failed-logon-detection.spl`](detections/AD-006-failed-logon-detection.spl)

---

### Evidence

![AD-006 — Failed Logon Detection](screenshots/AD-006-failed-logon-detection.png)

## AD-007 — Potential Brute Force Detection

### Objective

Identify repeated failed logons that may indicate a potential brute-force attempt.

### Event of Interest

- **Windows Security Event ID:** 4625
- **Detection window:** 15 minutes
- **Threshold:** At least 5 failed attempts grouped by account and source IP address.


### Detection Logic

The SPL query groups failed logon events by account and source IP address, counts the attempts, and returns groups with at least five failures within the search window.

### Severity

Medium.

### Validation

During controlled lab testing, 13 failed logon attempts were observed, exceeding the configured threshold of five attempts.

This behavior is a detection signal and does not by itself prove that an actual attack occurred.

### Detection Query

[`AD-007-potential-brute-force.spl`](detections/AD-007-potential-brute-force.spl)

### Evidence

![AD-007 — Potential Brute Force](screenshots/AD-007-potential-brute-force.spl.png)

## Skills Demonstrated

- Windows Security Event Log analysis
- Active Directory security monitoring
- Splunk SPL detection development
- Scheduled alert configuration
- Event correlation and investigation
- Detection limitations and tuning

## Disclaimer

This project was conducted in a personal lab for educational and defensive security purposes.

