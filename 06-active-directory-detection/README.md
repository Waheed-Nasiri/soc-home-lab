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


## Skills Demonstrated

- Windows Security Event Log analysis
- Active Directory security monitoring
- Splunk SPL detection development
- Scheduled alert configuration
- Event correlation and investigation
- Detection limitations and tuning

## Disclaimer

This project was conducted in a personal lab for educational and defensive security purposes.

