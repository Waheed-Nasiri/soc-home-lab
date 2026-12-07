# SOC Overview Dashboard — Splunk

## Overview

This project presents a centralized SOC dashboard built with Splunk to monitor Windows Active Directory security events and endpoint activity.

The dashboard provides an overview of authentication activity, failed logons, and Sysmon process creation events. It also includes investigation tables to support the analysis of potentially suspicious behavior.

## Objectives

- Centralize key Windows security events in a single dashboard.
- Monitor successful and failed authentication activity.
- Visualize security event trends over time.
- Identify accounts and hosts associated with repeated failed logons.
- Support investigation through recent authentication and process creation events.

## Lab Environment

- **SIEM:** Splunk Enterprise
- **Operating systems:** Windows Server Active Directory and Windows client
- **Endpoint telemetry:** Sysmon
- **Data sources:** Windows Security Event Logs and Sysmon events
- **Time range:** Configurable through the dashboard's global time picker

## Dashboard Panels

## Dashboard Screenshots

### SOC Overview Dashboard — Metrics and Charts

![SOC Overview Dashboard - Metrics and Charts](SOC-Overview-Dashboard-1.png)

### SOC Overview Dashboard — Investigation Tables

![SOC Overview Dashboard - Investigation Tables](SOC-Overview-Dashboard-2.png)

### 1. Failed Logons

Monitors Windows Event ID `4625` to track failed authentication attempts.

### 2. Successful Logons

Monitors Windows Event ID `4624` to provide visibility into successful logon activity.

### 3. Sysmon Process Creation

Monitors Sysmon Event ID `1` to track process creation activity on monitored endpoints.

### 4. Failed Logons Over Time

Displays failed authentication events over time to help identify unusual increases in failed logons.

### 5. Process Creation Over Time

Visualizes Sysmon process creation activity over time to support endpoint activity monitoring.

### 6. Top Accounts by Failed Logons

Ranks accounts by the number of failed authentication events, helping prioritize accounts for investigation.

### 7. Recent Failed Logons — Investigation

Displays recent failed logon events with timestamps, host information, and extracted target account names.

### 8. Recent Sysmon Process Creation Events

Displays recent process creation events to support endpoint investigation.

### 9. Top Hosts by Failed Logons

Identifies hosts associated with the highest number of failed authentication events.

### 10. Recent Successful Logons — Investigation

Displays recent successful logon events, including timestamps, hosts, account names, and source network addresses when available.

## Detection and Investigation Use Cases

The dashboard supports the following defensive security activities:

- Monitoring authentication failures.
- Identifying accounts with repeated failed logons.
- Comparing authentication activity across hosts.
- Reviewing successful logons during an investigation.
- Monitoring endpoint process creation activity.
- Identifying event spikes that may require further investigation.

## Validation

The dashboard was tested against events collected in the home lab.

During controlled testing, 13 failed logon attempts were observed for a test scenario, exceeding the configured threshold of five attempts used in the separate Active Directory potential brute-force detection use case.

This activity demonstrates the value of combining detection rules with dashboard-based monitoring. Failed logons alone do not prove that a brute-force attack occurred; further investigation is required.

## Important Notes

- Dashboard results depend on the selected time range and the events available in Splunk.
- Some source network addresses may be unavailable or represented by `-`.
- Process and authentication events must be reviewed in context before classifying activity as malicious.
- This dashboard supports investigation but does not, by itself, confirm a security incident.

## Skills Demonstrated

- Splunk Search Processing Language (SPL)
- Windows Security Event Log analysis
- Sysmon telemetry monitoring
- Security event visualization
- Authentication monitoring
- Basic investigation and event correlation
- Detection engineering support
