# SOC Incident Investigation — Repeated Failed Logons

## 1. Overview

This investigation documents the analysis of repeated failed Windows logon events in a controlled Active Directory home lab using Splunk Enterprise.

The objective is to investigate authentication failures, validate a detection rule, and document the findings using a structured SOC investigation workflow.

**Investigation status:** Detection validated — malicious activity not confirmed.

## 2. Lab Environment

- **SIEM:** Splunk Enterprise
- **Identity infrastructure:** Windows Server Active Directory
- **Endpoint telemetry:** Windows Security Event Logs
- **Detection use case:** AD-007 — Potential Brute-Force Detection
- **Windows Event ID:** `4625` — An account failed to log on

## 3. Alert Summary

During controlled lab testing, 13 failed logon attempts were observed. This exceeded the configured detection threshold of five failed attempts within a 15-minute window.

| Field | Details |
|---|---|
| Detection ID | AD-007 |
| Detection name | Potential Brute-Force Detection |
| Event ID | 4625 |
| Configured threshold | 5 failed logons |
| Observed failed attempts | 13 |
| Detection outcome | Threshold exceeded |
| Final classification | Suspicious authentication activity; attack unconfirmed |

The observed event count validates the detection logic under the tested conditions. It does not independently establish that a brute-force attack occurred.

## 4. Investigation Objectives

- Review the failed authentication events.
- Identify the affected account and source information where available.
- Determine whether the events meet the detection threshold.
- Identify additional evidence required to assess the activity.
- Document findings and recommended follow-up actions.

## 5. Splunk Investigation Queries

### 5.1 Search for Failed Logons

```spl
index=windows EventCode=4625
| table _time host EventCode _raw
| sort - _time
```

**Purpose:** Retrieve failed logon events and review their timestamps, reporting hosts, and raw Windows event details.

### 5.2 Count Failed Logons by Account and Source IP

```spl
index=windows EventCode=4625
| rex field=_raw "Compte pour lequel(?s).*?Nom du compte[^:]*:\s*(?<compte_cible>[^\r\n]+)"
| rex field=_raw "Adresse réseau source[^:]*:\s*(?<adresse_source>[^\r\n]+)"
| eval compte_cible=trim(compte_cible), adresse_source=trim(adresse_source)
| stats count AS nb_echecs BY compte_cible adresse_source
| sort - nb_echecs
```

**Purpose:** Aggregate failed logons by extracted target account and source address when the fields are available in the event data.

**Note:** Windows event message formats and language can affect field extraction. Validate extracted values against the raw event before relying on them.

### 5.3 Review Related Successful Logons

```spl
index=windows EventCode=4624
| table _time host EventCode _raw
| sort - _time
```

**Purpose:** Review successful logons during the relevant investigation period and determine whether any events may be related to the failed authentication activity.

The time range should be narrowed to the period surrounding the suspicious events.

## 6. Findings

### Observed Evidence

- Thirteen failed logon attempts were observed during controlled testing.
- The configured threshold of five failed attempts was exceeded.
- The detection use case was validated against the tested event data.

### Evidence Still Required

The following checks are necessary before drawing a conclusion about malicious activity:

- Confirm the exact timestamps and sequence of the failed attempts.
- Validate the target account and source address from the raw events.
- Determine whether the attempts originated from one source or multiple sources.
- Review nearby successful logons and relevant account activity.
- Check whether the activity matches an authorized test or expected administrative behavior.

The available validation result does not, by itself, establish the source, intent, or success of an attack.

## 7. Analyst Assessment

The event pattern met the configured threshold and is therefore suitable for investigation.

However, repeated failed logons can result from several causes, including incorrect credentials, automated services, configuration errors, authorized security testing, or malicious activity.

**Assessment:** Detection triggered by a tested threshold condition. The available evidence is insufficient to confirm a brute-force attack or classify the activity as a confirmed security incident.

## 8. Recommended Follow-up Actions

1. Validate the affected account and source information against the raw Windows events.
2. Correlate failed logons with successful authentication events around the same time.
3. Review the affected account's privileges and expected activity.
4. Check for additional indicators, such as unusual logon types or activity on other hosts.
5. Preserve relevant events and document the investigation timeline.
6. Escalate according to the organization's incident response process if corroborating evidence is identified.

## 9. Conclusion

This lab exercise demonstrates the use of Splunk to investigate Windows authentication failures and validate a threshold-based Active Directory detection.

The test successfully produced 13 failed logon events, exceeding the configured threshold of five. Further event correlation and contextual analysis would be required to determine whether the activity represents a genuine attack.

## 10. Skills Demonstrated

- Splunk SPL investigation queries
- Windows Security Event Log analysis
- Active Directory authentication monitoring
- Threshold-based detection validation
- Event aggregation and correlation
- Evidence-based incident assessment
- SOC investigation documentation
