# Home Lab SOC: Threat Detection with Wazuh SIEM

![SIEM](https://img.shields.io/badge/SIEM-Wazuh_4.x-3585F9)
![Hypervisor](https://img.shields.io/badge/Hypervisor-VMware_Workstation-607078)
![Endpoints](https://img.shields.io/badge/Endpoints-Windows_%7C_Linux-2E7D32)
![Framework](https://img.shields.io/badge/Framework-MITRE_ATT%26CK-C62828)

A self-hosted Security Operations Center lab designed to collect endpoint telemetry, detect simulated attacks with custom rules, and document how each alert is triaged and tuned.

> **At a glance:** Runs on an 8 GB host · 2 virtual machines in phase 1 · 5 custom detections designed · 5 MITRE ATT&CK techniques · isolated host-only network

> **Status: work in progress.** Phase 1 (Wazuh and one Linux endpoint) is being built on a PC with 8 GB of RAM. The Windows and Kali Linux VMs are planned for phase 2, after a RAM upgrade. The detection rules still need validation in the lab, the sample logs are illustrative, and the screenshots are pending.

## Table of Contents

1. [Project Overview and Objectives](#1-project-overview-and-objectives)
2. [Lab Network Architecture](#2-lab-network-architecture)
3. [Component Setup Summary](#3-component-setup-summary)
4. [Custom Detection Rules](#4-custom-detection-rules)
5. [Dashboards and Alert Screenshots](#5-dashboards-and-alert-screenshots)
6. [Challenges, Tuning, and Lessons Learned](#6-challenges-tuning-and-lessons-learned)

---

## 1. Project Overview and Objectives

This project reproduces the core workflow of a SOC on a single workstation. Wazuh agents forward endpoint logs to a central server, where built-in and custom rules turn them into alerts for investigation. Phase 1 covers a Linux endpoint. Phase 2 adds a Windows endpoint and a Kali Linux VM for attack simulation.

**Objectives**

- Deploy a working SIEM and enroll a Linux endpoint, then a Windows endpoint in phase 2.
- Extend default logging with Sysmon, PowerShell, and file integrity monitoring.
- Write custom detections mapped to MITRE ATT&CK, then validate them with controlled attack simulations.
- Reduce false positives without losing coverage of the underlying technique.
- Document triage steps so that another analyst could act on each alert.

**Skills covered**

| Area | Scope in this lab |
|---|---|
| SIEM engineering | Wazuh deployment, agent enrollment, log source onboarding |
| Detection engineering | XML rules, event correlation, PCRE2 matching, ATT&CK mapping |
| Endpoint telemetry | Sysmon, Windows Security log, `auth.log`, file integrity monitoring |
| Adversary simulation | Credential attacks, encoded PowerShell, LSASS access, SSH persistence |
| Networking | Segmentation, RFC 1918 addressing, host-only isolation |

---

## 2. Lab Network Architecture

All lab traffic stays on an isolated VMware host-only network (`VMnet2`, `10.10.10.0/24`).

```text
        +--------------------------------------+
        |   Host PC (8 GB): VMware Workstation |
        |   Analyst browser  10.10.10.1        |
        +------------------+-------------------+
                           |
                           | HTTPS 443 (dashboard)
                           |
   ========================+=========================
      VMnet2 | Host-only | 10.10.10.0/24 | No internet
   ========+===============================+=========
           |                               |
   +-------+--------+              +-------+--------+
   | WAZUH-SRV      |              | LNX-EP01       |
   | 10.10.10.10    |              | 10.10.10.30    |
   |                |   TCP 1514   |                |
   | Manager        |<-------------+ Ubuntu Server  |
   | Indexer        |   TCP 1515   | Wazuh agent    |
   | Dashboard      |              | auth.log, FIM  |
   +----------------+              +----------------+

   Planned for phase 2:
     WIN-EP01  10.10.10.20  Windows endpoint, Wazuh agent, Sysmon
     KALI-ATK  10.10.10.50  Attack simulation, no agent
```

TCP 1514 carries agent events and TCP 1515 handles agent enrollment.

**Host inventory**

| Host | Role | OS | IP address | vCPU / RAM | Phase |
|---|---|---|---|---|---|
| `WAZUH-SRV` | SIEM server (all-in-one) | Ubuntu Server 22.04 LTS | `10.10.10.10` | 2 / 4 GB | 1 |
| `LNX-EP01` | Monitored endpoint | Ubuntu Server 22.04 LTS | `10.10.10.30` | 1 / 1 GB | 1 |
| `WIN-EP01` | Monitored endpoint | Windows 10/11 | `10.10.10.20` | 2 / 4 GB | 2 |
| `KALI-ATK` | Attack simulation | Kali Linux | `10.10.10.50` | 2 / 2 GB | 2 |

**Design decisions**

- **Resource limits:** Both phase 1 servers run without a desktop, and the Wazuh indexer heap is limited to 1 GB so the lab fits on an 8 GB host.
- **Isolation:** Host-only networking keeps attack traffic away from the home network. A NAT adapter is attached only for updates and is disconnected before testing.
- **Static addressing:** Fixed IPs keep agent connections stable and make alerts easy to attribute.
- **Snapshots:** Each VM has a clean baseline snapshot and is reverted after destructive tests.

---

## 3. Component Setup Summary

### 3.1 SIEM server

The Wazuh manager, indexer, and dashboard run on one VM, installed with the official installation assistant.

```bash
# Replace 4.x with the current minor release
curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
sudo bash ./wazuh-install.sh -a

# Confirm the services and enrolled agents
sudo systemctl status wazuh-manager wazuh-indexer wazuh-dashboard
sudo /var/ossec/bin/agent_control -l
```

To fit the 4 GB server, the indexer heap is limited in `/etc/wazuh-indexer/jvm.options`, followed by a restart of `wazuh-indexer`:

```text
-Xms1g
-Xmx1g
```

### 3.2 Log sources

| Endpoint | Source | Key events | Detection value |
|---|---|---|---|
| Windows | Security log | 4624, 4625, 4672, 4720 | Logons, privilege use, account creation |
| Windows | Sysmon | 1, 3, 10, 11 | Process creation, network, process access, file creation |
| Windows | PowerShell Operational | 4104 | Script block content |
| Linux | `/var/log/auth.log` | `sshd`, `sudo`, PAM | Remote access and privilege escalation |
| Linux | Wazuh FIM | File added or modified | Changes to SSH keys and critical files |

### 3.3 Windows endpoint (planned, phase 2)

Sysmon is installed with a community baseline configuration, extended to record LSASS access:

```powershell
.\Sysmon64.exe -accepteula -i .\sysmonconfig.xml

# Record both successful and failed logons
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
```

```xml
<!-- Added to sysmonconfig.xml, inside <EventFiltering> -->
<RuleGroup name="LSASS access" groupRelation="or">
  <ProcessAccess onmatch="include">
    <TargetImage condition="image">lsass.exe</TargetImage>
  </ProcessAccess>
</RuleGroup>
```

The Security log is collected by default. The other two channels are added to the agent's `ossec.conf`:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

PowerShell script block logging (Event ID 4104) is enabled through Group Policy.

### 3.4 Linux endpoint

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/auth.log</location>
</localfile>

<syscheck>
  <directories realtime="yes" report_changes="yes">/root/.ssh,/home/*/.ssh</directories>
</syscheck>
```

---

## 4. Custom Detection Rules

Custom rules live in `/var/ossec/etc/rules/local_rules.xml` and use IDs from 100000 upward, the range reserved for user rules.

| # | Detection | Rule ID | Level | ATT&CK technique | Log source | Phase |
|---|---|---|---|---|---|---|
| 1 | SSH brute force, then successful login | 100100, 100101 | 10, 14 | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | `auth.log` | 1 |
| 2 | Windows password spraying | 100110 | 12 | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | Security 4625 | 2 |
| 3 | Encoded PowerShell command | 100120 | 13 | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell | Sysmon 1 | 2 |
| 4 | Suspicious LSASS memory access | 100130, 100131 | 14, 0 | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) LSASS Memory | Sysmon 10 | 2 |
| 5 | SSH `authorized_keys` change | 100140 | 12 | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) SSH Authorized Keys | Wazuh FIM | 1 |

> Sample logs below are representative and trimmed for readability. Base64 content is a harmless test string.

<!-- TODO: Replace each sample log with your own capture from the lab. -->

### Rule 1: SSH brute force followed by a successful login

**Logic:** Alert on five failed logins from one IP within 60 seconds. Escalate if that IP then logs in successfully, because this suggests a compromised account.

```xml
<group name="local,sshd,">
  <rule id="100100" level="10" frequency="5" timeframe="60">
    <if_matched_sid>5760</if_matched_sid>
    <same_source_ip />
    <description>SSH brute force: 5 failed logins in 60s from $(srcip)</description>
    <mitre><id>T1110.001</id></mitre>
    <group>authentication_failures,</group>
  </rule>

  <rule id="100101" level="14" timeframe="300">
    <if_sid>5715</if_sid>
    <if_matched_group>authentication_failures</if_matched_group>
    <same_source_ip />
    <description>Possible compromise: SSH login after brute force from $(srcip)</description>
    <mitre><id>T1110.001</id><id>T1078</id></mitre>
    <group>authentication_success,</group>
  </rule>
</group>
```

**Planned simulation:** Hydra from `KALI-ATK` with a short wordlist against a disposable test account.

**Sample trigger**

```text
Jan 15 14:02:11 LNX-EP01 sshd[2841]: Failed password for labuser from 10.10.10.50 port 48122 ssh2
Jan 15 14:02:13 LNX-EP01 sshd[2843]: Failed password for labuser from 10.10.10.50 port 48130 ssh2
Jan 15 14:02:15 LNX-EP01 sshd[2845]: Failed password for labuser from 10.10.10.50 port 48138 ssh2
Jan 15 14:02:17 LNX-EP01 sshd[2847]: Failed password for labuser from 10.10.10.50 port 48146 ssh2
Jan 15 14:02:19 LNX-EP01 sshd[2849]: Failed password for labuser from 10.10.10.50 port 48154 ssh2
Jan 15 14:02:24 LNX-EP01 sshd[2853]: Accepted password for labuser from 10.10.10.50 port 48170 ssh2
```

**Triage:** Confirm whether the source IP is known, review `sudo` activity after the login, then reset the credential and block the source if unauthorized.

### Rule 2: Windows password spraying

**Logic:** Alert when one source IP fails to log on to several different accounts. Spraying stays below per-account lockout limits, so the rule correlates on source rather than username.

```xml
<group name="local,windows,">
  <rule id="100110" level="12" frequency="5" timeframe="120">
    <if_matched_sid>60122</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <different_field>win.eventdata.targetUserName</different_field>
    <description>Password spraying: multiple accounts targeted from $(win.eventdata.ipAddress)</description>
    <mitre><id>T1110.003</id></mitre>
    <group>authentication_failures,</group>
  </rule>
</group>
```

**Planned simulation:** One incorrect password tried over SMB against a list of lab accounts.

**Sample trigger** (one of five events, each with a different `targetUserName`)

```json
{
  "win": {
    "system": { "eventID": "4625", "channel": "Security", "computer": "WIN-EP01" },
    "eventdata": {
      "targetUserName": "labuser01",
      "logonType": "3",
      "ipAddress": "10.10.10.50",
      "status": "0xc000006d",
      "subStatus": "0xc000006a"
    }
  }
}
```

**Triage:** Check the sub-status (`0xc000006a` is a wrong password, `0xc0000064` is an unknown user), list the targeted accounts, and search for a 4624 success from the same IP.

### Rule 3: Encoded PowerShell command

**Logic:** Alert when PowerShell starts with an encoded command, including shortened forms such as `-enc`. Attackers use encoding to hide intent from casual inspection.

```xml
<group name="local,sysmon,">
  <rule id="100120" level="13">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\(powershell|pwsh)\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)\s[-/]e(c|n[a-z]*)?\s+["']?[A-Za-z0-9+/=]{20,}</field>
    <description>Encoded PowerShell command run by $(win.eventdata.user)</description>
    <mitre><id>T1059.001</id><id>T1027</id></mitre>
  </rule>
</group>
```

**Planned simulation:** A harmless encoded command, `Write-Output 'SOC-Lab-Test'`.

**Sample trigger**

```json
{
  "win": {
    "system": { "eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational" },
    "eventdata": {
      "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      "commandLine": "powershell.exe -NoProfile -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFMATwBDAC0ATABhAGIALQBUAGUAcwB0ACcA",
      "parentImage": "C:\\Windows\\System32\\cmd.exe",
      "user": "WIN-EP01\\labuser"
    }
  }
}
```

**Triage:** Decode the Base64 as UTF-16LE, examine the parent process, and correlate with Event ID 4104 and Sysmon network events.

### Rule 4: Suspicious LSASS memory access

**Logic:** Alert when a process opens `lsass.exe` with access rights commonly seen in credential dumping. A child rule suppresses Microsoft Defender by its full path.

```xml
<group name="local,sysmon,">
  <rule id="100130" level="14">
    <if_sid>61612</if_sid>
    <field name="win.eventdata.targetImage" type="pcre2">(?i)\\lsass\.exe$</field>
    <field name="win.eventdata.grantedAccess" type="pcre2">(?i)^0x(1010|1038|1410|1438|143a|1fffff)$</field>
    <description>Possible credential dumping: LSASS accessed by $(win.eventdata.sourceImage)</description>
    <mitre><id>T1003.001</id></mitre>
  </rule>

  <rule id="100131" level="0">
    <if_sid>100130</if_sid>
    <field name="win.eventdata.sourceImage" type="pcre2">(?i)^C:\\+ProgramData\\+Microsoft\\+Windows Defender\\+Platform\\+[^\\]+\\+MsMpEng\.exe$</field>
    <description>Expected LSASS access by Microsoft Defender</description>
  </rule>
</group>
```

**Planned simulation:** Atomic Red Team test for T1003.001 on a snapshot, to be reverted afterward.

**Sample trigger**

```json
{
  "win": {
    "system": { "eventID": "10", "channel": "Microsoft-Windows-Sysmon/Operational" },
    "eventdata": {
      "sourceImage": "C:\\Users\\labuser\\Downloads\\procdump64.exe",
      "targetImage": "C:\\Windows\\System32\\lsass.exe",
      "grantedAccess": "0x1fffff"
    }
  }
}
```

**Triage:** Verify the source binary's signature, hash, and path. If malicious, isolate the host and treat every credential used on it as compromised.

### Rule 5: SSH authorized_keys change

**Logic:** Alert when an `authorized_keys` file is created or modified. Adding a key gives an attacker access that survives a password reset.

```xml
<group name="local,syscheck,">
  <rule id="100140" level="12">
    <if_sid>550,554</if_sid>
    <field name="file" type="pcre2">/\.ssh/authorized_keys$</field>
    <description>SSH persistence: authorized_keys changed at $(file)</description>
    <mitre><id>T1098.004</id></mitre>
  </rule>
</group>
```

**Planned simulation:** A test public key appended to the lab user's `authorized_keys` file.

**Sample trigger**

```json
{
  "syscheck": {
    "path": "/home/labuser/.ssh/authorized_keys",
    "event": "modified",
    "mode": "realtime",
    "changed_attributes": ["size", "mtime", "md5", "sha1", "sha256"],
    "uname_after": "labuser"
  }
}
```

**Triage:** Identify the added key, compare the change time with recent SSH sessions, and remove the key if there is no matching change record.

### Validation workflow

1. Back up `local_rules.xml` and add the new rule.
2. Test `auth.log` samples with `sudo /var/ossec/bin/wazuh-logtest`.
3. Restart the manager and check `/var/ossec/logs/ossec.log` for errors.
4. Run the simulation from a clean snapshot.
5. Confirm the rule ID, severity, and extracted fields in the dashboard.
6. Repeat normal activity to check for false positives.

---

## 5. Dashboards and Alert Screenshots

Screenshots will be added after validation. Each caption describes what the image will show.

<!-- TODO: Save each image under screenshots/ using these file names. Hide license keys, public IPs, and personal usernames. -->

**Figure 1: Agent status.** The Linux endpoint enrolled and active, confirming that telemetry reaches the manager.

![Wazuh agent status](screenshots/01-agent-status.png)

**Figure 2: Security events overview.** Alert volume over time by severity, with visible spikes during simulations.

![Security events overview](screenshots/02-security-overview.png)

**Figure 3: SSH brute force correlation.** Rule 100100 followed by rule 100101, showing escalation from failed attempts to a successful login from `10.10.10.50`.

![SSH brute force alerts](screenshots/03-ssh-brute-force.png)

**Figure 4: Password spraying.** Rule 100110 with a single source IP and multiple target accounts.

![Password spraying alert](screenshots/04-password-spraying.png)

**Figure 5: Encoded PowerShell details.** Expanded alert with the full command line, parent process, and user.

![Encoded PowerShell alert](screenshots/05-encoded-powershell.png)

**Figure 6: LSASS access.** Rule 100130 with the source process and granted access mask used for triage.

![LSASS access alert](screenshots/06-lsass-access.png)

**Figure 7: File integrity change.** Rule 100140 with the modified path and the before-and-after difference.

![authorized_keys change alert](screenshots/07-fim-authorized-keys.png)

**Figure 8: MITRE ATT&CK view.** Alerts mapped to tactics and techniques, summarizing lab coverage.

![MITRE ATT&CK dashboard](screenshots/08-mitre-attack.png)

---

## 6. Challenges, Tuning, and Lessons Learned

This section lists issues expected during deployment and the planned response to each. It will be updated with observed results.

<!-- TODO: Replace with the issues you actually encountered. -->

### Expected challenges and planned resolutions

| Challenge | Likely cause | Planned resolution |
|---|---|---|
| Sysmon events missing from Wazuh | The agent does not collect the Sysmon channel by default | Add the Sysmon `localfile` entry and restart the agent |
| No LSASS access events | The baseline Sysmon configuration may not include process access | Add a `ProcessAccess` filter limited to `lsass.exe` |
| Alerts out of sequence | VM clocks can drift after suspend and resume | Synchronize time on all VMs before testing |
| Slow dashboard | The indexer competes for host memory | Limit the indexer heap to 1 GB and run only the VMs needed |

### False positive tuning

| Rule | Expected source of noise | Tuning built into the design | Trade-off |
|---|---|---|---|
| 100100 | Users mistyping passwords | Requires five failures in 60 seconds from one IP | Slow brute force can fall below the threshold |
| 100110 | One user or service with an old password | Requires different usernames from the same source | Distributed spraying needs a separate detection |
| 100120 | Legitimate management scripts | Matches only encoded arguments of 20 or more characters | Very short payloads are not matched |
| 100130 | Microsoft Defender scanning | Suppresses the full Defender path, not just the file name | The path must be reviewed if Defender changes |
| 100140 | Planned key rotation | Keep the alert and verify against change records | Requires a manual check |

### Key design lessons

- **Telemetry comes first.** A correct rule is useless if the endpoint never records the event. Verify the log source before debugging the rule.
- **Correlation adds context.** Failed logins are routine; failed logins followed by a success from the same IP deserve immediate attention.
- **Exclusions should be narrow.** Excluding by file name alone lets an attacker evade detection by renaming a tool.
- **Every threshold is a trade-off.** Recording what a rule misses matters as much as recording what it catches.
- **Alerts need a next step.** Triage guidance makes a detection useful to the analyst who receives it.

### Future improvements

- Upgrade the host to 16 GB of RAM, then add the Windows endpoint and Kali Linux VM (phase 2).
- Add an Active Directory domain controller to detect Kerberoasting and lateral movement.
- Deploy Suricata for network-based detection.
- Store rules in version control with automated syntax checks.
- Integrate case management and automated enrichment.

---

## Disclaimer

All simulations are intended only for systems I own, inside an isolated network. This content is for education and defensive security. Never test systems without explicit authorization.

## Author

[codersakib1](https://github.com/codersakib1)
