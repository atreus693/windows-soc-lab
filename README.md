# Windows SOC lab

Four failed network logons reached a Windows file server in 15 seconds. Eight seconds later, the same account signed in successfully. This lab uses Wazuh to detect the burst and documents how an analyst could investigate the resulting session. [Read the investigation](investigation.md)

## Detection

The lab also includes an Isolation Forest detector for successful sign-ins and subsequent account activity. It compares each account with its own history and reports unusual login times, countries, privileged sessions and file reads. [UEBA detector and benchmark](ueba/README.md)

Rule `100411` selects Windows Security event 4625 with logon type 3, a source address and a destination computer. Rule `100412` raises a level-10 alert on the fourth qualifying failure from the same address to the same computer within 30 seconds of manager processing time. The account can vary across failures. Event 4624 supplies context for the investigation. [Wazuh rule](rules/windows_signin.xml)

## Reproduce the validation

All eight labeled cases matched their expected rule sequences on Wazuh 4.14.11. The incident fired on record 4104. The seven controls cover a short burst, a different source, a different destination, interactive logon, an unavailable source address, success alone and an expired window. [Per-event results](evidence/validation.json)

Use an isolated Linux Wazuh manager with Python 3. The reference environment uses the Wazuh 4.14.11 manager package on Ubuntu under WSL. This exercise works at the manager CLI and requires no dashboard or indexer. [Manager installation](https://documentation.wazuh.com/current/installation-guide/wazuh-server/step-by-step.html)

From the repository root on the manager, run:

```sh
sudo install -o root -g wazuh -m 0640 rules/windows_signin.xml /var/ossec/etc/rules/windows_signin.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo python3 scripts/validate.py
```

The runner opens a new Wazuh logtest session for each labeled sequence, compares every observed rule ID with its label, and exits with a nonzero status on a mismatch. The expiry case waits 33 real seconds before sending the last record. The other cases run at replay speed. Fixture timestamps provide the investigation timeline. [Labels](cases/labels.json) · [Recorded results](evidence/validation.json) · [Wazuh logtest](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html)

## Collect from a Windows lab VM

1. On a dedicated VM, enable success and failure auditing for **Advanced Audit Policy Configuration → Logon/Logoff → Audit Logon**. Enroll its Wazuh agent with the lab manager. [Windows agent installation](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html)
2. Check the agent's existing Security channel subscription in `C:\Program Files (x86)\ossec-agent\ossec.conf`. It must include events 4624 and 4625. For a dedicated sign-in-only lab, use the supplied block inside `<ossec_config>` in place of the existing Security subscription, then run `Restart-Service WazuhSvc` in an elevated PowerShell window. [Security channel configuration](agent/security-channel.xml)
3. Confirm the agent appears as active in `sudo /var/ossec/bin/agent_control -lc`. Compare the destination computer, source IP, event ID and record ID in a collected manager alert with the matching Security record in Event Viewer. Search `/var/ossec/logs/alerts/alerts.json` for rule `100412` when investigating a burst.

The included evidence comes from synthetic JSON fixtures processed by Wazuh. Live Windows collection uses the built-in EventChannel rules. The replay uses a separate parent selected by the fixture marker `socReplay`. Both feed the same filter and correlation rule. Endpoint enrollment and collection are a separate verification step.
