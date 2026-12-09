# Four failed network logons followed by a success

**Disposition:** Suspicious sign-in sequence in a simulated incident. The account owner's authorization and the activity after sign-in are unknown.

On December 1, 2026, the synthetic Security log on `FS-01.lab.example` records four failed network logons for `LAB\casey` from `192.0.2.48` within 15 seconds. Eight seconds after the fourth failure, the same host records a successful network logon for that account from the same address. That session is the first place to investigate. [Case records](cases/events.jsonl) · [Case labels](cases/labels.json)

## Evidence timeline

All times are UTC on December 1. The incident uses records 4101–4105. The remaining fixtures are separate test scenarios.

| Time | Record | Windows event | Interpretation |
| --- | ---: | --- | --- |
| 09:14:00 | 4101 | 4625, type 3 | First failed network logon. Substatus `0xc000006a` indicates an incorrect password. |
| 09:14:05 | 4102 | 4625, type 3 | Second failure for the same account, source and destination. |
| 09:14:10 | 4103 | 4625, type 3 | Third failure, still below the four-event threshold. |
| 09:14:15 | 4104 | 4625, type 3 | Fourth failure. The replay produces correlation rule `100412`. |
| 09:14:23 | 4105 | 4624, type 3 | A network session opens with target logon ID `0x2b73`. |

The fourth failure triggers the detection. The success adds context during triage. A corrected saved password and unauthorized credential use both fit the sequence. A shared source address can also represent more than one device. The supplied events establish neither who typed the password nor which resource the session accessed. [Microsoft event 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) · [Microsoft event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)

## Response recommendations

1. Preserve the Security log from FS-01 and the corresponding Wazuh alerts. Record the host, UTC time range, record IDs and export hashes. Check the surrounding 15 minutes for other accounts or destinations associated with the source.
2. Resolve `192.0.2.48` against the lab's asset and address-assignment records at 09:14 UTC. Ask the account owner about a password change, mapped drive or scheduled job at that time.
3. On FS-01, pivot from `0x2b73` into share access (5140/5145) and session termination (4634), where audited. A logon ID is local to its host. Preserve the host context when joining records.
4. If the owner denies the activity or the session accesses an unexpected resource, contain the identified client, terminate the affected session and rotate the account credential. If an approved process used an old password, correct the stored credential and verify that the failures stop.

No containment actions were taken in this fixture-based exercise. Its evidence ends at session creation.
