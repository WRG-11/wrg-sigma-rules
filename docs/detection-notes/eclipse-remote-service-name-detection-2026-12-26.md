# Detecting how Eclipse spreads through a remote service

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_eclipse_remote_service_creation_t1569_002](../../resources/examples/execution/observed_eclipse_remote_service_creation_t1569_002.yml) | `4f0f1c5e-0a83-5b0e-9a55-3f6f7b1d2c41` | high | T1569.002 |
<!-- /NOTE-RULES -->

The Eclipse Windows locker has code to copy itself to other hosts in three ways: group policy, a remote service and WMI. This rule covers only the remote service.

## The detection signal

The locker runs `sc.exe \\<host> create ECLIPSE????` with the payload under `C:\ProgramData` as the service binary, then starts and deletes the service. The four characters are random upper-case letters. The rule requires `sc.exe` and exactly that name shape.

## Known limitation

The published build does not spread. All three options are switched off, and a defect in how it looks for PowerShell stops the service and WMI paths even when they are on. The rule helps only against a build with both changed.

No captured event backs the command line. Ransom-ISAC read it in the sample's code, and the rule's sample events are written from that. A build that uses another service name is missed.

## What the rule does not cover

The same analysis names the mutex `Global\eclipse` and a group policy object called `System Update Policy`. Process-creation events show neither.

Source: [Ransom-ISAC -- Eclipse ransomware](https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/).
