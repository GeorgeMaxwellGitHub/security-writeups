# Incident Response Playbook: Confirmed Server Compromise

**Category:** Incident Response
**Scope:** Response/containment phase only

## Scenario

A SIEM alert flags a possible compromise on one of the organization's
servers. Log evidence confirms an attacker successfully gained access.
Task: outline a short action plan for responding to the incident.

## Scope Note

How this plays out in practice depends heavily on the organization's
specific infrastructure — network segmentation model, identity provider,
EDR/AV coverage, and so on. In line with the scope of the task, the steps
below focus specifically on the **response phase**: containing the incident
and cutting off the attacker's access. They intentionally exclude adjacent
IR phases such as information enrichment/threat intel correlation and
post-incident lessons-learned, which would follow once the immediate
situation is contained.

## Response Plan

1. **Notify stakeholders.** Inform the business owner and technical owner
   of the affected server that an incident has occurred, before taking
   further action.

2. **Isolate the compromised host.** Cut it off at the network level —
   either by disabling the network interface or moving it into a dedicated
   quarantine VLAN — to stop further attacker activity without necessarily
   powering the host down (preserving state for later analysis).

3. **Analyze running processes on the affected host** for signs of a
   reverse or bind shell. Look specifically for atypical processes —
   running from temporary or unusual locations (`/tmp`, hidden
   directories, or unexpectedly from a user's home instead of a service
   path), running as `root` when that's not expected for that binary, or
   simply not matching any known/baseline process for that host. For any
   suspicious process, check its active network connections (e.g. an
   established connection to an unfamiliar external IP, which may be a C2
   server) — this is often what confirms the process is malicious rather
   than just unusual, and it's also the fastest way to surface the source
   IP and account needed for the next two steps.

4. **Block the source IP**, if the connection origin is known, at the
   firewall level.

5. **Disable the compromised account**, if the access path involved a
   specific (especially domain-managed) account — including any
   administrative account used, since privileged accounts are the highest
   priority to cut off.

6. **Audit domain and local accounts** for signs of attacker persistence
   (new accounts, privilege escalation, added group memberships, etc.).

7. **Block the malicious file**, if one was identified as the access
   vector, by hash and any available metadata, to prevent reintroduction
   across the environment.

8. **Run an antivirus/EDR scan** on the compromised host.

9. **Isolate and scan adjacent servers** that could plausibly have been
   reached from the compromised host, to catch lateral movement early
   rather than treating the incident as single-host.

10. **Patch the vulnerable component(s)** that enabled the initial access,
    to reduce the risk of persistence or re-exploitation via the same
    method.

11. **Feed findings back into detection.** Build correlation rules in the
    EDR/SIEM based on the observed attack pattern, and use the incident to
    inform a threat model for similar future attacks.

## Rationale Behind the Ordering

The sequence is deliberately front-loaded toward **stopping the bleeding**
before investigating further:

- Stakeholder notification comes first because containment actions (like
  isolating a production server) have business impact that owners need to
  be aware of as it happens, not after the fact.
- Containment (isolation) happens immediately after notification, before
  any deep investigation — every minute the attacker retains access
  increases the chance of further lateral movement or data exfiltration.
- Process and connection analysis comes right after isolation rather than
  later in the plan, because it's the fastest path to the two pieces of
  information the next steps depend on (source IP, compromised account) —
  doing it early avoids blocking blind or, worse, skipping those steps
  entirely for lack of information.
- Persistence auditing and adjacent-host isolation come next, because a
  single-host view of "contained" is a false sense of security if the
  attacker already pivoted or planted a foothold elsewhere.
- Patching and detection-rule creation come last in this list, since they
  address *recurrence* rather than the active incident — necessary, but not
  what stops the attacker in the next five minutes.