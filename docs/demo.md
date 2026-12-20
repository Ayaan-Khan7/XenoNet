# XenoNet demo walkthrough (simulation mode)

Shows the whole pipeline on one PC without a lab. Everything here uses **simulated traffic** and is labelled so on every page.
Allow about 30 minutes; most of it is waiting for the baseline.

## 1. Start

```powershell
cd C:\Users\User\xenonet
# in .env: XENONET_AGENT_MODE=simulation and XENONET_SIM_ANOMALIES=false
powershell -ExecutionPolicy Bypass -File scripts\dev-start.ps1
```

Open http://localhost:5173 and create the admin account. Under **Settings → Users**, add an analyst and a viewer to
show the roles.

**Show:** the Overview (service health, simulation badge), **Live Monitoring** (throughput and flows), the
**Network Map** and the **Device Inventory**. Run a ping or DNS check in **Network Diagnostics**.

## 2. Learn what normal looks like

Wait until **Threat Detection** reports ≥ 100 complete host windows (about 15 minutes with 7 simulated hosts). Then
click **Train baseline** (admin, source *simulation*). The Isolation Forest is trained on your own data. The Random
Forest card stays "not trained" until you add the CIC-IDS2017 dataset (see the main README).

## 3. Add a rule

**Automation → New rule**: *when an incident opens*, minimum severity *high*, data source *simulation*:
1. add a note;
2. set to investigating;
3. request a 30-minute block.

## 4. Attack (simulated)

Set `XENONET_SIM_ANOMALIES=true` and restart the agent window. Within a few minutes the simulator injects a port
scan from `10.200.0.66` against `10.200.0.10`.

**Show:**
- **Threat Detection**: two anomalies, the scanner and the victim, with the signals that were out of range.
- **Incident Management**: *one* incident, not hundreds of alerts. It is already set to investigating and holds the
  rule's note.
- On the incident: *Why this severity*, *Hosts involved* (the victim found from the flows), and the timeline.

## 5. Investigate

On the incident, click **Investigate**. Show:
- findings with evidence ids (click one to open the evidence);
- the hypothesis and what would argue against it;
- next steps;
- the **grounding check** and the *mock writer* label.

Ask: "Could this be a false positive?" and "Did the ping work?". The second one honestly answers that no test was run.

## 6. Contain

**Automation**: the rule's block request is waiting. As admin, **Approve…** (the dialog says it's simulated: nothing
is sent to the agent). Show the countdown, then **Lift now…** with a reason. Every step is in the incident timeline.

As the viewer, show that these buttons don't exist. As the analyst, show that approving isn't possible.

## 7. Report

**Reports**: the 7-day summary (it says it includes simulated data; switch *Data* to *Live only* to see the
difference). Download the Markdown. From the incident, open **Report → Print / Save as PDF**.

Finish by resolving the incident with a decision note. The report's *Decision* section and the median time to
close update.

## With the lab (later)

With the VirtualBox VM (`docs/lab.md`) and an elevated agent (`dev-start.ps1 -AdminAgent`), the same flow works on
**live** traffic. The scenarios produce real scans and brute-force attempts against the VM, proposed checks can run,
and an approved block really adds a Windows Firewall rule. It is removed automatically.
