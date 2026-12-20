# wyrmwatch-snmpagent

The poller for the [Wyrmwatch](https://github.com/teddeebare/monitoringDashboard) homelab dashboard. It reads
devices that **cannot run an agent**, such as a NAS, a UPS network card, a switch or an access point, over SNMP,
and sends what it reads to the dashboard in the same format an agent uses.

> **Status: pre-alpha.** Nothing is polled yet. The reasons for the design are in
> [docs/AGENT_PLAN.md](https://github.com/teddeebare/monitoringDashboard/blob/dev/docs/AGENT_PLAN.md) in the
> dashboard repository.

## Why a separate program

[wyrmwatch-agent](https://github.com/teddeebare/wyrmwatch-agent) reads one machine, as root where the hardware
demands it, and nothing else. This program reads *other* devices, needs no privilege, and holds the credentials
for them. Each does one job and is small enough to lock down tightly. The dashboard only stores and organises
what they send, and the pages only read it.

## How it will work

1. You add a device in the dashboard's Settings: its address and SNMP credentials.
2. The poller walks it and reports what it found, as a catalogue of sensors.
3. You choose in the dashboard which sensors to keep and how often to read them. Until you do, nothing is stored.
4. The poller reads those sensors on schedule and sends them, buffering on disk if the dashboard is away.

Credentials for a device go only to the poller that polls it, and never to an agent. SNMP version 3 is preferred
over version 2c, whose community string crosses the network in the clear.

One poller can run beside the dashboard. Another can run on any machine inside a network the dashboard cannot
reach, such as a management VLAN, which is how such a network is covered.

## First target

A Synology NAS, through the Synology MIB: system and disk temperatures, fans, power, volumes and RAID, disk
health and UPS. SNMP has to be switched on in DSM (Control Panel, Terminal & SNMP).

## Running it locked down

[`deploy/wyrmwatch-snmpagent.service`](deploy/wyrmwatch-snmpagent.service) is a draft systemd unit: a throwaway
unprivileged user, a read-only filesystem, no capabilities, only IP networking, and a restart once a day so a
fault clears itself. It has not been tried yet.

## Building

```
cargo build --release
cargo test
```

## Licence

Apache-2.0. See [LICENSE](LICENSE).
