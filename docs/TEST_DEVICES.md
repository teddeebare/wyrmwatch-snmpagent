# Test devices

The devices the poller is built and tested against. Hardware and software only; nothing that identifies
anyone's network.

## Synology DS1821+ (first target)

| | |
|---|---|
| Model | Synology DS1821+, 8 bays |
| CPU | AMD Ryzen V1500B, 4 cores, 2.2 GHz |
| Memory | 4 GB |
| Software | DSM 7.4.1-90080 Update 2 |
| Extra hardware | Synology E10G18-T1, a 10 GbE network card in PCIe slot 1 |
| SNMP | SNMPv3 only, `authPriv`: SHA authentication, AES-128 privacy. These are the only options DSM offers, apart from MD5 and DES. |

### How the fixture is made

```
python -m venv .venv
.venv\Scripts\pip install -r tools\requirements.txt
.venv\Scripts\python tools\snmp-capture.py fixtures\synology-ds1821plus\snmpwalk.txt
```

The script asks for the address, the SNMPv3 user and the two passwords (typed hidden), reads the standard
system, interface, storage and processor tables, the Synology MIB and the memory, load and disk parts of the
UCD MIB, and saves one line per value. It removes the device's name, location, contact, serial number, MAC
addresses, interface aliases, IP addresses and long hex identifiers before saving, and warns if anything
that looks like one is left.

`python tools\snmp-capture.py --selftest` checks the redaction rules without a device.

### What it exposes over SNMP

Captured in [`fixtures/synology-ds1821plus/snmpwalk.txt`](../fixtures/synology-ds1821plus/snmpwalk.txt), 3626 values.

| Area | OID | What is there |
|---|---|---|
| System | `1.3.6.1.4.1.6574.1` | Overall and fan status, system and CPU-side temperature, power status, model, DSM version, upgrade available |
| Disks | `1.3.6.1.4.1.6574.2` | Per disk: name, model, type, status, temperature, role |
| Volumes and RAID | `1.3.6.1.4.1.6574.3` | Per volume and storage pool: name, status, free and total size |
| Services | `1.3.6.1.4.1.6574.6` | The services and how many users each has |
| Per-disk SMART | `1.3.6.1.4.1.6574.5` | The largest table, 1560 values: the SMART attributes for each disk |
| Space and storage I/O | `1.3.6.1.4.1.6574.101` to `.108` | Per space and device read and write counters, load and NFS |
| Interfaces | `1.3.6.1.2.1.2.2`, `1.3.6.1.2.1.31.1.1` | Link state, speed and 32 and 64 bit counters for each interface, including `bond0` |
| Memory, load, CPU | `1.3.6.1.4.1.2021` | Memory, load average and CPU time, and disk I/O |
| Storage and devices | `1.3.6.1.2.1.25.2`, `1.3.6.1.2.1.25.3` | Volumes, memory and swap as the host sees them, and the processors |

The UCD disk table (`2021.9`) returned nothing, so disk space comes from `hrStorage` and the Synology volume table.
