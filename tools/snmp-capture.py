#!/usr/bin/env python3
"""Walk a device over SNMPv3 and save the result as a redacted test fixture.

    python tools/snmp-capture.py fixtures/synology-ds1821plus/snmpwalk.txt

It asks for the device's address and the SNMPv3 user, then for the two passwords
(typed hidden). Nothing is taken from the command line, so nothing lands in a shell
history. The same can be set with WYRMWATCH_SNMP_HOST, _USER, _AUTH_PASS and
_PRIV_PASS for a scripted run.

It only reads (GETBULK). Security level is authPriv: SHA authentication and AES-128
privacy, which is what a Synology offers. The subtrees walked are the standard system,
interface, storage and processor tables, Synology's own MIB, and the memory, load and
disk parts of the UCD MIB. Processes, installed software, routing and address tables
are not walked.

What is left out of the saved file: the device's name, location and contact, serial
numbers, MAC addresses, interface aliases, IP addresses and long hex identifiers.
Look through the result before sharing it anyway.

    python tools/snmp-capture.py --selftest       checks the redaction, needs no device
"""

import asyncio
import getpass
import os
import re
import sys

# Subtrees to walk, and why. Numeric on purpose: no MIB files are needed.
SUBTREES = [
    ("1.3.6.1.2.1.1", "system"),
    ("1.3.6.1.2.1.2.2", "ifTable"),
    ("1.3.6.1.2.1.31.1.1", "ifXTable"),
    ("1.3.6.1.2.1.25.2", "hrStorage"),
    ("1.3.6.1.2.1.25.3", "hrDevice"),
    ("1.3.6.1.4.1.6574", "Synology"),
    ("1.3.6.1.4.1.2021.4", "UCD memory"),
    ("1.3.6.1.4.1.2021.9", "UCD disk"),
    ("1.3.6.1.4.1.2021.10", "UCD load"),
    ("1.3.6.1.4.1.2021.11", "UCD cpu"),
    ("1.3.6.1.4.1.2021.13.15", "UCD disk io"),
]

# Values removed whatever they hold, by OID prefix (a prefix ends where a dot or the end is).
REDACT_OIDS = {
    "1.3.6.1.2.1.1.4": "sysContact",
    "1.3.6.1.2.1.1.5": "sysName",
    "1.3.6.1.2.1.1.6": "sysLocation",
    "1.3.6.1.2.1.2.2.1.6": "ifPhysAddress",
    "1.3.6.1.2.1.31.1.1.1.18": "ifAlias",
    "1.3.6.1.4.1.6574.1.5.2": "serialNumber",
}

MAX_VARBINDS = 60000

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
HEX16 = re.compile(r"\b[0-9A-Fa-f]{16,}\b")
# A dotted run that is a version number (a kernel or firmware), not an address.
VERSIONISH = re.compile(r"(?i)(version|firmware|kernel|release|dsm|\bv\d)")


def under(oid: str, prefix: str) -> bool:
    return oid == prefix or oid.startswith(prefix + ".")


def redact(oid: str, text: str, hostname: str | None, typ: str = "") -> str:
    """One value, made safe to publish. typ is the SNMP type name."""
    for prefix in REDACT_OIDS:
        if under(oid, prefix):
            return "REDACTED"
    text = text.replace("\r", " ").replace("\n", " ")
    if hostname:
        text = re.sub(re.escape(hostname), "host", text, flags=re.IGNORECASE)
    text = MAC.sub("00:00:5e:00:53:00", text)
    text = HEX16.sub("0000000000000000", text)
    # An object identifier (1.3.6.1.2.1.25.2.1.2) has the shape of an address but is not one.
    if not VERSIONISH.search(text) and not typ.startswith("ObjectIdent"):
        text = IPV4.sub("192.0.2.1", text)
    return text


def selftest() -> int:
    host = "the-box"
    cases = [
        ("1.3.6.1.2.1.1.5.0", "the-box", "REDACTED"),
        ("1.3.6.1.2.1.1.6.0", "a room", "REDACTED"),
        ("1.3.6.1.2.1.1.1.0", "Linux the-box 4.4.302+ #1 SMP", "Linux host 4.4.302+ #1 SMP"),
        ("1.3.6.1.4.1.6574.1.5.2.0", "ABC1234567", "REDACTED"),
        ("1.3.6.1.4.1.6574.1.5.1.0", "DS1821+", "DS1821+"),
        ("1.3.6.1.2.1.2.2.1.6.2", "0x001132aabbcc", "REDACTED"),
        ("1.3.6.1.2.1.31.1.1.1.18.2", "uplink to switch", "REDACTED"),
        ("1.3.6.1.2.1.31.1.1.1.1.2", "eth0", "eth0"),
        ("1.3.6.1.2.1.2.2.1.2.2", "00:11:32:aa:bb:cc is eth0", "00:00:5e:00:53:00 is eth0"),
        ("1.3.6.1.2.1.25.3.2.1.3.1", "Network 192.168.1.10", "Network 192.0.2.1"),
        ("1.3.6.1.2.1.25.3.2.1.3.2", "Firmware version 7.19.2.0", "Firmware version 7.19.2.0"),
        ("1.3.6.1.4.1.6574.2.1.1.2.0", "5000c500abcdef12", "0000000000000000"),
        ("1.3.6.1.2.1.1.50.0", "multi\nline", "multi line"),
        ("1.3.6.1.2.1.1.55.0", "kept", "kept"),
        ("1.3.6.1.2.1.25.2.3.1.2.1", "1.3.6.1.2.1.25.2.1.2", "1.3.6.1.2.1.25.2.1.2", "ObjectIdentifier"),
        ("1.3.6.1.2.1.1.9.1.2.5", "SNMPv2-SMI::snmpModules.16.2.2.1", "SNMPv2-SMI::snmpModules.16.2.2.1", "ObjectIdentity"),
        ("1.3.6.1.2.1.4.20.1.1.1", "192.168.1.10", "192.0.2.1", "IpAddress"),
        ("1.3.6.1.2.1.1.4", "x", "REDACTED"),
    ]
    bad = 0
    for oid, value, want, *typ in cases:
        got = redact(oid, value, host, typ[0] if typ else "")
        if got != want:
            bad += 1
            print(f"FAIL {oid}: {value!r} gave {got!r}, wanted {want!r}")
    print("redaction self-test:", "all passed" if not bad else f"{bad} failed")
    return 1 if bad else 0


def ask(name: str, prompt: str, secret: bool = False) -> str:
    value = os.environ.get(name)
    if value:
        return value
    return getpass.getpass(prompt) if secret else input(prompt).strip()


async def walk(host: str, port: int, user: str, auth: str, priv: str) -> list[tuple[str, str, str]]:
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData,
        ObjectIdentity,
        ObjectType,
        SnmpEngine,
        UdpTransportTarget,
        UsmUserData,
        bulk_walk_cmd,
        usmAesCfb128Protocol,
        usmHMACSHAAuthProtocol,
    )

    engine = SnmpEngine()
    identity = UsmUserData(
        user,
        authKey=auth,
        privKey=priv,
        authProtocol=usmHMACSHAAuthProtocol,
        privProtocol=usmAesCfb128Protocol,
    )
    target = await UdpTransportTarget.create((host, port), timeout=6, retries=2)
    rows: list[tuple[str, str, str]] = []
    try:
        for root, label in SUBTREES:
            before = len(rows)
            async for err_ind, err_stat, err_idx, var_binds in bulk_walk_cmd(
                engine,
                identity,
                target,
                ContextData(),
                0,
                20,
                ObjectType(ObjectIdentity(root)),
                lexicographicMode=False,
            ):
                if err_ind:
                    raise RuntimeError(str(err_ind))
                if err_stat:
                    raise RuntimeError(f"{err_stat.prettyPrint()} at {err_idx}")
                for var_bind in var_binds:
                    name, value = var_bind
                    rows.append((str(name), type(value).__name__, value.prettyPrint()))
                if len(rows) > MAX_VARBINDS:
                    raise RuntimeError("more than %d values, stopping" % MAX_VARBINDS)
            print(f"  {label:<12} {len(rows) - before:>5} values")
    finally:
        engine.close_dispatcher()
    return rows


def main() -> int:
    if "--selftest" in sys.argv:
        return selftest()
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    out_path = sys.argv[1]

    try:
        import pysnmp.hlapi.v3arch.asyncio  # noqa: F401  (loads everything AES needs)
        import pysnmp.proto.secmod.rfc3826.priv.aes as aes

        if aes.PysnmpCryptoError:
            raise ImportError("the 'cryptography' package is missing")
    except ImportError as err:
        print(f"Needs pysnmp and cryptography: {err}. Run: pip install -r tools/requirements.txt")
        return 2

    host = ask("WYRMWATCH_SNMP_HOST", "Device address: ")
    user = ask("WYRMWATCH_SNMP_USER", "SNMPv3 user name: ")
    auth = ask("WYRMWATCH_SNMP_AUTH_PASS", "Authentication (SHA) password: ", secret=True)
    priv = ask("WYRMWATCH_SNMP_PRIV_PASS", "Privacy (AES) password: ", secret=True)
    if not (host and user and auth and priv):
        print("Address, user and both passwords are needed.")
        return 2
    if len(auth) < 8 or len(priv) < 8:
        print("SNMPv3 passwords must be at least 8 characters.")
        return 2

    print(f"Reading {host} over SNMPv3 (authPriv, SHA and AES). This only reads.")
    try:
        rows = asyncio.run(walk(host, 161, user, auth, priv))
    except Exception as err:  # pysnmp reports most failures as strings
        text = str(err)
        print(f"\nFailed: {text}")
        hints = {
            "No SNMP response": "no reply. Is SNMP on, is the address right, and does the firewall allow UDP 161 from this machine?",
            "wrongDigest": "the authentication password is wrong.",
            "unknownUserName": "the user name does not exist on the device.",
            "decryptionError": "the privacy password is wrong.",
            "unsupportedSecurityLevel": "the device wants a different security level.",
        }
        for key, hint in hints.items():
            if key.lower() in text.lower():
                print("Probably:", hint)
        return 1
    if not rows:
        print("The device answered but returned nothing.")
        return 1

    hostname = next((v for o, _, v in rows if o == "1.3.6.1.2.1.1.5.0" and v), None)
    lines = [
        f"{oid} = {typ}: {redact(oid, value, hostname, typ)}"
        for oid, typ, value in sorted(rows, key=lambda r: tuple(int(p) for p in r[0].split(".")))
    ]
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")

    leaks = [
        l
        for l in lines
        if (hostname and hostname.lower() in l.lower())
        or MAC.search(l.split(" = ", 1)[1])
        or HEX16.search(l.split(" = ", 1)[1])
        or (
            IPV4.search(l.split(" = ", 1)[1])
            and "192.0.2.1" not in l
            and ": " in l
            and not l.split(" = ", 1)[1].startswith("ObjectIdent")
        )
    ]
    print(f"\nSaved {len(lines)} values to {out_path}")
    if leaks:
        print(f"{len(leaks)} lines still look like they hold an address or a name. Check:")
        for l in leaks[:10]:
            print("  ", l[:150])
    else:
        print("No names, addresses or long identifiers found in it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
