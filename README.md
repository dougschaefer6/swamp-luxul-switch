# @dougschaefer/luxul-switch

Monitor a **Luxul AMS-series** managed switch (e.g. **AMS-1208P**) from swamp.
All reads are over **SNMP** (v2c), and the model changes nothing on the switch:
it has no web-UI automation and no configuration methods. Built for AV-over-IP
racks where a Luxul carries Crestron NVX endpoints and you need PoE-budget and
link-health visibility.

> Read-only SNMP monitoring (`facts`, `ports`, `poe`), verified against a live
> AMS-1208P over SNMP v2c. PoE is reported as the chassis main-budget total and
> consumption (the reliable metric on this hardware — per-port draw isn't
> exposed consistently), plus each port's admin, detection and class state.
> Configuration that SNMP can't write (IGMP snooping/querier, multicast ACL) is
> out of scope for this read model.

## Install

```bash
swamp extension pull @dougschaefer/luxul-switch
```

## Prerequisites on the switch

1. Give the switch a management IP on a subnet swamp can reach (Luxul ships on a
   `192.168.0.x` default).
2. Enable **SNMP v2c** and set a read community string.

## Setup

Store the community in a vault (never inline):

```bash
swamp vault put <vault> <switch>-snmp
```

Create an instance:

```bash
swamp model create @dougschaefer/luxul-switch luxul-rack \
  --global-arg host=192.0.2.10 \
  --global-arg 'snmpCommunity=${{ vault.get(<vault>, <switch>-snmp) }}'
```

## Methods

| Method  | Status | Description                                                                               |
| ------- | ------ | ----------------------------------------------------------------------------------------- |
| `facts` | ready  | Device identity + uptime (SNMPv2-MIB system group). Reachability check.                   |
| `ports` | ready  | Per-port description (ifAlias), link/speed/error and 64-bit octet counters (IF-MIB).      |
| `poe`   | ready  | PoE main-budget power + consumption, per-port admin/detection/class (POWER-ETHERNET-MIB). |

`ports` includes each port's description (IF-MIB `ifAlias`, the Port Description
set in the web UI), which in an AV rack is usually the endpoint name. Luxul
added Port Description over SNMP in firmware 4.2.3; on older firmware, or when a
port has no description, `alias` is `null`.

`inOctets`/`outOctets` come from the 64-bit `ifHCInOctets`/`ifHCOutOctets`
counters. net-snmp hands Counter64 values over as raw big-endian bytes; the
model converts them numerically (a value beyond 2^53 would lose precision as a
JSON number, which at these rates takes years of traffic).

`poe` reports, per port, `adminEnabled` (`pethPsePortAdminEnable`),
`detectionStatus` (`pethPsePortDetectionStatus`: `deliveringPower` means a
powered device is drawing power; also `searching`, `disabled`, `fault`, `test`,
`otherFault`) and `powerClass` (`pethPsePortPowerClassifications`, `class0` to
`class4`). If the agent does not expose a column, that field is `null`. The
detection and class columns have not yet been confirmed on a live AMS-1208P.

## Run

Each method writes one data item named `<spec>-<host>` (for host `192.0.2.10`:
`facts-192-0-2-10`, `ports-192-0-2-10`, `poe-192-0-2-10`). Earlier builds named
all three after the bare host, so they overwrote one another's versions.

```bash
swamp model method run luxul-rack facts --json
swamp model method run luxul-rack ports --json
swamp model method run luxul-rack poe --json
swamp data query 'model("luxul-rack") && specName == "poe"' --select content
```

## License

MIT — see [LICENSE.txt](LICENSE.txt).
