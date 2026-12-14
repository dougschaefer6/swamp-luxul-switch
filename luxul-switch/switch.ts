import { z } from "npm:zod@4.3.6";
import { SnmpClient, type SnmpValue } from "./_snmp.ts";

// ============================================================================
// Global arguments (vault-resolved credentials)
// ============================================================================

const GlobalArgsSchema = z.object({
  host: z
    .string()
    .describe("Switch management IP/hostname, reachable on the LAN"),
  snmpCommunity: z
    .string()
    .meta({ sensitive: true })
    .describe(
      "SNMP v2c community string. Use: ${{ vault.get(<vault>, <switch>-snmp) }}",
    ),
  snmpVersion: z
    .enum(["1", "2c"])
    .default("2c")
    .describe("SNMP version (Luxul AMS supports v2c)"),
});

// ============================================================================
// OIDs
// ============================================================================

/** SNMPv2-MIB system group — RFC 3418, present on every SNMP agent. */
const SYS = {
  descr: "1.3.6.1.2.1.1.1.0",
  objectId: "1.3.6.1.2.1.1.2.0",
  upTime: "1.3.6.1.2.1.1.3.0",
  contact: "1.3.6.1.2.1.1.4.0",
  name: "1.3.6.1.2.1.1.5.0",
  location: "1.3.6.1.2.1.1.6.0",
} as const;

/** IF-MIB columns (walked as subtrees, indexed by ifIndex). */
const IF = {
  descr: "1.3.6.1.2.1.2.2.1.2",
  operStatus: "1.3.6.1.2.1.2.2.1.8",
  inErrors: "1.3.6.1.2.1.2.2.1.14",
  outErrors: "1.3.6.1.2.1.2.2.1.20",
  highSpeed: "1.3.6.1.2.1.31.1.1.1.15",
  hcInOctets: "1.3.6.1.2.1.31.1.1.1.6",
  hcOutOctets: "1.3.6.1.2.1.31.1.1.1.10",
  /** ifAlias — the administrator-set port description (Luxul firmware 4.2.3+). */
  alias: "1.3.6.1.2.1.31.1.1.1.18",
} as const;

/** POWER-ETHERNET-MIB: per-port pethPsePortTable columns and the main PSE scalars. */
const PETH = {
  portAdmin: "1.3.6.1.2.1.105.1.1.1.3",
  /** pethPsePortDetectionStatus (RFC 3621). */
  portDetection: "1.3.6.1.2.1.105.1.1.1.6",
  /** pethPsePortPowerClassifications (RFC 3621). */
  portClass: "1.3.6.1.2.1.105.1.1.1.10",
  mainPower: "1.3.6.1.2.1.105.1.3.1.1.2.1",
  mainOperStatus: "1.3.6.1.2.1.105.1.3.1.1.3.1",
  mainConsumption: "1.3.6.1.2.1.105.1.3.1.1.4.1",
} as const;

// ============================================================================
// Schemas
// ============================================================================

const FactsSchema = z.object({
  host: z.string(),
  sysDescr: z.string().nullable(),
  sysObjectId: z.string().nullable(),
  sysName: z.string().nullable(),
  sysLocation: z.string().nullable(),
  sysContact: z.string().nullable(),
  uptimeTicks: z.number().nullable().describe("sysUpTime in 1/100s ticks"),
  collectedAt: z.string(),
});

const PortsSchema = z.object({
  host: z.string(),
  ports: z.array(z.object({
    ifIndex: z.number(),
    name: z.string(),
    alias: z.string().nullable().describe(
      "Port description (IF-MIB ifAlias); null when unset or not exposed by the firmware",
    ),
    operStatus: z.string().describe("up | down | unknown"),
    speedMbps: z.number().nullable(),
    inErrors: z.number().nullable(),
    outErrors: z.number().nullable(),
    inOctets: z.number().nullable(),
    outOctets: z.number().nullable(),
  })),
  collectedAt: z.string(),
});

const PoeSchema = z.object({
  host: z.string(),
  mainBudgetWatts: z.number().nullable(),
  mainConsumptionRaw: z.number().nullable().describe(
    "pethMainPseConsumptionPower as reported (often deciwatts on this platform — divide by 10 for watts)",
  ),
  mainOperStatus: z.string().describe("on | off | unknown"),
  ports: z.array(z.object({
    port: z.number(),
    adminEnabled: z.boolean().describe("pethPsePortAdminEnable"),
    detectionStatus: z.enum([
      "disabled",
      "searching",
      "deliveringPower",
      "fault",
      "test",
      "otherFault",
      "unknown",
    ]).nullable().describe(
      "pethPsePortDetectionStatus; deliveringPower means a powered device is drawing power. null when the agent does not expose the column",
    ),
    powerClass: z.enum(["class0", "class1", "class2", "class3", "class4"])
      .nullable().describe(
        "pethPsePortPowerClassifications of the attached device; null when nothing is classified or the agent does not expose the column",
      ),
  })),
  collectedAt: z.string(),
});

// ============================================================================
// Helpers (no I/O)
// ============================================================================

/** Minimal shape of the swamp method execution context used here. */
interface MethodContext {
  globalArgs: z.infer<typeof GlobalArgsSchema>;
  logger?: { info: (msg: string, args?: Record<string, unknown>) => void };
  writeResource: (
    spec: string,
    name: string,
    data: unknown,
  ) => Promise<unknown>;
}

const asString = (
  v: SnmpValue,
): string | null => (v === null ? null : String(v));
/**
 * Coerce a decoded SNMP value to a number. A numeric string (including "0",
 * and a large Counter64 decimal string) converts; null, blank or non-numeric
 * text becomes null.
 *
 * @param v The decoded value.
 * @returns The number, or null.
 */
export const asNumber = (v: SnmpValue): number | null => {
  if (v === null) return null;
  if (typeof v === "number") return Number.isFinite(v) ? v : null;
  const t = v.trim();
  if (t === "") return null;
  const n = Number(t);
  return Number.isFinite(n) ? n : null;
};

/**
 * The one naming helper for this model's data: `<spec>-<host>` with the host
 * slugified, so facts, ports and poe for one switch never share a name and
 * each switch keeps its own version history per spec.
 *
 * @param spec Resource spec name (facts, ports, poe).
 * @param host Switch host from globalArguments.
 * @returns The data instance name.
 */
export function dataName(
  spec: "facts" | "ports" | "poe",
  host: string,
): string {
  return `${spec}-${host.toLowerCase().replace(/[^a-z0-9-]/g, "-")}`;
}

/** Index (arcs after `base.`) of a walked OID, e.g. base+"."+"1000003" → "1000003". */
function indexAfter(oid: string, base: string): string {
  return oid.startsWith(base + ".") ? oid.slice(base.length + 1) : oid;
}

/** Walk a column into an index→value map. */
async function walkMap(
  client: SnmpClient,
  base: string,
): Promise<Map<string, SnmpValue>> {
  const out = new Map<string, SnmpValue>();
  for (const row of await client.walk(base)) {
    out.set(indexAfter(row.oid, base), row.value);
  }
  return out;
}

const OPER = (v: SnmpValue): string =>
  v === 1 ? "up" : v === 2 ? "down" : "unknown";

/** Walked IF-MIB columns, each an ifIndex → value map. */
export interface PortColumns {
  descr: Map<string, SnmpValue>;
  oper: Map<string, SnmpValue>;
  speed: Map<string, SnmpValue>;
  inErr: Map<string, SnmpValue>;
  outErr: Map<string, SnmpValue>;
  inOct: Map<string, SnmpValue>;
  outOct: Map<string, SnmpValue>;
  alias: Map<string, SnmpValue>;
}

/**
 * Join walked IF-MIB columns into physical-port rows (VLAN/internal
 * interfaces skipped), sorted by ifIndex. A missing or blank ifAlias becomes
 * `alias: null`.
 *
 * @param c The walked columns.
 * @returns One row per physical port.
 */
export function buildPorts(
  c: PortColumns,
): Array<z.infer<typeof PortsSchema>["ports"][number]> {
  const ports = [];
  for (const [idx, name] of c.descr) {
    const label = String(name);
    if (!/port/i.test(label)) continue; // skip VLAN/internal interfaces
    const alias = asString(c.alias.get(idx) ?? null)?.trim() ?? "";
    ports.push({
      ifIndex: Number(idx),
      name: label.replace(/\s+/g, " ").trim(),
      alias: alias === "" ? null : alias,
      operStatus: OPER(c.oper.get(idx) ?? null),
      speedMbps: asNumber(c.speed.get(idx) ?? null),
      inErrors: asNumber(c.inErr.get(idx) ?? null),
      outErrors: asNumber(c.outErr.get(idx) ?? null),
      inOctets: asNumber(c.inOct.get(idx) ?? null),
      outOctets: asNumber(c.outOct.get(idx) ?? null),
    });
  }
  return ports.sort((a, b) => a.ifIndex - b.ifIndex);
}

const DETECTION = [
  "disabled",
  "searching",
  "deliveringPower",
  "fault",
  "test",
  "otherFault",
] as const;

/**
 * Join walked pethPsePortTable columns (indexed `<group>.<port>`) into
 * per-port PoE rows, sorted by port. Detection status and power class map
 * the RFC 3621 enumerations; a column the agent did not return yields null.
 *
 * @param admin pethPsePortAdminEnable (1 true, 2 false).
 * @param detection pethPsePortDetectionStatus (1..6), possibly empty.
 * @param cls pethPsePortPowerClassifications (1..5 = class0..class4), possibly empty.
 * @returns One row per PSE port.
 */
export function buildPoePorts(
  admin: Map<string, SnmpValue>,
  detection: Map<string, SnmpValue>,
  cls: Map<string, SnmpValue>,
): Array<z.infer<typeof PoeSchema>["ports"][number]> {
  const ports = [];
  for (const [idx, en] of admin) {
    const port = Number(idx.split(".").pop());
    const d = asNumber(detection.get(idx) ?? null);
    const c = asNumber(cls.get(idx) ?? null);
    ports.push({
      port,
      adminEnabled: en === 1,
      detectionStatus: d === null ? null : (DETECTION[d - 1] ?? "unknown"),
      powerClass: c !== null && c >= 1 && c <= 5
        ? (`class${c - 1}` as "class0")
        : null,
    });
  }
  return ports.sort((a, b) => a.port - b.port);
}

/**
 * Walk a column, returning an empty map (and logging) when the agent rejects
 * it, so an optional column never fails the whole read.
 */
async function walkOptional(
  client: SnmpClient,
  base: string,
  label: string,
  context: MethodContext,
): Promise<Map<string, SnmpValue>> {
  try {
    return await walkMap(client, base);
  } catch (e) {
    context.logger?.info("{label} not readable on {host} ({err}); omitted", {
      label,
      host: context.globalArgs.host,
      err: e instanceof Error ? e.message : String(e),
    });
    return new Map();
  }
}

// ============================================================================
// Model
// ============================================================================

/**
 * `@dougschaefer/luxul-switch` — manage a Luxul AMS-series managed switch
 * (e.g. AMS-1208P) over SNMP. Built for AV-over-IP racks: read device
 * facts, per-port link/error/octet telemetry, and PoE budget plus per-port
 * admin, detection and class state for PoE-powered endpoints. Read-only:
 * this model changes no switch configuration. Credentials are vault-resolved
 * via globalArguments.
 */
export const model = {
  type: "@dougschaefer/luxul-switch",
  version: "2026.12.14.2",
  globalArguments: GlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.12.14.1",
      description:
        "ports adds the ifAlias port description and now decodes the 64-bit in/out octet counters (previously null or wrong); poe ports add detectionStatus and powerClass; data is now named <spec>-<host> (e.g. poe-192-0-2-10) instead of the bare host, which facts, ports and poe had shared; no globalArguments change",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.14.2",
      description:
        "License metadata only. No change to globalArguments, methods or resource data.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  resources: {
    facts: {
      description:
        "Switch identity and uptime from the SNMPv2-MIB system group",
      schema: FactsSchema,
      lifetime: "1h" as const,
      garbageCollection: 5,
    },
    ports: {
      description: "Per-port link status, speed, and error counters (IF-MIB)",
      schema: PortsSchema,
      lifetime: "1h" as const,
      garbageCollection: 5,
    },
    poe: {
      description:
        "PoE main-budget consumption and per-port admin, detection (delivering power or not) and class state (POWER-ETHERNET-MIB pethPsePortTable)",
      schema: PoeSchema,
      lifetime: "1h" as const,
      garbageCollection: 5,
    },
  },
  methods: {
    facts: {
      description:
        "Read device identity (sysDescr/sysObjectID/sysName/location/contact) and uptime over SNMP. Read-only; confirms reachability and reveals the firmware/OEM.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ): Promise<{ dataHandles: unknown[] }> => {
        const g = context.globalArgs;
        context.logger?.info("Reading SNMP system group from {host}", {
          host: g.host,
        });
        const client = SnmpClient.open({
          host: g.host,
          community: g.snmpCommunity,
          version: g.snmpVersion,
        });
        try {
          const r = await client.get(Object.values(SYS));
          const handle = await context.writeResource(
            "facts",
            dataName("facts", g.host),
            {
              host: g.host,
              sysDescr: asString(r[SYS.descr]),
              sysObjectId: asString(r[SYS.objectId]),
              sysName: asString(r[SYS.name]),
              sysLocation: asString(r[SYS.location]),
              sysContact: asString(r[SYS.contact]),
              uptimeTicks: asNumber(r[SYS.upTime]),
              collectedAt: new Date().toISOString(),
            },
          );
          context.logger?.info("Facts from {host}: sysName {sysName}", {
            host: g.host,
            sysName: asString(r[SYS.name]) ?? "(unset)",
          });
          return { dataHandles: [handle] };
        } finally {
          client.close();
        }
      },
    },

    ports: {
      description:
        "Read per-port link status, port description (ifAlias), speed, and in/out error and octet counters (IF-MIB). Physical ports only. Read-only.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ): Promise<{ dataHandles: unknown[] }> => {
        const g = context.globalArgs;
        context.logger?.info("Reading port table from {host}", {
          host: g.host,
        });
        const client = SnmpClient.open({
          host: g.host,
          community: g.snmpCommunity,
          version: g.snmpVersion,
        });
        try {
          const descr = await walkMap(client, IF.descr);
          const oper = await walkMap(client, IF.operStatus);
          const speed = await walkMap(client, IF.highSpeed);
          const inErr = await walkMap(client, IF.inErrors);
          const outErr = await walkMap(client, IF.outErrors);
          const inOct = await walkMap(client, IF.hcInOctets);
          const outOct = await walkMap(client, IF.hcOutOctets);
          // ifAlias only exists from firmware 4.2.3; an agent without it
          // must not fail the whole read, so fall back to no descriptions.
          const alias = await walkOptional(
            client,
            IF.alias,
            "ifAlias",
            context,
          );

          const ports = buildPorts({
            descr,
            oper,
            speed,
            inErr,
            outErr,
            inOct,
            outOct,
            alias,
          });
          const handle = await context.writeResource(
            "ports",
            dataName("ports", g.host),
            {
              host: g.host,
              ports,
              collectedAt: new Date().toISOString(),
            },
          );
          context.logger?.info("Ports on {host}: {count} physical, {up} up", {
            host: g.host,
            count: ports.length,
            up: ports.filter((p) => p.operStatus === "up").length,
          });
          return { dataHandles: [handle] };
        } finally {
          client.close();
        }
      },
    },

    poe: {
      description:
        "Read PoE main-budget power/consumption and per-port admin/detection/class state (POWER-ETHERNET-MIB). Read-only; surfaces PoE-budget headroom for PoE-powered endpoints.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ): Promise<{ dataHandles: unknown[] }> => {
        const g = context.globalArgs;
        context.logger?.info("Reading PoE state from {host}", { host: g.host });
        const client = SnmpClient.open({
          host: g.host,
          community: g.snmpCommunity,
          version: g.snmpVersion,
        });
        try {
          const main = await client.get([
            PETH.mainPower,
            PETH.mainOperStatus,
            PETH.mainConsumption,
          ]);
          const admin = await walkMap(client, PETH.portAdmin);
          const detection = await walkOptional(
            client,
            PETH.portDetection,
            "pethPsePortDetectionStatus",
            context,
          );
          const cls = await walkOptional(
            client,
            PETH.portClass,
            "pethPsePortPowerClassifications",
            context,
          );
          const ports = buildPoePorts(admin, detection, cls);
          const mainOp = main[PETH.mainOperStatus];
          const handle = await context.writeResource(
            "poe",
            dataName("poe", g.host),
            {
              host: g.host,
              mainBudgetWatts: asNumber(main[PETH.mainPower]),
              mainConsumptionRaw: asNumber(main[PETH.mainConsumption]),
              mainOperStatus: mainOp === 1
                ? "on"
                : mainOp === 2
                ? "off"
                : "unknown",
              ports,
              collectedAt: new Date().toISOString(),
            },
          );
          context.logger?.info(
            "PoE on {host}: consumption {consumption} (raw) of {budget} W budget, {delivering}/{count} ports delivering power",
            {
              host: g.host,
              consumption: asNumber(main[PETH.mainConsumption]) ?? "?",
              budget: asNumber(main[PETH.mainPower]) ?? "?",
              delivering: ports.filter((p) =>
                p.detectionStatus === "deliveringPower"
              ).length,
              count: ports.length,
            },
          );
          return { dataHandles: [handle] };
        } finally {
          client.close();
        }
      },
    },
  },
};
