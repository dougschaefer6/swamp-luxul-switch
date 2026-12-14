import { assert, assertEquals, assertRejects } from "jsr:@std/assert@1.0.13";
import { stub } from "jsr:@std/testing@1.0.16/mock";
import { SnmpClient, type SnmpValue } from "./_snmp.ts";
import {
  asNumber,
  buildPoePorts,
  buildPorts,
  dataName,
  model,
} from "./switch.ts";

const m = (o: Record<string, SnmpValue>) => new Map(Object.entries(o));

Deno.test("buildPorts includes ifAlias and skips non-port interfaces", () => {
  const ports = buildPorts({
    descr: m({ "2": "Port  2", "1": "Port 1", "100": "VLAN 1" }),
    oper: m({ "1": 1, "2": 2 }),
    speed: m({ "1": 1000, "2": 0 }),
    inErr: m({ "1": 0, "2": 3 }),
    outErr: m({ "1": 0, "2": 0 }),
    inOct: m({ "1": 10, "2": 20 }),
    outOct: m({ "1": 11, "2": 21 }),
    alias: m({ "1": "Example encoder 01 ", "2": "" }),
  });
  assertEquals(ports.map((p) => p.ifIndex), [1, 2]);
  assertEquals(ports[0].alias, "Example encoder 01");
  assertEquals(ports[0].operStatus, "up");
  assertEquals(ports[1].alias, null);
  assertEquals(ports[1].name, "Port 2");
  assertEquals(ports[1].inErrors, 3);
  // Zero counters stay zero, not null.
  assertEquals(ports[0].inErrors, 0);
  assertEquals(ports[1].speedMbps, 0);
});

Deno.test("buildPorts tolerates firmware without ifAlias", () => {
  const ports = buildPorts({
    descr: m({ "1": "Port 1" }),
    oper: m({}),
    speed: m({}),
    inErr: m({}),
    outErr: m({}),
    inOct: m({}),
    outOct: m({}),
    alias: new Map(),
  });
  assertEquals(ports[0].alias, null);
  assertEquals(ports[0].operStatus, "unknown");
  assertEquals(ports[0].speedMbps, null);
});

Deno.test("asNumber keeps 0 and numeric strings, rejects junk", () => {
  assertEquals(asNumber(0), 0);
  assertEquals(asNumber("0"), 0);
  assertEquals(asNumber("18446744073709551615"), 18446744073709551615);
  assertEquals(asNumber(""), null);
  assertEquals(asNumber("00:1b:21"), null);
  assertEquals(asNumber(null), null);
});

Deno.test("buildPoePorts maps detection status and power class", () => {
  const ports = buildPoePorts(
    m({ "1.2": 1, "1.1": 1, "1.3": 2 }),
    m({ "1.1": 3, "1.2": 2, "1.3": 1 }),
    m({ "1.1": 5, "1.2": 1 }),
  );
  assertEquals(ports, [
    {
      port: 1,
      adminEnabled: true,
      detectionStatus: "deliveringPower",
      powerClass: "class4",
    },
    {
      port: 2,
      adminEnabled: true,
      detectionStatus: "searching",
      powerClass: "class0",
    },
    {
      port: 3,
      adminEnabled: false,
      detectionStatus: "disabled",
      powerClass: null,
    },
  ]);
  // Columns the agent does not expose become null.
  const bare = buildPoePorts(m({ "1.1": 1 }), new Map(), new Map());
  assertEquals(bare[0].detectionStatus, null);
  assertEquals(bare[0].powerClass, null);
  assertEquals(
    buildPoePorts(m({ "1.1": 1 }), m({ "1.1": 9 }), new Map())[0]
      .detectionStatus,
    "unknown",
  );
});

Deno.test("dataName gives each spec its own slugified name", () => {
  assertEquals(dataName("poe", "192.0.2.10"), "poe-192-0-2-10");
  assert(dataName("facts", "h") !== dataName("ports", "h"));
});

// ---------------------------------------------------------------------------
// Method tests: SnmpClient.open is stubbed with an in-memory agent, so no UDP
// traffic leaves the test.
// ---------------------------------------------------------------------------

type Rows = Array<{ oid: string; value: SnmpValue }>;

function fakeAgent(
  scalars: Record<string, SnmpValue>,
  tables: Record<string, Rows | Error>,
) {
  const state = { closed: false, walked: [] as string[] };
  const client = {
    get: (oids: string[]) =>
      Promise.resolve(
        Object.fromEntries(oids.map((o) => [o, scalars[o] ?? null])),
      ),
    walk: (base: string) => {
      state.walked.push(base);
      const t = tables[base];
      if (t instanceof Error) return Promise.reject(t);
      return Promise.resolve(t ?? []);
    },
    close: () => {
      state.closed = true;
    },
  };
  return { client: client as unknown as SnmpClient, state };
}

function ctx() {
  const writes: Array<{ spec: string; name: string; data: unknown }> = [];
  const logs: string[] = [];
  return {
    writes,
    logs,
    context: {
      globalArgs: {
        host: "192.0.2.10",
        snmpCommunity: "community-test",
        snmpVersion: "2c" as const,
      },
      logger: { info: (msg: string) => void logs.push(msg) },
      writeResource: (spec: string, name: string, data: unknown) => {
        writes.push({ spec, name, data });
        return Promise.resolve({ spec, name });
      },
    },
  };
}

const col = (base: string, vals: Record<string, SnmpValue>): Rows =>
  Object.entries(vals).map(([i, value]) => ({ oid: `${base}.${i}`, value }));

Deno.test("ports method joins IF-MIB columns including 64-bit octets", async () => {
  const { client, state } = fakeAgent({}, {
    "1.3.6.1.2.1.2.2.1.2": col("1.3.6.1.2.1.2.2.1.2", { "1": "Port 1" }),
    "1.3.6.1.2.1.2.2.1.8": col("1.3.6.1.2.1.2.2.1.8", { "1": 1 }),
    "1.3.6.1.2.1.31.1.1.1.15": col("1.3.6.1.2.1.31.1.1.1.15", { "1": 1000 }),
    "1.3.6.1.2.1.2.2.1.14": col("1.3.6.1.2.1.2.2.1.14", { "1": 0 }),
    "1.3.6.1.2.1.2.2.1.20": col("1.3.6.1.2.1.2.2.1.20", { "1": 0 }),
    "1.3.6.1.2.1.31.1.1.1.6": col("1.3.6.1.2.1.31.1.1.1.6", {
      "1": 9007199254740000,
    }),
    "1.3.6.1.2.1.31.1.1.1.10": col("1.3.6.1.2.1.31.1.1.1.10", { "1": 0 }),
    "1.3.6.1.2.1.31.1.1.1.18": new Error("noSuchObject"),
  });
  const open = stub(SnmpClient, "open", () => client);
  try {
    const { context, writes, logs } = ctx();
    await model.methods.ports.execute({}, context);
    assertEquals(writes.length, 1);
    assertEquals(writes[0].spec, "ports");
    assertEquals(writes[0].name, "ports-192-0-2-10");
    const data = writes[0].data as {
      ports: Array<Record<string, unknown>>;
    };
    assertEquals(data.ports[0].inOctets, 9007199254740000);
    assertEquals(data.ports[0].outOctets, 0);
    assertEquals(data.ports[0].alias, null);
    assert(model.resources.ports.schema.safeParse(writes[0].data).success);
    assert(logs.some((l) => l.includes("not readable")));
    assert(logs.some((l) => l.startsWith("Ports on")), "completion log");
    assert(state.closed);
  } finally {
    open.restore();
  }
});

Deno.test("poe method writes main budget and per-port detection/class", async () => {
  const { client, state } = fakeAgent({
    "1.3.6.1.2.1.105.1.3.1.1.2.1": 120,
    "1.3.6.1.2.1.105.1.3.1.1.3.1": 1,
    "1.3.6.1.2.1.105.1.3.1.1.4.1": 85,
  }, {
    "1.3.6.1.2.1.105.1.1.1.3": col("1.3.6.1.2.1.105.1.1.1.3", {
      "1.1": 1,
      "1.2": 2,
    }),
    "1.3.6.1.2.1.105.1.1.1.6": col("1.3.6.1.2.1.105.1.1.1.6", {
      "1.1": 3,
      "1.2": 1,
    }),
    "1.3.6.1.2.1.105.1.1.1.10": new Error("noSuchObject"),
  });
  const open = stub(SnmpClient, "open", () => client);
  try {
    const { context, writes, logs } = ctx();
    await model.methods.poe.execute({}, context);
    const data = writes[0].data as Record<string, unknown>;
    assertEquals(writes[0].name, "poe-192-0-2-10");
    assertEquals(data.mainBudgetWatts, 120);
    assertEquals(data.mainOperStatus, "on");
    assertEquals(data.ports, [
      {
        port: 1,
        adminEnabled: true,
        detectionStatus: "deliveringPower",
        powerClass: null,
      },
      {
        port: 2,
        adminEnabled: false,
        detectionStatus: "disabled",
        powerClass: null,
      },
    ]);
    assert(model.resources.poe.schema.safeParse(data).success);
    assert(state.walked.includes("1.3.6.1.2.1.105.1.1.1.10"));
    assert(logs.some((l) => l.startsWith("PoE on")), "completion log");
    assert(state.closed);
  } finally {
    open.restore();
  }
});

Deno.test("facts method writes the system group and keeps uptime 0", async () => {
  const { client } = fakeAgent({
    "1.3.6.1.2.1.1.1.0": "Example switch",
    "1.3.6.1.2.1.1.3.0": 0,
    "1.3.6.1.2.1.1.5.0": "switch-01",
  }, {});
  const open = stub(SnmpClient, "open", () => client);
  try {
    const { context, writes, logs } = ctx();
    await model.methods.facts.execute({}, context);
    const data = writes[0].data as Record<string, unknown>;
    assertEquals(writes[0].name, "facts-192-0-2-10");
    assertEquals(data.sysDescr, "Example switch");
    assertEquals(data.uptimeTicks, 0);
    assertEquals(data.sysLocation, null);
    assert(logs.some((l) => l.startsWith("Facts from")), "completion log");
  } finally {
    open.restore();
  }
});

Deno.test("a failed required walk rejects, writes nothing and closes the session", async () => {
  const { client, state } = fakeAgent({}, {
    "1.3.6.1.2.1.2.2.1.2": new Error("Request timed out"),
  });
  const open = stub(SnmpClient, "open", () => client);
  try {
    const { context, writes } = ctx();
    await assertRejects(
      () => model.methods.ports.execute({}, context),
      Error,
      "timed out",
    );
    assertEquals(writes.length, 0);
    assert(state.closed);
  } finally {
    open.restore();
  }
});

Deno.test("ports schema accepts a null alias", () => {
  const r = model.resources.ports.schema.safeParse({
    host: "192.0.2.10",
    ports: [{
      ifIndex: 1,
      name: "Port 1",
      alias: null,
      operStatus: "up",
      speedMbps: 1000,
      inErrors: 0,
      outErrors: 0,
      inOctets: 1,
      outOctets: 1,
    }],
    collectedAt: new Date().toISOString(),
  });
  assertEquals(r.success, true);
});
