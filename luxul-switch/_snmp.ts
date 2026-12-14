import snmp from "npm:net-snmp@3.11.2";

/** A decoded SNMP value: text/number for scalars, colon-hex for binary (e.g. MACs), null on error. */
export type SnmpValue = string | number | null;

/** Connection parameters for an SNMP v1/v2c session against a managed switch. */
export interface SnmpClientOptions {
  host: string;
  community: string;
  version?: "1" | "2c";
  port?: number;
  timeoutMs?: number;
  retries?: number;
}

/** A single SNMP variable binding as returned by net-snmp. */
interface Varbind {
  oid: string;
  type: number;
  value: unknown;
}

/** The subset of the net-snmp `Session` API this client uses (net-snmp ships no usable types under npm:). */
interface SnmpSession {
  get(
    oids: string[],
    callback: (error: Error | null, varbinds: Varbind[]) => void,
  ): void;
  subtree(
    oid: string,
    maxRepetitions: number,
    feedCallback: (varbinds: Varbind[]) => void,
    doneCallback: (error: Error | null) => void,
  ): void;
  close(): void;
}

/**
 * SNMP ASN.1 application types as numbered by net-snmp's `ObjectType`
 * (RFC 2578). Kept local so {@link decode} is testable without a session.
 */
export const SnmpType = {
  Boolean: 1,
  Integer: 2,
  OctetString: 4,
  Null: 5,
  OID: 6,
  IpAddress: 64,
  Counter32: 65,
  Gauge32: 66,
  TimeTicks: 67,
  Opaque: 68,
  Counter64: 70,
} as const;

/**
 * Convert an unsigned big-endian byte buffer (net-snmp's raw Counter64 value,
 * up to 9 bytes with a leading zero) to a number, or to a decimal string when
 * the value exceeds Number.MAX_SAFE_INTEGER so no precision is lost.
 *
 * @param bytes The raw counter bytes.
 * @returns The counter value.
 */
export function uint64FromBytes(bytes: Uint8Array): number | string {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n.toString();
}

/**
 * Decode a net-snmp varbind value into a plain string|number|null, using the
 * varbind's ASN.1 type. Counter64 arrives as a raw big-endian byte buffer and
 * is converted numerically (never as text or hex); 32-bit counters, gauges,
 * time ticks and integers stay numbers; OctetString becomes text when every
 * byte is printable, otherwise colon-hex (MAC addresses).
 *
 * @param value The varbind value as net-snmp returns it.
 * @param type The varbind's `type` (net-snmp ObjectType), when known.
 * @returns The decoded value.
 */
export function decode(value: unknown, type?: number): SnmpValue {
  if (value === null || value === undefined) return null;
  if (type === SnmpType.Counter64) {
    if (value instanceof Uint8Array) return uint64FromBytes(value);
    if (typeof value === "bigint") {
      return value <= BigInt(Number.MAX_SAFE_INTEGER)
        ? Number(value)
        : value.toString();
    }
    if (typeof value === "number") return value;
    return null;
  }
  if (typeof value === "number") return value;
  if (typeof value === "bigint") {
    return value <= BigInt(Number.MAX_SAFE_INTEGER)
      ? Number(value)
      : value.toString();
  }
  if (typeof value === "boolean") return value ? 1 : 0;
  if (value instanceof Uint8Array) {
    const printable = value.every(
      (b) => b === 0x09 || b === 0x0a || b === 0x0d || (b >= 0x20 && b <= 0x7e),
    );
    if (printable) {
      return new TextDecoder().decode(value).replace(/ +$/, "");
    }
    return Array.from(value, (b) => b.toString(16).padStart(2, "0")).join(":");
  }
  return String(value);
}

/**
 * Minimal promise-wrapped SNMP client (v1/v2c) over `net-snmp`, for polling
 * managed switches — GET a set of scalar OIDs or WALK a subtree (tables).
 * Pure-JS transport (no native addon), so it bundles cleanly under Deno.
 */
export class SnmpClient {
  #session: SnmpSession;

  private constructor(session: SnmpSession) {
    this.#session = session;
  }

  /** Open a session. The caller is responsible for calling {@link SnmpClient.close}. */
  static open(opts: SnmpClientOptions): SnmpClient {
    const version = opts.version === "1" ? snmp.Version1 : snmp.Version2c;
    const session: SnmpSession = snmp.createSession(opts.host, opts.community, {
      port: opts.port ?? 161,
      version,
      timeout: opts.timeoutMs ?? 5000,
      retries: opts.retries ?? 1,
    });
    return new SnmpClient(session);
  }

  /** GET one or more OIDs; resolves to an `oid → value` map (null per failed varbind). */
  get(oids: string[]): Promise<Record<string, SnmpValue>> {
    return new Promise((resolve, reject) => {
      this.#session.get(oids, (error, varbinds) => {
        if (error) return reject(error);
        const out: Record<string, SnmpValue> = {};
        for (const vb of varbinds) {
          out[vb.oid] = snmp.isVarbindError(vb)
            ? null
            : decode(vb.value, vb.type);
        }
        resolve(out);
      });
    });
  }

  /** WALK a subtree (e.g. a table column); resolves to ordered `{ oid, value }` rows. */
  walk(baseOid: string): Promise<Array<{ oid: string; value: SnmpValue }>> {
    return new Promise((resolve, reject) => {
      const rows: Array<{ oid: string; value: SnmpValue }> = [];
      this.#session.subtree(
        baseOid,
        20,
        (varbinds) => {
          for (const vb of varbinds) {
            if (!snmp.isVarbindError(vb)) {
              rows.push({ oid: vb.oid, value: decode(vb.value, vb.type) });
            }
          }
        },
        (error) => (error ? reject(error) : resolve(rows)),
      );
    });
  }

  /** Close the underlying UDP session. */
  close(): void {
    this.#session.close();
  }
}
