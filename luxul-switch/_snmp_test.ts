import { assertEquals } from "jsr:@std/assert@1.0.13";
import { Buffer } from "node:buffer";
import snmp from "npm:net-snmp@3.11.2";
import { decode, SnmpType, uint64FromBytes } from "./_snmp.ts";

Deno.test("SnmpType matches net-snmp's ObjectType numbering", () => {
  const ot = snmp.ObjectType as Record<string, number>;
  assertEquals(SnmpType.Integer, ot.Integer);
  assertEquals(SnmpType.OctetString, ot.OctetString);
  assertEquals(SnmpType.Counter32, ot.Counter32 ?? ot.Counter);
  assertEquals(SnmpType.Gauge32, ot.Gauge32 ?? ot.Gauge);
  assertEquals(SnmpType.TimeTicks, ot.TimeTicks);
  assertEquals(SnmpType.Counter64, ot.Counter64);
});

Deno.test("decode converts a Counter64 byte buffer big-endian, never as text", () => {
  // 0x0000000000003031 = 12337; its low bytes are the ASCII digits "01", the
  // value the old text path would have misread.
  assertEquals(
    decode(Buffer.from([0, 0, 0, 0, 0, 0, 0x30, 0x31]), SnmpType.Counter64),
    12337,
  );
  // net-snmp may hand back the minimal encoding, including a leading 0x00.
  assertEquals(
    decode(Buffer.from([0x00, 0xff, 0xff, 0xff, 0xff]), SnmpType.Counter64),
    4294967295,
  );
  assertEquals(decode(Buffer.from([0]), SnmpType.Counter64), 0);
  // Past 2^53 the value is kept exact as a decimal string.
  assertEquals(
    decode(
      Buffer.from([0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
      SnmpType.Counter64,
    ),
    "18446744073709551615",
  );
  assertEquals(uint64FromBytes(new Uint8Array([0x01, 0x00])), 256);
});

Deno.test("decode keeps Counter32, Gauge32, TimeTicks and Integer as numbers", () => {
  assertEquals(decode(4294967295, SnmpType.Counter32), 4294967295);
  assertEquals(decode(1000, SnmpType.Gauge32), 1000);
  assertEquals(decode(0, SnmpType.Gauge32), 0);
  assertEquals(decode(123456, SnmpType.TimeTicks), 123456);
  assertEquals(decode(-1, SnmpType.Integer), -1);
});

Deno.test("decode renders OctetString as text or colon-hex", () => {
  assertEquals(
    decode(Buffer.from("Port 1  ", "latin1"), SnmpType.OctetString),
    "Port 1",
  );
  assertEquals(
    decode(
      Buffer.from([0x00, 0x1b, 0x21, 0xaa, 0xbb, 0xcc]),
      SnmpType.OctetString,
    ),
    "00:1b:21:aa:bb:cc",
  );
  assertEquals(decode(Buffer.alloc(0), SnmpType.OctetString), "");
});

Deno.test("decode handles OID/IpAddress strings and missing values", () => {
  assertEquals(
    decode("1.3.6.1.4.1.99999.1", SnmpType.OID),
    "1.3.6.1.4.1.99999.1",
  );
  assertEquals(decode("192.0.2.10", SnmpType.IpAddress), "192.0.2.10");
  assertEquals(decode(null, SnmpType.Null), null);
  assertEquals(decode(undefined), null);
});
