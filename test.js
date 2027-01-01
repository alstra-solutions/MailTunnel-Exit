import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { deliver } from "./delivery.js";
import { mx, safe } from "./dns.js";
test("no implicit, null or private MX", async () => {
  for (let a of [
    "::1",
    "127.0.0.1",
    "10.0.0.1",
    "169.254.169.254",
    "::ffff:127.0.0.1",
    "fc00::1",
  ])
    assert.equal(safe(a), false);
  for (let r of [[], [{ exchange: "." }], [{ exchange: "a.example.org" }]])
    await assert.rejects(
      mx("example.org", async (_, type) => (type === "MX" ? r : ["10.0.0.1"])),
    );
});
for (let [response, state] of [
  ["250 accepted", "accepted"],
  ["451 4.2.0 temporary", "deferred"],
  ["451 4.7.1 policy", "blocked"],
  ["550 5.1.1 absent", "failed"],
  ["drop", "unknown"],
])
  test(response, async () => {
    let count = 0;
    let server = net.createServer((s) => {
      s.write("220 sink\r\n");
      let buf = "",
        data = false;
      s.on("data", (chunk) => {
        buf += chunk;
        while (buf.includes("\r\n")) {
          let i = buf.indexOf("\r\n"),
            line = buf.slice(0, i);
          buf = buf.slice(i + 2);
          if (data && line !== ".") continue;
          if (data) {
            count++;
            data = false;
            if (response === "drop") return s.destroy();
            s.write(response + "\r\n");
          } else if (line === "DATA") {
            data = true;
            s.write("354 go\r\n");
          } else s.write("250 ok\r\n");
        }
      });
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    try {
      let result = await deliver(
        {
          from: "a@example.org",
          to: "b@example.org",
          raw: Buffer.from("Subject: test\r\n\r\nbody").toString("base64"),
        },
        "mx.example.org",
        async () => [{ address: "127.0.0.1", host: "localhost" }],
        { port: server.address().port, ignoreTLS: true, requireTLS: false },
      );
      assert.equal(result.state, state);
      assert.equal(count, 1);
    } finally {
      server.close();
    }
  });
import { gateway } from "./server.js";
import { generateKeyPairSync, sign } from "node:crypto";
test("exit challenge accepts signed message exactly once and rejects tampering", async () => {
  let calls = 0;
  let { privateKey, publicKey } = generateKeyPairSync("ed25519");
  let host = "mx.example.org";
  let server = gateway(
    host,
    publicKey.export({ type: "spki", format: "der" }).toString("base64"),
    async () => {
      calls++;
      return { state: "accepted" };
    },
  );
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    let base = "http://127.0.0.1:" + server.address().port;
    async function challenge() {
      let nonce = await (await fetch(base + "/challenge")).text();
      return {
        "x-nonce": nonce,
        "x-signature": sign(
          null,
          Buffer.from(host + nonce + "{}"),
          privateKey,
        ).toString("base64"),
      };
    }
    async function send(headers, body = "{}") {
      return (
        await fetch(base + "/dispatch", { method: "POST", headers, body })
      ).status;
    }
    let headers = await challenge();
    assert.equal(await send(headers), 200);
    assert.equal(await send(headers), 400);
    assert.equal(await send(await challenge(), '{"update":true}'), 400);
    assert.equal(calls, 1);
  } finally {
    server.close();
  }
});
