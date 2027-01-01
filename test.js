import { existsSync } from "node:fs";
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
      assert.equal(result.host, "localhost");
      assert.equal(result.address, "127.0.0.1");
      assert.equal(result.response, response === "drop" ? undefined : response);
      if (response === "drop") assert.equal(result.lostAfterData, true);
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
import { parsePolicy, matches } from "./policy.js";
test("STS policy syntax and single-label wildcard enforcement", () => {
  let policy = parsePolicy(
    "version: STSv1\r\nmode: enforce\r\nmx: *.example.org\r\nmax_age: 7200",
  );
  assert.equal(matches("mx.example.org", policy.mx[0]), true);
  for (let host of ["example.org", "x.y.example.org", "attackerexample.org"])
    assert.equal(matches(host, policy.mx[0]), false);
  assert.throws(() => parsePolicy("version: STSv1\nmode: enforce\nmax_age: 1"));
  assert.throws(() =>
    parsePolicy("version: STSv1\nmode: enforce\nmode: none\nmax_age: 1"),
  );
});
import { verifyPins } from "./policy.js";
import { rootCertificates } from "node:tls";
import { createHash, X509Certificate } from "node:crypto";
test("verified TLSA leaf associations require a matching pin and hostname", () => {
  let cert = new X509Certificate(rootCertificates[0]);
  let peer = { subject: { CN: "mx.example.org" }, raw: cert.raw };
  let pins = [
    {
      usage: 3,
      selector: 1,
      matchingType: 1,
      certificate: createHash("sha256")
        .update(cert.publicKey.export({ type: "spki", format: "der" }))
        .digest(),
    },
  ];
  assert.equal(verifyPins("mx.example.org", peer, pins), undefined);
  assert.ok(verifyPins("other.example.org", peer, pins));
  pins[0].certificate = Buffer.alloc(32);
  assert.ok(verifyPins("mx.example.org", peer, pins));
});
test("signed pairing probe cannot dispatch email", async () => {
  let { privateKey, publicKey } = generateKeyPairSync("ed25519");
  let host = "mx.example.org",
    calls = 0;
  let server = gateway(
    host,
    publicKey.export({ type: "spki", format: "der" }).toString("base64"),
    async () => {
      calls++;
    },
  );
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    let base = "http://127.0.0.1:" + server.address().port;
    let nonce = await (await fetch(base + "/challenge")).text(),
      body = JSON.stringify({ probe: true });
    let result = await fetch(base + "/dispatch", {
      method: "POST",
      body,
      headers: {
        "x-nonce": nonce,
        "x-signature": sign(
          null,
          Buffer.from(host + nonce + body),
          privateKey,
        ).toString("base64"),
      },
    });
    assert.deepEqual(await result.json(), { verified: true, host });
    assert.equal(calls, 0);
  } finally {
    server.close();
  }
});
import { requestUpdate } from "./updates.js";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
test("update socket accepts exactly the fixed operation and requires confirmation", async () => {
  const dir = await mkdtemp(tmpdir() + "/mt-hook-"),
    path = dir + "/request.sock";
  let messages = [],
    response = "accepted\n";
  let srv = net.createServer((socket) =>
    socket.once("data", (buf) => {
      messages.push(buf.toString());
      socket.end(response);
    }),
  );
  await new Promise((r) => srv.listen(path, r));
  try {
    await requestUpdate("", path);
    response = "denied\n";
    await assert.rejects(requestUpdate("", path));
    await assert.rejects(requestUpdate("http://example.org", path));
    assert.deepEqual(messages, ["update-main\n", "update-main\n"]);
  } finally {
    await new Promise((r) => srv.close(r));
    await rm(dir, { recursive: true });
  }
});
import { spawnSync } from "node:child_process";
import { writeFile } from "node:fs/promises";
test(
  "host service rejects unknown operations, forks, dirty checkouts and non-fast-forwards",
  { skip: !existsSync("/bin/bash") || !existsSync("deploy/update.sh") },
  async () => {
    const dir = await mkdtemp(tmpdir() + "/mt-repo-");
    try {
      await writeFile(
        dir + "/git",
        `#!/bin/sh
case "$1" in
remote) echo "\${REMOTE:-https://github.com/alstra-solutions/MailTunnel-Exit.git}";;
branch) echo main;;
status) echo "$DIRTY";;
merge-base) exit "\${DIVERGED:-0}";;
merge|-c) exit 0;;
*) exit 1;;
esac
`,
        { mode: 0o700 },
      );
      await writeFile(dir + "/docker", "#!/bin/sh\nexit 0\n", { mode: 0o700 });
      function run(input, extra = {}) {
        return spawnSync("/bin/bash", ["deploy/update.sh"], {
          encoding: "utf8",
          input: input + "\n",
          env: { PATH: dir + ":/usr/bin:/bin", ...extra },
        });
      }
      for (let config of [
        { REMOTE: "https://example.org/other.git" },
        { DIRTY: "M file" },
        { DIVERGED: "1" },
      ]) {
        let result = run("update-main", config);
        assert.notEqual(result.status, 0);
        assert.equal(result.stdout, "");
      }
      assert.notEqual(run("other").status, 0);
      let accepted = run("update-main");
      assert.equal(accepted.status, 0);
      assert.equal(accepted.stdout, "accepted\n");
    } finally {
      await rm(dir, { recursive: true });
    }
  },
);
import { selectRoute } from "./policy.js";
test("only scheduled retries use fallback MX addresses, filtered by enforce policy", () => {
  const routes = ["a", "a", "b", "c"].map((name, i) => ({
    host: name + ".example.org",
    address: String(i),
  }));
  const policy = { mode: "enforce", mx: ["a.example.org", "c.example.org"] };
  assert.deepEqual(
    [1, 2, 3, 4].map((n) => selectRoute(routes, policy, n).address),
    ["0", "3", "1", "0"],
  );
  assert.equal(selectRoute(routes, null, 2).host, "b.example.org");
  assert.throws(() =>
    selectRoute(routes, { mode: "enforce", mx: ["d.example.org"] }, 2),
  );
  for (const value of [0, -1, 1.5, "2"])
    assert.throws(() => selectRoute(routes, null, value));
});
