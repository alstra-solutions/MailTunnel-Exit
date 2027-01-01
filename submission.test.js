import assert from "node:assert/strict";
import { once } from "node:events";
import net from "node:net";
import { createInterface } from "node:readline";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import nodemailer from "nodemailer";
import { submissionBridge, submissionListener } from "./submission.js";

test("submission advertises AUTH only inside TLS and refuses unauthenticated mail", async (t) => {
  const smtp = submissionListener(
    "smtp.example.net",
    undefined,
    false,
    async () => {
      assert.fail("The controller must not receive pre-TLS commands");
    },
    { clients: 0, data: 0, peers: new Map() },
  );
  smtp.listen(0, "127.0.0.1");
  await once(smtp.server, "listening");
  const socket = net.connect(smtp.server.address().port, "127.0.0.1");
  const reader = createInterface({ input: socket });
  const lines = reader[Symbol.asyncIterator]();
  t.after(() => {
    reader.close();
    socket.destroy();
    smtp.close();
  });
  assert.match((await lines.next()).value, /^220 /);
  socket.write("EHLO localhost\r\n");
  let line;
  const capabilities = [];
  do {
    line = (await lines.next()).value;
    capabilities.push(line);
  } while (line.startsWith("250-"));
  assert.match(capabilities.join("\n"), /^250[- ]STARTTLS$/m);
  assert.doesNotMatch(capabilities.join("\n"), /^250[- ]AUTH\b/m);
  socket.write("AUTH PLAIN invalid\r\n");
  assert.match((await lines.next()).value, /^5\d{2} /);
  socket.write("MAIL FROM:<sender@example.net>\r\n");
  assert.match((await lines.next()).value, /^530 /);
});

test("controller outage maps to 451 and DATA acknowledgement requires the controller", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "exit-smtp-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const key = join(dir, "key.pem");
  const cert = join(dir, "cert.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-days",
      "1",
      "-subj",
      "/CN=smtp.example.net",
      "-addext",
      "subjectAltName=DNS:smtp.example.net",
      "-keyout",
      key,
      "-out",
      cert,
    ],
    { stdio: "ignore" },
  );
  const ca = readFileSync(cert);
  const pem = Buffer.concat([readFileSync(key), ca]);
  const commands = [];
  const budget = { clients: 0, data: 0, peers: new Map() };
  let down = true;
  const outage = submissionBridge(
    "smtp.example.net",
    "controller.example.net",
    () => {
      throw Error("Controller unavailable");
    },
  );
  const smtp = submissionListener(
    "smtp.example.net",
    pem,
    true,
    async (command) => {
      if (command.command !== "close") commands.push(command.command);
      if (command.command === "data" && down) return outage(command);
      if (command.command === "data") {
        assert.match(Buffer.from(command.source, "base64").toString(), /hello/);
        return { code: 250, message: "Queued 123456789012345678901234" };
      }
      return { code: 250, message: "Accepted", token: "a".repeat(64) };
    },
    budget,
  );
  smtp.listen(0, "127.0.0.1");
  await once(smtp.server, "listening");
  t.after(() => smtp.close());
  const client = nodemailer.createTransport({
    host: "127.0.0.1",
    port: smtp.server.address().port,
    secure: true,
    auth: { user: "demo", pass: "fixture" },
    tls: { servername: "smtp.example.net", ca },
  });
  t.after(() => client.close());
  const mail = { from: "a@example.net", to: "b@example.net", text: "hello" };
  await assert.rejects(client.sendMail(mail), { responseCode: 451 });
  down = false;
  assert.equal(
    (await client.sendMail(mail)).response,
    "250 Queued 123456789012345678901234",
  );
  assert.deepEqual(commands, [
    "auth",
    "mail",
    "rcpt",
    "data",
    "auth",
    "mail",
    "rcpt",
    "data",
  ]);
  assert.equal(budget.data, 0);
});

test("a bulk sender's connections wait for their turn instead of being refused", async (t) => {
  const budget = { clients: 0, data: 0, peers: new Map() };
  const pem = fixture(t);
  let current = 0;
  let peak = 0;
  const received = [];
  const smtp = submissionListener(
    "smtp.example.net",
    pem,
    true,
    async ({ command, source }) => {
      if (command === "data") {
        const size = source.length;
        if (size > 1e6) peak = Math.max(peak, ++current);
        await new Promise((resolve) => setTimeout(resolve, 50));
        if (size > 1e6) current--;
        received.push(
          Buffer.from(source, "base64").toString().match(/^Subject: (.+)$/m)[1].trim(),
        );
      }
      return { code: 250, message: "Accepted", token: "a".repeat(64) };
    },
    budget,
  );
  smtp.listen(0, "127.0.0.1");
  await once(smtp.server, "listening");
  t.after(() => smtp.close());
  const clients = nodemailer.createTransport({
    pool: true,
    maxConnections: 20,
    host: "127.0.0.1",
    port: smtp.server.address().port,
    secure: true,
    auth: { user: "demo", pass: "fixture" },
    tls: { servername: "smtp.example.net", ca: pem },
  });
  t.after(() => clients.close());
  const expected = Array.from({ length: 60 }, (_, i) => "m" + i);
  await Promise.all(
    expected.map((subject, i) =>
      clients.sendMail({
        from: "a@example.net",
        to: "b@example.net",
        subject,
        text: i % 4 ? "small" : "large ".repeat(250000),
      }),
    ),
  );
  assert.deepEqual(received.sort(), expected.sort());
  assert.ok(peak > 1 && peak <= 3);
  assert.equal(budget.data, 0);
});

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "exit-bulk-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const args =
    "req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=smtp.example.net -addext subjectAltName=DNS:smtp.example.net";
  execFileSync(
    "openssl",
    [...args.split(" "), "-keyout", join(dir, "k"), "-out", join(dir, "c")],
    { stdio: "ignore" },
  );
  return Buffer.concat([readFileSync(join(dir, "k")), readFileSync(join(dir, "c"))]);
}
