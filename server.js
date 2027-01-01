import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { createServer as httpsServer } from "node:https";
import { confirmBounce, startBounce } from "./bounce.js";
import { confirmSubmission, startSubmission } from "./submission.js";
let receiver;
let submission;
import { available, requestUpdate } from "./updates.js";
import { createServer } from "node:http";
import { randomBytes, verify } from "node:crypto";
import { domain } from "./dns.js";
import { deliver } from "./delivery.js";
export function gateway(host, publicKey, send = deliver) {
  const name = domain(host);
  const key = {
    key: Buffer.from(publicKey, "base64"),
    type: "spki",
    format: "der",
  };
  // Signed control requests are small and frequent during submissions. They must
  // not compete with messages, which use far more memory.
  const active = { control: 0, message: 0 };
  const allowed = { control: 128, message: 3 };
  let pending = new Map();
  let cleanup = setInterval(() => {
    for (let [id, t] of pending) if (t < Date.now()) pending.delete(id);
  }, 15000);
  let server = createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    try {
      if (req.url === "/challenge" && pending.size < 5000) {
        let nonce = randomBytes(32).toString("hex");
        pending.set(nonce, Date.now() + 60000);
        return res.end(nonce);
      }
      let nonce = req.headers["x-nonce"];
      if (
        req.url != "/dispatch" ||
        req.method !== "POST" ||
        !(pending.get(nonce) > Date.now())
      )
        throw Error();
      pending.delete(nonce);
      const size = Number(req.headers["content-length"]);
      const lane = size >= 0 && size <= 4096 ? "control" : "message";
      if (active[lane] >= allowed[lane]) return res.writeHead(503).end();
      active[lane]++;
      try {
        let chunks = [],
          n = 0;
        for await (let chunk of req) {
          if ((n += chunk.length) > 40e6) throw Error();
          chunks.push(chunk);
        }
        let payload = Buffer.concat(chunks).toString();
        if (
          !verify(
            null,
            Buffer.from(name + nonce + payload),
            key,
            Buffer.from(req.headers["x-signature"], "base64"),
          )
        )
          throw Error();
        let job = JSON.parse(payload);
        if (job.confirmSubmission !== undefined)
          return res.end(JSON.stringify({
            confirmed: confirmSubmission(job.confirmSubmission),
          }));
        if (job.submissionReady === true)
          return res.end(JSON.stringify({
            controller: submission && process.env.SUBMISSION_CONTROLLER,
            implicit: submission?.[0].server.listening === true,
            starttls: submission?.[1].server.listening === true,
          }));
        if (job.confirmBounce !== undefined)
          return res.end(
            JSON.stringify({ confirmed: confirmBounce(job.confirmBounce) }),
          );
        if (job.bounceReady === true)
          return res.end(
            JSON.stringify({
              ready: !!receiver?.server.listening,
              abuse: !!receiver?.server.listening,
            }),
          );
        if (job.probe === true)
          return res.end(JSON.stringify({ verified: true, host: name }));
        if (job.checkUpdate === true)
          return res.end(JSON.stringify({ configured: await available() }));
        if (job.update === true) {
          if (Object.keys(job).length !== 1) throw Error();
          await requestUpdate();
          return res.end(JSON.stringify({ accepted: true }));
        }
        res.end(JSON.stringify(await send(job, name)));
      } finally {
        active[lane]--;
      }
    } catch {
      res.writeHead(400).end();
    }
  });
  server.requestTimeout = 60000;
  server.headersTimeout = 10000;
  server.maxConnections = 256;
  server.on("close", () => clearInterval(cleanup));
  return server;
}
if (import.meta.main) {
  // The final, unprivileged process must establish protection itself after exec.
  createRequire(import.meta.url)("./guard.node");
  const app = gateway(process.env.EXIT_HOST, process.env.CONTROLLER_KEY);
  function loadSubmission() {
    try {
      if (readFileSync("/sys/fs/cgroup/memory.swap.max", "utf8").trim() !== "0")
        throw Error("Swap must be disabled");
      submission = startSubmission(
        process.env.EXIT_HOST,
        process.env.SUBMISSION_CONTROLLER,
        "/run/submission/tls.pem",
      );
    } catch {
      // The certificate timer can finish after Docker starts at boot.
      setTimeout(loadSubmission, 10000).unref();
    }
  }
  if (process.env.SUBMISSION_CONTROLLER) loadSubmission();
  if (process.env.BOUNCE_RECEIVER === "true") {
    if (readFileSync("/sys/fs/cgroup/memory.swap.max", "utf8").trim() !== "0")
      throw Error("Swap must be disabled");
    const credentials = () => {
      const pem = readFileSync("/run/bounce/tls.pem");
      return { cert: pem, key: pem, minVersion: "TLSv1.2" };
    };
    const server = httpsServer(credentials(), (req, res) =>
      app.emit("request", req, res),
    );
    server.requestTimeout = 60000;
    server.headersTimeout = 10000;
    server.maxConnections = 256;
    server.listen(8443, "0.0.0.0");
    setInterval(() => {
      try {
        server.setSecureContext(credentials());
      } catch {}
    }, 300000).unref();
    receiver = startBounce(process.env);
  } else app.listen(8080);
}
