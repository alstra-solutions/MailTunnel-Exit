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
      if (job.probe === true)
        return res.end(JSON.stringify({ verified: true, host: name }));
      if (job.update) {
        let url = new URL(process.env.UPDATE_HOOK);
        if (
          url.protocol !== "https:" ||
          url.username ||
          url.password ||
          !(
            await fetch(url, {
              method: "POST",
              redirect: "error",
              signal: AbortSignal.timeout(15000),
            })
          ).ok
        )
          throw Error();
        return res.end("{}");
      }
      res.end(JSON.stringify(await send(job, name)));
    } catch {
      res.writeHead(400).end();
    }
  });
  server.on("close", () => clearInterval(cleanup));
  return server;
}
if (import.meta.main)
  gateway(process.env.EXIT_HOST, process.env.CONTROLLER_KEY).listen(8080);
