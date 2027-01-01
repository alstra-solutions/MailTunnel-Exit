import { SMTPServer } from "smtp-server";
import { readFileSync } from "node:fs";
import { randomBytes, createHash } from "node:crypto";
import https from "node:https";
import { domain, lookup, safe } from "./dns.js";

const pending = new Set();
export const confirmBounce = (digest) =>
  typeof digest === "string" && pending.delete(digest);
const limit = 512 * 1024;
export function bridge(
  host,
  controller,
  resolve = async (name) => {
    const ips = await lookup(name, "A");
    if (!ips.length || !ips.every(safe)) throw Error();
    return { host: ips[0], port: 443 };
  },
) {
  domain(controller);
  return async (address, source) => {
    if (pending.size >= 16) throw Error();
    const target = await resolve(controller);
    const nonce = randomBytes(32).toString("hex");
    const body = JSON.stringify({
      exit: host,
      nonce,
      address,
      source: source?.toString("base64"),
    });
    const digest = createHash("sha256").update(body).digest("hex");
    pending.add(digest);
    try {
      return await new Promise((resolve, reject) => {
        const req = https.request(
          {
            ...target,
            servername: controller,
            agent: false,
            method: "POST",
            path: "/bounce-report",
            headers: {
              host: controller,
              "content-type": "application/json",
              "content-length": Buffer.byteLength(body),
            },
            signal: AbortSignal.timeout(15000),
          },
          (res) => {
            res.destroy();
            if (res.statusCode === 422) return resolve(false);
            if (res.statusCode !== 204 || pending.has(digest))
              return reject(Error());
            resolve(true);
          },
        );
        req.on("error", reject).end(body);
      });
    } finally {
      pending.delete(digest);
    }
  };
}
const fail = (responseCode, message) =>
  Object.assign(Error(message), { responseCode });
export function receiver(host, pem, submit) {
  const smtp = new SMTPServer({
    name: domain(host),
    cert: pem,
    key: pem,
    minVersion: "TLSv1.2",
    secure: false,
    disabledCommands: ["AUTH"],
    authOptional: true,
    hideSMTPUTF8: true,
    hideDSN: true,
    hideREQUIRETLS: true,
    disableReverseLookup: true,
    logger: false,
    maxClients: 8,
    socketTimeout: 30000,
    size: limit,
    onMailFrom(sender, session, cb) {
      if (!session.secure) return cb(fail(530, "STARTTLS required"));

      cb();
    },
    onRcptTo(recipient, session, cb) {
      if (/^abuse@/i.test(recipient.address))
        recipient.address = recipient.address.toLowerCase();
      if (
        !recipient.address.startsWith("abuse@") &&
        session.envelope.mailFrom?.address
      )
        return cb(fail(550, "Null return path required"));
      if (
        session.envelope.rcptTo.length ||
        !/^(?:abuse|b-[0-9a-f]{48})@[a-z0-9.-]{1,190}$/.test(recipient.address)
      )
        return cb(fail(550, "Unknown recipient"));
      submit(recipient.address).then(
        (ok) => cb(ok ? null : fail(550, "Unknown recipient")),
        () => cb(fail(451, "Retry later")),
      );
    },
    onData(stream, session, cb) {
      const parts = [];
      let bytes = 0,
        done = false;
      const finish = (err) => {
        if (!done) {
          done = true;
          cb(err);
        }
      };
      stream.on("error", () => finish(fail(451, "Retry later")));
      stream.on("data", (chunk) => {
        bytes += chunk.length;
        if (bytes <= limit) parts.push(chunk);
      });
      stream.on("end", () => {
        if (done) return;
        if (bytes > limit || stream.sizeExceeded)
          return finish(fail(552, "Report too large"));
        submit(session.envelope.rcptTo[0].address, Buffer.concat(parts)).then(
          (ok) => finish(ok ? null : fail(554, "Invalid report")),
          () => finish(fail(451, "Retry later")),
        );
      });
    },
  });
  smtp.server.maxConnections = 8;
  smtp.server.on("connection", (socket) => {
    const timer = setTimeout(() => socket.destroy(), 90000).unref();
    socket.once("close", () => clearTimeout(timer));
  });
  smtp.on("error", () => {});
  return smtp;
}
export function startBounce(env) {
  const smtp = receiver(
    env.EXIT_HOST,
    readFileSync("/run/bounce/tls.pem"),
    bridge(env.EXIT_HOST, env.BOUNCE_CONTROLLER),
  );
  setInterval(() => {
    try {
      const pem = readFileSync("/run/bounce/tls.pem");
      smtp.updateSecureContext({ cert: pem, key: pem });
    } catch {}
  }, 300000).unref();
  smtp.listen(2525, "0.0.0.0");
  return smtp;
}
