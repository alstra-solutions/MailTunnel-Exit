import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import https from "node:https";
import { SMTPServer } from "smtp-server";
import { gate } from "./gate.js";
import { domain, lookup, safe } from "./dns.js";

const pending = new Set();
const limit = 24e6;
// Listmonk opens ten connections by default and drops a recipient on any
// refusal. Small messages proceed on every connection. Larger ones take turns,
// and waiting senders are paused by TCP, so memory use stays bounded.
const maxClients = 64;
const maxPeer = 32;
const small = 256 * 1024;
const large = gate(3);
const unavailable = () => failure(451, "4.3.0 Controller unavailable");
const failure = (responseCode, message) =>
  Object.assign(Error(message), { responseCode });

export function confirmSubmission(digest) {
  return typeof digest === "string" && pending.delete(digest);
}

export function submissionBridge(host, controller, request = https.request) {
  controller = domain(controller);
  return async (command) => {
    if (pending.size >= maxClients * 2) throw unavailable();
    const body = JSON.stringify({
      exit: host,
      nonce: randomBytes(32).toString("hex"),
      ...command,
    });
    const digest = createHash("sha256").update(body).digest("hex");
    pending.add(digest);
    try {
      const reply = await new Promise((resolve, reject) => {
        const req = request(
          {
            hostname: controller,
            agent: false,
            method: "POST",
            path: "/exit-submission",
            headers: {
              "content-type": "application/json",
              "content-length": Buffer.byteLength(body),
            },
            lookup(name, options, callback) {
              lookup(name, "A")
                .then((addresses) => {
                  if (!addresses.length || !addresses.every(safe))
                    throw Error();
                  if (options.all)
                    callback(
                      null,
                      addresses.map((address) => ({ address, family: 4 })),
                    );
                  else callback(null, addresses[0], 4);
                })
                .catch(callback);
            },
            signal: AbortSignal.timeout(90000),
          },
          async (res) => {
            try {
              if (res.statusCode !== 200) throw Error();
              let text = "";
              for await (const chunk of res) {
                text += chunk;
                if (text.length > 1024) throw Error();
              }
              resolve(JSON.parse(text));
            } catch (error) {
              res.destroy();
              reject(error);
            }
          },
        );
        req.on("error", reject).end(body);
      });
      if (
        pending.has(digest) ||
        !Number.isInteger(reply.code) ||
        typeof reply.message !== "string" ||
        /[\r\n]/.test(reply.message)
      )
        throw Error();
      return reply;
    } catch {
      throw unavailable();
    } finally {
      pending.delete(digest);
    }
  };
}

export function submissionListener(host, pem, secure, send, budget) {
  const limits = ["AUTH"];
  async function forward(command, session, fields = {}) {
    const result = await send({
      command,
      ip: session.remoteAddress,
      token: session.submissionToken,
      ...fields,
    });
    if (result.code >= 400 && result.code <= 599)
      throw failure(result.code, result.message);
    if (result.code !== 250) throw unavailable();
    return result;
  }
  const smtp = new SMTPServer({
    name: host,
    key: pem,
    cert: pem,
    secure,
    minVersion: "TLSv1.2",
    size: limit,
    logger: false,
    disableReverseLookup: true,
    lenientAddressParsing: true,
    hideDSN: true,
    hideSMTPUTF8: true,
    hideREQUIRETLS: true,
    hideENHANCEDSTATUSCODES: true,
    allowInsecureAuth: false,
    disabledCommands: secure ? ["STARTTLS"] : [],
    authMethods: ["PLAIN", "LOGIN"],
    socketTimeout: 300000,
    onConnect(session, cb) {
      if (!session.secure) session.disabledCommands = limits;
      if (budget.clients >= maxClients) return cb(failure(421, "4.3.2 Busy"));
      const clients = budget.peers.get(session.remoteAddress) || 0;
      if (clients >= maxPeer) return cb(failure(421, "4.7.0 Too many connections"));
      budget.peers.set(session.remoteAddress, clients + 1);
      budget.clients++;
      session.counted = true;
      cb();
    },
    onSecure(socket, session, cb) {
      session.disabledCommands = secure ? ["STARTTLS"] : [];
      cb();
    },
    onClose(session) {
      if (session.counted) {
        budget.clients--;
        const clients = budget.peers.get(session.remoteAddress);
        if (clients === 1) budget.peers.delete(session.remoteAddress);
        else budget.peers.set(session.remoteAddress, clients - 1);
      }
      if (session.submissionToken) forward("close", session).catch(() => {});
    },
    onAuth(auth, session, cb) {
      if (!session.secure) return cb(failure(538, "5.7.11 TLS required"));
      forward("auth", session, {
        username: auth.username,
        password: auth.password,
      }).then(({ token }) => {
        if (!/^[a-f0-9]{64}$/.test(token)) return cb(unavailable());
        session.submissionToken = token;
        cb(null, { user: auth.username });
      }, cb);
    },
    onMailFrom(address, session, cb) {
      if (!session.submissionToken)
        return cb(failure(530, "5.7.0 Authentication required"));
      forward("mail", session, { address }).then(() => cb(), cb);
    },
    onRcptTo(address, session, cb) {
      forward("rcpt", session, { address }).then(() => cb(), cb);
    },
    onData(stream, session, cb) {
      budget.data++;
      receiveData(stream, session, forward)
        .then(({ message }) => cb(null, message), cb)
        .finally(() => budget.data--);
    },
  });
  smtp.server.maxConnections = maxClients;
  smtp.on("error", () => {});
  return smtp;
}

async function receiveData(stream, session, forward) {
  let leave;
  try {
    const chunks = [];
    let size = 0;
    for await (const chunk of stream) {
      size += chunk.length;
      if (size > small && !leave) leave = await large();
      if (size <= limit) chunks.push(chunk);
    }
    if (stream.sizeExceeded || size > limit)
      throw failure(552, "5.3.4 Message too large");
    return await forward("data", session, {
      source: Buffer.concat(chunks, size).toString("base64"),
    });
  } catch (error) {
    throw error.responseCode ? error : unavailable();
  } finally {
    leave?.();
  }
}

export function startSubmission(host, controller, certificate) {
  const send = submissionBridge(host, controller);
  const budget = { clients: 0, data: 0, peers: new Map() };
  const pem = readFileSync(certificate);
  const servers = [true, false].map((secure) =>
    submissionListener(host, pem, secure, send, budget),
  );
  servers[0].listen(2465, "0.0.0.0");
  servers[1].listen(2587, "0.0.0.0");
  setInterval(() => {
    try {
      const pem = readFileSync(certificate);
      for (const smtp of servers)
        smtp.updateSecureContext({ cert: pem, key: pem });
    } catch {}
  }, 300000).unref();
  return servers;
}
