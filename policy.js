import { lookup, domain, safe, mx } from "./dns.js";
import https from "node:https";
import tls from "node:tls";
import { createHash, X509Certificate } from "node:crypto";
export function parsePolicy(body) {
  let policy = { mx: [] };
  for (let line of body.split(/\r?\n/)) {
    if (!line.trim()) continue;
    let match = line.match(/^([a-zA-Z_]+):\s*(.+?)\s*$/);
    if (!match) throw Error("Invalid STS field");
    let [, key, value] = match;
    if (key === "mx") {
      domain(value.replace(/^\*\./, ""));
      policy.mx.push(value.toLowerCase());
    } else if (["mode", "version", "max_age"].includes(key)) {
      if (Object.hasOwn(policy, key)) throw Error("Duplicate STS field");
      policy[key] = value;
    }
  }
  if (
    policy.version !== "STSv1" ||
    !["enforce", "testing", "none"].includes(policy.mode) ||
    !/^\d{1,10}$/.test(policy.max_age) ||
    (policy.mode !== "none" && !policy.mx.length)
  )
    throw Error("Invalid STS policy");
  return policy;
}
export function matches(host, pattern) {
  if (pattern.startsWith("*."))
    return host.split(".").slice(1).join(".") === pattern.slice(2);
  return host === pattern;
}
async function fetchPolicy(name) {
  let host = domain("mta-sts." + name);
  let [address] = await lookup(host, "A");
  if (!safe(address)) throw Error();
  return new Promise((resolve, reject) => {
    https
      .get(
        {
          host: address,
          servername: host,
          headers: { host },
          path: "/.well-known/mta-sts.txt",
          signal: AbortSignal.timeout(10000),
        },
        (response) => {
          if (response.statusCode !== 200) {
            response.destroy();
            return reject(Error());
          }
          let text = "";
          response
            .on("error", reject)
            .on("data", (chunk) => {
              text += chunk;
              if (text.length > 65536) response.destroy(Error());
            })
            .on("end", () => resolve(text));
        },
      )
      .on("error", reject);
  });
}
let cache = new Map();
async function optional(name, type) {
  try {
    return await lookup(name, type);
  } catch (e) {
    if (e.message === "NXDOMAIN") return [];
    throw e;
  }
}
async function sts(name) {
  let cached = cache.get(name);
  if (cached?.until < Date.now()) {
    cache.delete(name);
    cached = null;
  }
  try {
    let records = (await optional("_mta-sts." + name, "TXT")).filter((s) =>
      s.startsWith("v=STSv1;"),
    );
    if (!records.length) return cached?.policy;
    if (
      records.length !== 1 ||
      !/^v=STSv1;\s*id=[a-zA-Z0-9]{1,32}(?:;|$)/.test(records[0])
    )
      throw Error();
    if (cached?.id === records[0]) return cached.policy;
    let policy = parsePolicy(await fetchPolicy(name));
    cache.set(name, {
      policy,
      id: records[0],
      until: Date.now() + Math.min(Number(policy.max_age), 31557600) * 1000,
    });
    return policy;
  } catch (e) {
    if (cached) return cached.policy;
    throw e;
  }
}
export function verifyPins(host, peer, pins) {
  let error = tls.checkServerIdentity(host, peer);
  if (error || !pins.length) return error;
  const spki = new X509Certificate(peer.raw).publicKey.export({
    format: "der",
    type: "spki",
  });
  for (let { usage, selector, matchingType, certificate } of pins) {
    if (
      ![1, 3].includes(usage) ||
      ![0, 1].includes(selector) ||
      ![0, 1, 2].includes(matchingType)
    )
      continue;
    let data = selector === 1 ? spki : peer.raw;
    if (matchingType)
      data = createHash(matchingType === 1 ? "sha256" : "sha512")
        .update(data)
        .digest();
    if (data.equals(certificate)) return;
  }
  return Error("No matching authenticated leaf association");
}
export async function policyRoutes(name) {
  let routes = await mx(name);
  let policy = await sts(name);
  if (policy?.mode === "enforce")
    routes = routes.filter((r) =>
      policy.mx.some((pattern) => matches(r.host, pattern)),
    );
  if (!routes.length) throw Error("STS policy excludes MX");
  let route = routes[0];
  let pins = await optional("_25._tcp." + route.host, "TLSA");
  return [{ ...route, pins }];
}
