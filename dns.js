import tls from "node:tls";
import dns from "dns-packet";
import ip from "ipaddr.js";
export function domain(name) {
  if (
    typeof name !== "string" ||
    name.length > 253 ||
    !/^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(name)
  )
    throw Error("Invalid domain");
  return name.toLowerCase();
}
export function safe(addr) {
  return (
    ip.isValid(addr) &&
    ip.parse(addr).range() === "unicast" &&
    (!addr.includes(":") || /^[23]/i.test(addr))
  );
}
function dot(name, type, host, servername) {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0),
      query = dns.encode({
        type: "query",
        id: 42,
        flags: dns.RECURSION_DESIRED | 0x20,
        questions: [{ name, type }],
      });
    const socket = tls.connect({ host, port: 853, servername }, () => {
      let len = Buffer.alloc(2);
      len.writeUInt16BE(query.length);
      socket.write(Buffer.concat([len, query]));
    });
    socket.setTimeout(4500, () => socket.destroy());
    socket
      .on("error", reject)
      .on("close", () => reject(Error("Resolver unavailable")))
      .on("data", (data) => {
        buffer = Buffer.concat([buffer, data]);
        if (buffer.length < 2 || buffer.length < 2 + buffer.readUInt16BE())
          return;
        socket.destroy();
        try {
          let r = dns.decode(buffer.subarray(2));
          if (
            r.id !== 42 ||
            r.type !== "response" ||
            r.flag_tc ||
            r.rcode !== "NOERROR" ||
            r.questions[0]?.name.toLowerCase() !== name ||
            r.questions[0]?.type !== type
          )
            throw Error(r.rcode);
          if (type === "TLSA" && !r.flag_ad) return resolve([]);
          resolve(
            r.answers.filter(
              (a) => a.name.toLowerCase() === name && a.type === type,
            ),
          );
        } catch (e) {
          reject(e);
        }
      });
  });
}
let cache = new Map();
export async function lookup(name, type) {
  name = name.toLowerCase();
  let key = name + " " + type,
    hit = cache.get(key);
  if (hit?.until > Date.now()) return hit.data;
  let rows = await dot(name, type, "9.9.9.9", "dns.quad9.net").catch((e) => {
    if (e.message === "NXDOMAIN") throw e;
    return dot(name, type, "1.1.1.2", "security.cloudflare-dns.com");
  });
  let data = rows.map((r) => (type === "TXT" ? r.data.join("") : r.data));
  if (cache.size > 5000) cache.clear();
  cache.set(key, {
    data,
    until: Date.now() + 1000 * Math.min(300, ...rows.map((r) => r.ttl)),
  });
  return data;
}
export async function mx(name, get = lookup) {
  let records = await get(domain(name), "MX");
  if (!records.length || records.some((r) => !r.exchange || r.exchange === "."))
    throw Error("Missing or null MX");
  let routes = [];
  for (let r of records
    .sort((a, b) => a.preference - b.preference)
    .slice(0, 5)) {
    let host = domain(r.exchange);
    let addresses = [...(await get(host, "A")), ...(await get(host, "AAAA"))];
    if (!addresses.every(safe)) throw Error("Forbidden address");
    for (let address of addresses) routes.push({ host, address });
  }
  if (!routes.length) throw Error("No route");
  return routes;
}
