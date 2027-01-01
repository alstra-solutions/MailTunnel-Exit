import nodemailer from "nodemailer";
import { policyRoutes, verifyPins } from "./policy.js";
export async function deliver(
  { to, from, raw, attempt = 1 },
  name,
  resolve = policyRoutes,
  options = {},
) {
  let route;
  try {
    [route] = await resolve(to.split("@")[1], attempt);
  } catch {
    return { state: "blocked" };
  }

  const transport = nodemailer.createTransport({
    name,
    host: route.address,
    port: 25,
    requireTLS: true,
    tls: {
      servername: route.host,
      rejectUnauthorized: true,
      minVersion: "TLSv1.2",
      checkServerIdentity: (host, peer) =>
        verifyPins(host, peer, route.pins || []),
    },
    connectionTimeout: 15000,
    greetingTimeout: 300000,
    socketTimeout: 600000,
    logger: false,
    debug: false,
    ...options,
  });
  try {
    await transport.sendMail({
      envelope: { to: [to], from },
      raw: Buffer.from(raw, "base64"),
    });
    return { state: "accepted", code: 250 };
  } catch (e) {
    const code = e.responseCode,
      status = e.response?.match(/^\d{3}[ -]([45]\.\d+\.\d+)/)?.[1];
    if (code >= 500 && code < 600)
      return { state: "failed", code, status, stage: e.command };
    if (code >= 400 && code < 500)
      return {
        state: status?.startsWith("4.7.") ? "blocked" : "deferred",
        code,
        status,
      };
    if (
      e.command === "CONN" &&
      ["ECONNECTION", "ETIMEDOUT"].includes(e.code) &&
      e.syscall === "connect"
    )
      return { state: "deferred" };
    return { state: "unknown" };
  } finally {
    transport.close();
  }
}
