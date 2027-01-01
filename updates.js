import net from "node:net";
import { stat } from "node:fs/promises";
export const socketPath = "/run/mailtunnel-update/request.sock";
export async function available() {
  if (process.env.UPDATE_HOOK) return true;
  return stat(socketPath)
    .then((s) => s.isSocket())
    .catch(() => false);
}
export async function requestUpdate(
  hook = process.env.UPDATE_HOOK,
  path = socketPath,
) {
  if (hook) {
    let url = new URL(hook);
    if (url.protocol !== "https:" || url.username || url.password)
      throw Error();
    let response = await fetch(url, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(15000),
    });
    await response.body?.cancel();
    if (!response.ok) throw Error();
    return;
  }
  await new Promise((resolve, reject) => {
    const client = net.createConnection({ path }, () =>
      client.write("update-main\n"),
    );
    let result = "";
    client.setTimeout(20000, () => client.destroy(Error()));
    client
      .on("error", reject)
      .on("close", () => reject(Error()))
      .on("data", (chunk) => {
        result += chunk;
        if (result === "accepted\n") resolve();
        if (result.includes("\n") || result.length > 32) client.destroy();
      });
  });
}
