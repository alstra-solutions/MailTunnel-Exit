// A counting gate that makes callers wait their turn. Bulk senders such as
// Listmonk drop a recipient on any refusal, so waiting is safer than a 4xx.
export function gate(capacity) {
  let used = 0;
  const waiting = [];
  function next() {
    while (waiting.length && used + waiting[0].weight <= capacity) {
      const { weight, resolve } = waiting.shift();
      used += weight;
      resolve();
    }
  }
  return async function enter(weight = 1) {
    weight = Math.min(weight, capacity);
    await new Promise((resolve) => {
      waiting.push({ weight, resolve });
      next();
    });
    let open = true;
    return () => {
      if (open) used -= weight;
      open = false;
      next();
    };
  };
}
