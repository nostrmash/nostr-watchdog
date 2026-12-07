function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export interface HeartbeatPayload {
  progress?: string;
  idle?: boolean;
  loopAt?: number;
}

export async function createHeartbeatRequest(input: {
  url: string;
  secret: string;
  payload: HeartbeatPayload;
  now?: number;
  nonce?: string;
}): Promise<{ url: string; method: "POST"; headers: Record<string, string>; body: string }> {
  const target = new URL(input.url);
  if (
    target.protocol !== "https:" ||
    target.search !== "" ||
    target.username !== "" ||
    target.password !== ""
  ) {
    throw new Error("heartbeat_url_invalid");
  }
  const { progress, idle, loopAt } = input.payload;
  const body = JSON.stringify({ progress, idle, loopAt });
  const encoder = new TextEncoder();
  const hash = await crypto.subtle.digest("SHA-256", encoder.encode(body));
  const timestamp = String(Math.floor((input.now ?? Date.now()) / 1000));
  const nonce = input.nonce ?? crypto.randomUUID().replace(/-/g, "");
  const canonical = [
    timestamp,
    nonce,
    "POST",
    target.pathname,
    bytesToHex(new Uint8Array(hash)),
  ].join("\n");
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(input.secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(canonical));
  return {
    url: target.toString(),
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-watchdog-timestamp": timestamp,
      "x-watchdog-nonce": nonce,
      "x-watchdog-signature": bytesToHex(new Uint8Array(signature)),
    },
    body,
  };
}
