import * as core from "@actions/core";
import * as https from "https";
import { URL } from "url";

type Json = Record<string, unknown> | null;

type BrainiacResponse = {
  status: number;
  headers: NodeJS.Dict<string | string[] | undefined>;
  json: Json;
  text: string;
};

function requestJson(method: string, urlStr: string, opts: { headers?: Record<string, string>; body?: unknown } = {}): Promise<BrainiacResponse> {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const data = opts.body == null ? null : Buffer.from(JSON.stringify(opts.body));
    const req = https.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        path: `${u.pathname}${u.search}`,
        method,
        headers: {
          accept: "application/json",
          "user-agent": "brainiac-github-action",
          ...(data ? { "content-type": "application/json", "content-length": String(data.length) } : {}),
          ...(opts.headers || {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json: Json = null;
          try {
            json = text ? (JSON.parse(text) as Json) : null;
          } catch {
            json = { raw: text };
          }
          resolve({ status: res.statusCode || 0, headers: res.headers, json, text });
        });
      },
    );
    req.on("error", reject);
    if (data) req.write(data);
    req.end();
  });
}

function outOfUseMessage(status: number, json: Json, text: string): string[] {
  const blob = `${json ? JSON.stringify(json) : ""} ${text || ""}`.toLowerCase();
  const looksQuota = /quota|credit|free plan|rate limit|too many requests|monthly|out of|exhausted/.test(blob) || status === 429 || status === 402;
  if (!looksQuota && status !== 402 && status !== 429) return [];
  return [
    "BRAINIAC: out of use / quota or payment required.",
    "Self-serve: https://www.brainiac.software/pricing",
  ];
}

async function brainiacPost(path: string, body: unknown, apiKey: string): Promise<BrainiacResponse> {
  const base = (core.getInput("api-base") || "https://www.brainiac.software").replace(/\/$/, "");
  const headers: Record<string, string> = {};
  if (apiKey) headers.authorization = `Bearer ${apiKey}`;
  return requestJson("POST", `${base}${path}`, { headers, body });
}

const NAME = "BRAINIAC Wallet Security Address";
const DOCS = "https://www.brainiac.software/api/wallet-intelligence/security-address";
const MARKER = "<!-- brainiac-wallet-security-address -->";

function isRisky(json: Json): boolean {
  if (!json || typeof json !== "object") return false;
  const o = json as Record<string, unknown>;
  if (o.malicious === true || o.risky === true || o.risk === true) return true;
  if (typeof o.riskLevel === "string" && /high|critical|malicious|severe/i.test(o.riskLevel)) return true;
  if (typeof o.status === "string" && /risk|malicious|unsafe|blacklist/i.test(o.status)) return true;
  return false;
}

async function run(): Promise<void> {
  const apiKey = core.getInput("api-key") || process.env.BRAINIAC_API_KEY || "";
  const walletAddress = core.getInput("wallet-address");
  const failOnRisk = (core.getInput("fail-on-risk") || "true").toLowerCase() === "true";
  if (!walletAddress) {
    core.setFailed("wallet-address is required");
    return;
  }
  const res = await brainiacPost("/api/v1/wallet-intelligence/security/address", { walletAddress }, apiKey);
  core.setOutput("status", String(res.status));
  const risky = isRisky(res.json);
  core.setOutput("risky", String(risky));
  const out = outOfUseMessage(res.status, res.json, res.text);
  if (out.length) {
    for (const line of out) core.warning(line);
    await core.summary.addRaw(["## BRAINIAC Wallet Security Address", "", ...out.map((l) => `- ${l}`)].join("\n"), true).write();
    core.setFailed(`brainiac-wallet-security-address: HTTP ${res.status} (out of use)`);
    return;
  }
  if (res.status < 200 || res.status >= 300) {
    core.setFailed(`BRAINIAC error HTTP ${res.status}: ${res.text.slice(0, 500)}`);
    return;
  }
  await core.summary
    .addRaw(
      [
        MARKER,
        `# ${NAME}`,
        "",
        `walletAddress: \`${walletAddress}\``,
        `risky: **${risky}**`,
        "",
        "```json",
        JSON.stringify(res.json, null, 2).slice(0, 4000),
        "```",
        "",
        `Docs: ${DOCS}`,
      ].join("\n"),
      true,
    )
    .write();
  if (risky) {
    core.warning(`Wallet security risk for ${walletAddress}`);
    if (failOnRisk) core.setFailed("brainiac-wallet-security-address: risk reported");
  } else {
    core.info("No wallet security risk flagged.");
  }
}

run().catch((err) => core.setFailed(err instanceof Error ? err.message : String(err)));
