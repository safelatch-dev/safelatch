import {
  handlePreToolUsePayload,
  handleSessionStartPayload,
  type HookInputPayload,
} from "./handler.js";
import { handleHostPreToolUse, hookFailureResponse } from "./protocol.js";

interface StdinReadResult {
  raw: string;
  timedOut: boolean;
  readError?: string;
}

function readStdinWithTimeout(timeoutMs: number): Promise<StdinReadResult> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let settled = false;
    const finish = (res: StdinReadResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(res);
    };
    const timer = setTimeout(() => finish({ raw: "", timedOut: true, readError: "stdin timeout" }), timeoutMs);
    process.stdin.on("data", (chunk: Buffer | string) => {
      chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
    });
    process.stdin.on("error", (err) => finish({ raw: "", timedOut: false, readError: String(err) }));
    process.stdin.on("end", () =>
      finish({ raw: Buffer.concat(chunks).toString("utf8"), timedOut: false }),
    );
  });
}

async function runCliHook(): Promise<void> {
  const mode = process.argv[2] ?? "pre-tool-use";
  const { raw, timedOut, readError } = await readStdinWithTimeout(3500);
  let payload: HookInputPayload = {};
  let parseError = readError;

  if (!parseError && !timedOut && raw.trim()) {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        payload = parsed as HookInputPayload;
      } else {
        parseError = "Hook stdin payload is not a JSON object";
      }
    } catch (err) {
      parseError = `Malformed hook JSON stdin: ${String(err)}`;
    }
  } else if (!parseError && mode !== "session-start" && !raw.trim()) {
    parseError = `Empty ${mode} stdin payload`;
  }

  const out =
    mode === "session-start"
      ? handleSessionStartPayload(payload, { parseError })
      : parseError
        ? mode === "pre-tool-use" ? handlePreToolUsePayload(payload, { parseError }) : hookFailureResponse(mode, parseError)
        : handleHostPreToolUse(payload as Record<string, unknown>, {
            mode,
            entrypoint: process.argv[1],
            protectedPaths: process.argv[3] ? [process.argv[3]] : [],
          });

  process.stdout.write(`${JSON.stringify(out)}\n`, () => {
    process.exit(0);
  });
}

void runCliHook();
