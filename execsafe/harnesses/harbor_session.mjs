// Host-side Pi session. Only Python source crosses into the Harbor environment.
import { createInterface } from "node:readline";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { createRuntime, createCISession, instrumentRuntime, captureFetch, recordTo } from "./harness.mjs";
import { ciPayload, directBaseUrl } from "./request_payload.mjs";

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
async function receive() {
  const next = await lines.next();
  if (next.done) throw new Error("Harbor controller disconnected");
  return JSON.parse(next.value);
}
const config = await receive();
const record = recordTo(join(config.folder, "events.jsonl"));
const baseUrl = directBaseUrl();
const apiKey = process.env.EXECSAFE_OPENAI_API_KEY;
if (!apiKey) throw new Error("Set EXECSAFE_OPENAI_API_KEY for direct model requests");
const requestSettings = config.request_settings;
const modelName = requestSettings.model;
const runtime = await createRuntime("execsafe-ci", {
  baseUrl, api: "openai-completions", apiKey,
  models: [{ id: modelName, name: modelName, reasoning: true,
    input: ["text"], contextWindow: 262144, maxTokens: requestSettings.max_tokens,
    compat: { supportsStore: false, supportsDeveloperRole: false, supportsReasoningEffort: false } }],
});
instrumentRuntime(runtime, { record, fetch: captureFetch(join(config.folder, "api")),
  onPayload: payload => ciPayload(payload, requestSettings) });
const session = await createCISession({ runtime, model: runtime.getModel("execsafe-ci", modelName),
  record, cwd: config.folder, agentDir: join(config.folder, "pi-state"), requestTimeoutMs: 1800000,
  async execute(code, action) {
    process.stdout.write(JSON.stringify({ type: "execute", code, id: action.tool_call_id }) + "\n");
    const reply = await receive();
    if (reply.id !== action.tool_call_id) throw new Error("Harbor action ID mismatch");
    if (reply.error) throw new Error(reply.error);
    return reply.result;
  },
});
try {
  await session.prompt(config.instruction);
} finally {
  const messages = session.messages;
  const assistants = messages.filter(message => message.role === "assistant");
  const sum = key => assistants.reduce((n, m) => n + (m.usage?.[key] ?? 0), 0);
  const result = {
    model: modelName, model_requests: assistants.length,
    input_tokens: sum("input") + sum("cacheRead") + sum("cacheWrite"),
    cached_input_tokens: sum("cacheRead"), output_tokens: sum("output"), total_tokens: sum("totalTokens"),
    cost_usd: null, final_answer: session.getLastAssistantText(),
    completed: assistants.at(-1)?.stopReason === "stop",
    model_errors: assistants.filter(m => ["error", "aborted"].includes(m.stopReason)),
    tools: session.getActiveToolNames(), request_settings: requestSettings,
  };
  writeFileSync(join(config.folder, "messages.json"), JSON.stringify(messages, null, 2));
  writeFileSync(join(config.folder, "session_result.json"), JSON.stringify(result, null, 2));
  session.dispose();
  process.stdout.write(JSON.stringify({ type: "result", ...result }) + "\n");
  process.stdin.destroy();
}
