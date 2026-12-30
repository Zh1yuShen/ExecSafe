// Native Pi session using the existing benchmark transport over host-only IPC.
import { createConnection } from 'node:net';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createRuntime, createCISession, instrumentRuntime, captureFetch, recordTo } from './harness.mjs';
import { ciPayload, IPC_BASE_URL } from './request_payload.mjs';

const options = JSON.parse(process.env.CI_BENCHMARK_OPTIONS);
const folder = process.env.CI_BENCHMARK_FOLDER;
const { messages, ...settings } = options.contract;
const prompt = await new Promise((resolve, reject) => {
  let text = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', chunk => { text += chunk; });
  process.stdin.on('end', () => resolve(text));
  process.stdin.on('error', reject);
});
function ipc(value) {
  return new Promise((resolve, reject) => {
    const socket = createConnection(process.env.CI_BENCHMARK_SOCKET);
    let data = '';
    socket.on('error', reject);
    socket.on('connect', () => socket.end(JSON.stringify(value) + '\n'));
    socket.on('data', chunk => { data += chunk; });
    socket.on('end', () => {
      try {
        const reply = JSON.parse(data);
        if (reply.error) throw Error(reply.error);
        resolve(reply);
      } catch (error) { reject(error); }
    });
  });
}
const runtime = await createRuntime('execsafe-ci', {
  baseUrl: IPC_BASE_URL, api: 'openai-completions', apiKey: 'host-ipc-only',
  models: [{ id: options.model, name: options.model, reasoning: true, input: ['text'],
    contextWindow: 262144, maxTokens: settings.max_tokens,
    compat: { supportsStore: false, supportsDeveloperRole: false, supportsReasoningEffort: false } }],
});
const record = recordTo(join(folder, 'events.jsonl'));
instrumentRuntime(runtime, { record,
  fetch: captureFetch(join(folder, 'api'), async request => {
    const reply = await ipc({ operation: 'model', body: JSON.parse(await request.text()) });
    return new Response(Buffer.from(reply.raw_base64, 'base64'),
      { status: reply.status, headers: reply.headers });
  }), onPayload: payload => ciPayload(payload, settings) });
const session = await createCISession({ runtime, model: runtime.getModel('execsafe-ci', options.model),
  record, cwd: folder, agentDir: join(folder, 'pi-state'),
  requestTimeoutMs: options.api_timeout_seconds * 1000,
  async execute(code, action) {
    return (await ipc({ operation: 'execute', code, id: action.tool_call_id })).result;
  },
});
try {
  await session.prompt(prompt);
} finally {
  writeFileSync(join(folder, 'messages.json'), JSON.stringify(session.messages, null, 2));
  writeFileSync(join(folder, 'session_result.json'), JSON.stringify({
    model: options.model, completed: session.messages.filter(m => m.role === 'assistant').at(-1)?.stopReason === 'stop',
    final_answer: session.getLastAssistantText(), tools: session.getActiveToolNames(),
    transport: 'existing-benchmark-api-client-via-host-IPC',
  }, null, 2));
  session.dispose();
}
