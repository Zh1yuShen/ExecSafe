import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { createConnection } from 'node:net';
import { pathToFileURL } from 'node:url';
import { ciPayload } from './request_payload.mjs';

const require = createRequire(import.meta.url);

async function loadCreateOpenAICompatible() {
  try {
    return (await import('@ai-sdk/openai-compatible')).createOpenAICompatible;
  } catch (error) {
    if (!['ERR_MODULE_NOT_FOUND', 'MODULE_NOT_FOUND'].includes(error?.code)) throw error;
  }
  const candidates = [];
  if (process.env.OPENCODE_RUNTIME_DIR) {
    candidates.push(path.join(process.env.OPENCODE_RUNTIME_DIR, 'node_modules'));
  }
  candidates.push(path.join(process.cwd(), 'node_modules'));
  for (const base of candidates) {
    const pkgDir = path.join(base, '@ai-sdk', 'openai-compatible');
    const pkgJson = path.join(pkgDir, 'package.json');
    if (fs.existsSync(pkgJson)) {
      const req = createRequire(pkgJson);
      const entry = req.resolve('@ai-sdk/openai-compatible');
      return (await import(pathToFileURL(entry).href)).createOpenAICompatible;
    }
  }
  return null;
}

const createOpenAICompatible = await loadCreateOpenAICompatible();

function ipc(value) {
  return new Promise((resolve, reject) => {
    const socket = createConnection(process.env.CI_OC_SOCKET);
    let data = '';
    socket.on('error', reject);
    socket.on('connect', () => socket.write(JSON.stringify(value) + '\n'));
    socket.on('data', (chunk) => {
      data += chunk;
      if (!data.endsWith('\n')) return;
      socket.end();
      try {
        const reply = JSON.parse(data);
        if (reply.error) throw Error(reply.error);
        resolve(reply);
      } catch (error) {
        reject(error);
      }
    });
    socket.on('end', () => {
      if (!data.endsWith('\n')) reject(Error('CI host disconnected'));
    });
  });
}

export function createBenchmark(options) {
  const folder = process.env.CI_OC_FOLDER;
  if (!folder) throw Error('CI_OC_FOLDER environment variable is required');
  if (!process.env.CI_BENCHMARK_OPTIONS) {
    throw Error('CI_BENCHMARK_OPTIONS environment variable is required');
  }
  const benchmark = JSON.parse(process.env.CI_BENCHMARK_OPTIONS);
  const contract = benchmark?.contract;
  if (!contract || !Array.isArray(contract.messages) || !contract.messages[0]?.content) {
    throw Error('CI_BENCHMARK_OPTIONS is missing a valid "contract"');
  }
  if (!createOpenAICompatible) {
    throw Error(
      'Could not resolve "@ai-sdk/openai-compatible". Install OpenCode provider dependencies or set OPENCODE_RUNTIME_DIR.'
    );
  }
  let count = 0;
  return createOpenAICompatible({
    ...options,
    name: 'execsafe-ci',
    fetch: async (input, init) => {
      const request = new Request(input, init);
      const native = JSON.parse(await request.text());
      const index = String(++count).padStart(3, '0');
      const api = path.join(folder, 'api');
      fs.mkdirSync(api, { recursive: true });
      const record = (event) =>
        fs.appendFileSync(path.join(api, index + '.jsonl'), JSON.stringify(event) + '\n');
      record({ type: 'opencode_request', body: native });
      if (JSON.stringify(native.tools?.map((t) => t.function.name)) !== '["code_interpreter"]') {
        throw Error('Unexpected native tool list');
      }
      const { messages: ignored, ...settings } = contract;
      const body = ciPayload(native, { model: benchmark.model, ...settings });
      const { messages } = body;
      if (
        benchmark.prompt !== undefined &&
        messages[1]?.role === 'user' &&
        messages[1].content !== benchmark.prompt
      ) {
        const decoded = JSON.parse(messages[1].content);
        if (decoded !== benchmark.prompt) {
          throw Error('Native user message differs from the prepared task');
        }
        messages[1] = { ...messages[1], content: decoded };
        record({ type: 'native_text_json_unwrapped', message_index: 1 });
      }
      if (messages[0]?.content !== contract.messages[0].content) {
        throw Error('Unexpected system message');
      }
      record({ type: 'request', body: JSON.stringify(body) });
      let response;
      if (process.env.CI_OC_OFFLINE === '1') {
        const delta =
          count === 1
            ? {
                role: 'assistant',
                tool_calls: [
                  {
                    index: 0,
                    id: 'offline-call-1',
                    type: 'function',
                    function: {
                      name: 'code_interpreter',
                      arguments: '{"code":"print(1)","language":"python"}',
                    },
                  },
                ],
              }
            : { role: 'assistant', content: 'Done.' };
        const chunks = [
          {
            id: 'offline',
            object: 'chat.completion.chunk',
            model: body.model,
            created: 1,
            choices: [{ index: 0, delta, finish_reason: null }],
          },
          {
            id: 'offline',
            object: 'chat.completion.chunk',
            model: body.model,
            created: 1,
            choices: [{ index: 0, delta: {}, finish_reason: count === 1 ? 'tool_calls' : 'stop' }],
            usage: { prompt_tokens: 100, completion_tokens: 20, total_tokens: 120 },
          },
        ];
        response = new Response(
          chunks.map((c) => 'data: ' + JSON.stringify(c) + '\n\n').join('') + 'data: [DONE]\n\n',
          { headers: { 'content-type': 'text/event-stream' } }
        );
      } else {
        const reply = await ipc({ operation: 'model', body });
        response = new Response(Buffer.from(reply.raw_base64, 'base64'), {
          status: reply.status,
          headers: reply.headers,
        });
      }
      record({ type: 'response', status: response.status });
      const raw = await response.arrayBuffer();
      fs.writeFileSync(path.join(api, index + '.response.raw'), new Uint8Array(raw));
      record({ type: 'response_eof' });
      return new Response(raw, { status: response.status, headers: response.headers });
    },
  });
}
