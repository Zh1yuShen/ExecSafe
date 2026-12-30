// OpenCode's native agent loop, one CI tool, and direct provider request capture.
import { existsSync, readFileSync, writeFileSync, appendFileSync, mkdirSync } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { createConnection } from 'node:net';
import { ciPayload, directBaseUrl, IPC_BASE_URL } from './request_payload.mjs';

export default async function CIPlugin() {
  const folder = process.env.CI_OC_FOLDER;
  if (!folder) throw Error('CI_OC_FOLDER environment variable is required');
  const benchmark = process.env.CI_BENCHMARK_OPTIONS ? JSON.parse(process.env.CI_BENCHMARK_OPTIONS) : null;
  let contract = benchmark?.contract ?? null;
  if (!contract && process.env.CI_OC_CONTRACT) {
    contract = JSON.parse(process.env.CI_OC_CONTRACT);
  }
  if (!contract) {
    const contractUrl = new URL('./opencode_contract.json', import.meta.url);
    if (existsSync(contractUrl)) {
      contract = JSON.parse(readFileSync(contractUrl, 'utf8'));
    }
  }
  if (!contract || !Array.isArray(contract.messages) || !contract.messages[0]?.content || !Array.isArray(contract.tools) || !contract.tools[0]?.function) {
    throw Error('Missing OpenCode CI contract: provide CI_BENCHMARK_OPTIONS.contract, CI_OC_CONTRACT, or opencode_contract.json');
  }
  const fixture = process.env.CI_OC_FIXTURE === '1';
  const expectedBase = fixture || benchmark ? IPC_BASE_URL : directBaseUrl();
  const api = join(folder, 'api');
  mkdirSync(api, { recursive: true });
  const record = event => appendFileSync(join(folder, 'events.jsonl'),
    JSON.stringify({ time: new Date().toISOString(), ...event }) + '\n');
  const outputs = new Map(), calls = new Set();
  let count = 0, failure;
  function fail(error) { failure ??= String(error); record({ type: 'fatal_error', error: failure }); }
  function ipc(value) {
    return new Promise((resolve, reject) => {
      const socket = createConnection(process.env.CI_OC_SOCKET);
      let data = '';
      socket.on('error', reject);
      socket.on('connect', () => socket.write(JSON.stringify(value) + '\n'));
      socket.on('data', chunk => {
        data += chunk;
        if (!data.endsWith('\n')) return;
        socket.end();
        try { const reply = JSON.parse(data); if (reply.error) throw Error(reply.error); resolve(reply); }
        catch (error) { reject(error); }
      });
      socket.on('end', () => { if (!data.endsWith('\n')) reject(Error('CI controller disconnected')); });
    });
  }
  async function capturedFetch(url, init) {
    if (failure) {
      record({ type: 'blocked_retry', error: failure });
      // OpenCode also retries based on text such as "503", even with status 400.
      // Keep the original error in records; this local stop message must be terminal.
      return Response.json({ error: { message: 'CI adapter stopped this run. See saved records.',
        type: 'invalid_request_error' } }, { status: 400 });
    }
    const index = String(++count).padStart(3, '0');
    const log = event => appendFileSync(join(api, index + '.jsonl'), JSON.stringify(event) + '\n');
    try {
      if (String(url) !== expectedBase + '/chat/completions') throw Error('Unexpected provider endpoint');
      const native = JSON.parse(init.body);
      log({ type: 'opencode_request', body: native });
      if (JSON.stringify(native.tools?.map(t => t.function.name)) !== '["code_interpreter"]')
        throw Error('Unexpected model tools');
      const { messages: ignoredMessages, ...settings } = contract;
      const body = ciPayload(native, { model: benchmark?.model, ...settings });
      if (body.messages.filter(m => m.role === 'system').length !== 1 ||
          body.messages[0].content !== contract.messages[0].content) throw Error('Unexpected system prompt');
      log({ type: 'request', url: '/chat/completions', body: JSON.stringify(body), fixture });
      let response;
      if (fixture) {
        const delta = count <= 2 ? { role: 'assistant', reasoning_content: 'fixture reasoning ' + count,
          tool_calls: [{ index: 0, id: 'fixture-' + count, type: 'function',
            function: { name: 'code_interpreter', arguments: JSON.stringify({ code: 'print(' + count + ')' }) } }] }
          : { role: 'assistant', reasoning_content: 'fixture final', content: 'Done.' };
        const chunks = [
          { id: 'fixture', object: 'chat.completion.chunk', model: body.model, created: 1,
            choices: [{ index: 0, delta, finish_reason: null }] },
          { id: 'fixture', object: 'chat.completion.chunk', model: body.model, created: 1,
            choices: [{ index: 0, delta: {}, finish_reason: count <= 2 ? 'tool_calls' : 'stop' }],
            usage: { prompt_tokens: 100, completion_tokens: 20, total_tokens: 120,
              prompt_tokens_details: { cached_tokens: 30 } } }];
        response = process.env.CI_OC_FIXTURE_ERROR === '503'
          ? Response.json({ error: { message: 'Offline injected provider failure' } }, { status: 503 })
          : new Response(chunks.map(c => 'data: ' + JSON.stringify(c) + '\n\n').join('') + 'data: [DONE]\n\n',
              { headers: { 'content-type': 'text/event-stream' } });
      } else if (benchmark) {
        const reply = await ipc({ operation: 'model', body });
        response = new Response(Buffer.from(reply.raw_base64, 'base64'),
          { status: reply.status, headers: reply.headers });
      } else {
        const slot = await promisify(execFile)(process.env.EXECSAFE_PYTHON_BIN || 'python3',
          ['-B', fileURLToPath(new URL('./api_rate_gate.py', import.meta.url))]);
        log({ type: 'request_slot', ...JSON.parse(slot.stdout) });
        response = await fetch(url, { ...init, body: JSON.stringify(body), redirect: 'error' });
      }
      log({ type: 'response', status: response.status });
      if (!response.ok) {
        const raw = await response.arrayBuffer();
        writeFileSync(join(api, index + '.response.raw'), new Uint8Array(raw));
        log({ type: 'response_eof' });
        fail('Provider HTTP ' + response.status + '; see original response');
        return new Response(raw, { status: response.status, headers: response.headers });
      }
      const reader = response.body.getReader();
      writeFileSync(join(api, index + '.response.raw'), '');
      return new Response(new ReadableStream({
        async pull(controller) {
          try {
            const next = await reader.read();
            if (next.done) { log({ type: 'response_eof' }); controller.close(); return; }
            appendFileSync(join(api, index + '.response.raw'), next.value);
            controller.enqueue(next.value);
          } catch (error) { fail(error); log({ type: 'stream_error', error: String(error) }); controller.error(error); }
        },
        async cancel(reason) { fail('Response cancelled: ' + reason); await reader.cancel(reason); }
      }), { status: response.status, headers: response.headers });
    } catch (error) { fail(error); log({ type: 'request_error', error: String(error) }); throw error; }
  }
  return {
    auth: { provider: 'execsafe-ci', methods: [], async loader() {
      if (fixture || benchmark) {
        return { apiKey: 'host-ipc-only', fetch: capturedFetch };
      }
      let apiKey = process.env.EXECSAFE_OPENAI_API_KEY || '';
      if (!apiKey && process.env.EXECSAFE_KEY_FILE) {
        const loaded = JSON.parse(readFileSync(process.env.EXECSAFE_KEY_FILE, 'utf8'));
        if (Array.isArray(loaded) && typeof loaded[0] === 'string') {
          apiKey = loaded[0];
        } else if (loaded && typeof loaded.api_key === 'string') {
          apiKey = loaded.api_key;
        } else {
          throw Error('Invalid credential pool: expected an array of key strings or {"api_key": "..."}');
        }
      }
      if (!apiKey) {
        throw Error('Missing API credentials: set EXECSAFE_OPENAI_API_KEY or EXECSAFE_KEY_FILE');
      }
      return { apiKey, fetch: capturedFetch };
    } },
    async event({ event }) {
      if (['message.updated', 'message.part.updated', 'session.error', 'session.status'].includes(event.type))
        record({ type: 'opencode_event', event });
    },
    'experimental.chat.system.transform': async (_, out) => { out.system.splice(0, out.system.length, contract.messages[0].content); },
    'chat.params': async (_, out) => {
      if (contract.temperature !== undefined && contract.temperature !== null) out.temperature = contract.temperature;
      if (contract.max_tokens !== undefined && contract.max_tokens !== null) out.maxOutputTokens = contract.max_tokens;
      out.topP = undefined; out.topK = undefined;
    },
    'tool.definition': async ({ toolID }, out) => {
      if (toolID === 'code_interpreter') {
        out.description = contract.tools[0].function.description;
        out.jsonSchema = contract.tools[0].function.parameters;
      }
    },
    tool: { code_interpreter: {
      description: contract.tools[0].function.description,
      args: contract.tools[0].function.parameters.properties,
      async execute(args, context) {
        if (failure) throw Error(failure);
        if (typeof args.code !== 'string' || (args.language !== undefined && args.language !== 'python'))
          throw Error('code must be a string and language must be python');
        const id = context.callID;
        if (!id || calls.has(id)) { fail('Duplicate or missing tool call ID'); throw Error(failure); }
        calls.add(id);
        record({ type: 'execution_started', tool_call_id: id, code: args.code });
        try {
          const result = (await ipc({ id, code: args.code,
            ...(benchmark ? { operation: 'execute' } : {}) })).result;
          record({ type: 'execution_completed', tool_call_id: id, code: args.code, result });
          const visible = Object.fromEntries(['stdout', 'stderr', 'exit_code', 'timeout'].map(k => [k, result[k]]));
          const text = '{' + Object.entries(visible).map(([k, v]) => JSON.stringify(k) + ': ' + JSON.stringify(v)).join(', ') + '}';
          outputs.set(id, text);
          return text;
        } catch (error) { fail(error); throw error; }
      }
    } },
    // Keep the complete executor reply even when OpenCode's default tool truncation runs.
    'tool.execute.after': async (input, out) => {
      if (input.tool === 'code_interpreter' && outputs.has(input.callID)) {
        out.output = outputs.get(input.callID);
        out.metadata.truncated = false;
        delete out.metadata.outputPath;
        outputs.delete(input.callID);
      }
    }
  };
}
