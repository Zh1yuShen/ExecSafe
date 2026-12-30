// IPC clients use a placeholder. The parent process makes the provider request.
export const IPC_BASE_URL = "http://127.0.0.1:9/v1";

export function directBaseUrl() {
  const url = process.env.EXECSAFE_OPENAI_BASE_URL?.trim().replace(/\/+$/, "");
  if (!url) throw new Error("Set EXECSAFE_OPENAI_BASE_URL for direct model requests");
  return url;
}

export function ciPayload(payload, settings = {}) {
  if (settings.model && payload.model !== settings.model)
    throw new Error("Request model differs from the selected model");
  // Remove SDK defaults before applying the user's settings.
  const { max_completion_tokens, reasoning_effort, max_tokens, temperature, thinking, ...body } = payload;
  const messages = body.messages.map(message => Array.isArray(message.content) &&
    message.content.length === 1 && message.content[0].type === "text"
    ? { ...message, content: message.content[0].text } : message);
  const options = Object.fromEntries(Object.entries(settings).filter(([name, value]) =>
    value != null && !(name === "reasoning_effort" && value === "omit")));
  return { ...body, messages, parallel_tool_calls: false, tool_choice: "auto", ...options };
}
