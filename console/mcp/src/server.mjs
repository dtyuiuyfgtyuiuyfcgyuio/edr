// Read-only investigation MCP server over the EDR web console API.
//
// Only `read`-role console routes are exposed. No `/api/response/*`, no triage
// writes, and no playbook execution.

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ErrorCode,
  ListToolsRequestSchema,
  McpError,
} from "@modelcontextprotocol/sdk/types.js";

import { ConsoleError, clientFromEnvironment } from "./console-client.mjs";
import { TOOLS, buildHandlers } from "./tools.mjs";

const SERVER_NAME = "edr-console-investigation";
const SERVER_VERSION = "1.0.0";
const MAX_MESSAGE_BYTES = 4 * 1024 * 1024;
const MAX_TOOL_ERROR_CHARS = 1000;

const server = new Server(
  { name: SERVER_NAME, version: SERVER_VERSION },
  {
    capabilities: { tools: { listChanged: false } },
    instructions:
      "Read-only investigation over the EDR console. Cite case_id and incident_id in " +
      "answers. If incident or audit-chain results report an integrity failure, say the " +
      "data is untrusted instead of drawing conclusions from it.",
  },
);
const handlers = buildHandlers(clientFromEnvironment());

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args = {} } = request.params;
  const handler = handlers[name];
  if (!handler) {
    throw new McpError(ErrorCode.InvalidParams, "Unknown tool");
  }

  try {
    const value = await handler(args);
    return {
      content: [{ type: "text", text: JSON.stringify(value, null, 2) }],
      structuredContent: value,
      isError: false,
    };
  } catch (error) {
    // ConsoleClient errors omit the API key; clip downstream details to a
    // bounded size and return them through the CallToolResult path.
    const message = error instanceof ConsoleError
      ? error.message
      : error instanceof Error
        ? error.message
        : "Console query failed";
    return {
      content: [{ type: "text", text: message.slice(0, MAX_TOOL_ERROR_CHARS) }],
      isError: true,
    };
  }
});

server.onerror = (error) => {
  process.stderr.write(`MCP server error: ${error.message}\n`);
};

const transport = new StdioServerTransport(process.stdin, process.stdout, {
  maxBufferSize: MAX_MESSAGE_BYTES,
});
await server.connect(transport);
