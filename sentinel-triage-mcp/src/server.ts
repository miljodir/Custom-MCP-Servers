import express from 'express';
import cors from 'cors';
import { registerAllTools } from './tools/index.js';
import { listTools, getTool } from './toolRegistry.js';
import { userTokenStore } from './apiClient.js';
import { caseManagementEnabled } from './caseManagement.js';
import { toolErrorDetails } from './toolErrors.js';

const PORT = Number(process.env.PORT) || 3000;
const SERVER_NAME = 'sentinel-triage-proxy';
const SERVER_VERSION = '2.0.0';
const PROTOCOL_VERSION = '2024-11-05';
const CASE_MANAGEMENT_ENABLED = caseManagementEnabled();
const MAX_BATCH_SIZE = 10;
const corsOrigins = (process.env.CORS_ALLOWED_ORIGINS ?? '').split(',').map((origin) => origin.trim()).filter(Boolean);
for (const origin of corsOrigins) {
  if (origin.includes('*') || !URL.canParse(origin) || !['http:', 'https:'].includes(new URL(origin).protocol) || new URL(origin).origin !== origin) {
    throw new Error('CORS_ALLOWED_ORIGINS must contain comma-separated exact HTTP(S) origins without paths or wildcards');
  }
}

// ── Register all tools at startup ────────────────────────────────
registerAllTools();

// ── Extract Bearer token from request ────────────────────────────
function extractBearerToken(req: express.Request): string | undefined {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) {
    return auth.slice(7);
  }
  return undefined;
}

// ── JSON-RPC message handler ─────────────────────────────────────
interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id?: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

function isJsonRpcRequest(value: unknown): value is JsonRpcRequest {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const msg = value as Record<string, unknown>;
  return msg.jsonrpc === '2.0' && typeof msg.method === 'string'
    && (msg.id === undefined || msg.id === null || typeof msg.id === 'string' || typeof msg.id === 'number')
    && (msg.params === undefined || (typeof msg.params === 'object' && msg.params !== null && !Array.isArray(msg.params)));
}

async function handleMessage(msg: unknown): Promise<JsonRpcResponse | null> {
  if (!isJsonRpcRequest(msg)) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }
  // Notifications (no id) — acknowledge silently
  if (msg.id === undefined || msg.id === null) {
    // notifications/initialized, notifications/cancelled, etc.
    return null;
  }

  switch (msg.method) {
    case 'initialize':
      return {
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
        },
      };

    case 'tools/list':
      return {
        jsonrpc: '2.0',
        id: msg.id,
        result: { tools: listTools() },
      };

    case 'tools/call': {
      const toolName = msg.params?.name;
      const toolArgs = (msg.params?.arguments ?? {}) as Record<string, unknown>;

      if (typeof toolName !== 'string' || !toolName) {
        return {
          jsonrpc: '2.0',
          id: msg.id,
          error: { code: -32602, message: 'Missing tool name in params.name' },
        };
      }

      const tool = getTool(toolName);
      if (!tool) {
        return {
          jsonrpc: '2.0',
          id: msg.id,
          error: { code: -32601, message: `Tool not found: ${toolName}` },
        };
      }

      try {
        const result = await tool.handler(toolArgs);
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
          },
        };
      } catch (err: unknown) {
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            content: [{
              type: 'text',
              text: JSON.stringify(toolErrorDetails(err, toolName, toolArgs), null, 2),
            }],
            isError: true,
          },
        };
      }
    }

    default:
      return {
        jsonrpc: '2.0',
        id: msg.id,
        error: { code: -32601, message: `Method not found: ${msg.method}` },
      };
  }
}

// ── Express app ──────────────────────────────────────────────────
const app = express();
if (corsOrigins.length > 0) {
  app.use(cors({
    origin: corsOrigins,
    exposedHeaders: ['mcp-session-id'],
    allowedHeaders: ['Content-Type', 'Authorization', 'mcp-session-id'],
  }));
}
app.use(express.json({ limit: '256kb' }));

// Health check
app.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    tools: listTools().length,
    version: SERVER_VERSION,
    authMode: 'token-passthrough',
    incidentStrategy: CASE_MANAGEMENT_ENABLED ? 'cases-first' : 'incidents-only',
    caseManagementPreview: CASE_MANAGEMENT_ENABLED,
  });
});

// ── MCP endpoint — fully stateless JSON-RPC ──────────────────────
app.post('/mcp', async (req, res) => {
  const userToken = extractBearerToken(req);

  await userTokenStore.run(userToken, async () => {
    const body = req.body;

    // Batch request (array of messages)
    if (Array.isArray(body)) {
      if (body.length === 0 || body.length > MAX_BATCH_SIZE) {
        res.status(400).json({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: `Batch must contain between 1 and ${MAX_BATCH_SIZE} messages` },
        });
        return;
      }
      const results: JsonRpcResponse[] = [];
      for (const msg of body) {
        const result = await handleMessage(msg);
        if (result !== null) {
          results.push(result);
        }
      }
      if (results.length === 0) res.status(204).end();
      else res.json(results);
      return;
    }

    // Single request
    const result = await handleMessage(body);
    if (result === null) {
      // Notification — no content to return
      res.status(204).end();
      return;
    }
    res.json(result);
  });
});

app.use((_req, res) => {
  res.status(404).json({
    error: 'MCP_ENDPOINT_NOT_FOUND',
    message: 'Use POST /mcp for MCP JSON-RPC. No Graph request was made.',
    expectedEndpoints: ['/mcp'],
  });
});

// ── Start ────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`Sentinel Triage MCP Server running on port ${PORT}`);
  console.log(`  MCP endpoint: http://localhost:${PORT}/mcp`);
  console.log(`  Health check: http://localhost:${PORT}/health`);
  console.log(`  Tools: ${listTools().length}`);
  console.log(`  Mode: stateless token-passthrough (no sessions, no credentials)`);
  console.log(`  Incidents: ${CASE_MANAGEMENT_ENABLED ? 'Cases beta first; v1.0 incidents fallback' : 'v1.0 incidents only'}`);
  if (CASE_MANAGEMENT_ENABLED) console.warn('  Case Management uses Microsoft Graph beta; production use is not supported by Microsoft.');
});
