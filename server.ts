import 'dotenv/config';
import express from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import { analyzeMemoryCandidate, MITRE_CATALOG } from './server/detectionEngine.ts';
import { ForensicStore, forensicStore } from './server/forensicStore.ts';
import type { AnalyzeRequestPayload } from './src/types/siem.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const ALLOWED_AGENT_FILES: Record<string, { relPath: string; filename: string }> = {
  'rust-lib': {
    relPath: 'agents/rust-sensor/src/lib.rs',
    filename: 'spaiware_sensor_lib.rs',
  },
  'rust-main': {
    relPath: 'agents/rust-sensor/src/main.rs',
    filename: 'spaiware_sensor_main.rs',
  },
  'rust-cargo': {
    relPath: 'agents/rust-sensor/Cargo.toml',
    filename: 'Cargo.toml',
  },
  'python-plugin': {
    relPath: 'agents/python-sdk/spaiware_shield/middleware.py',
    filename: 'spaiware_shield_middleware.py',
  },
  'python-init': {
    relPath: 'agents/python-sdk/spaiware_shield/__init__.py',
    filename: '__init__.py',
  },
  'python-pyproject': {
    relPath: 'agents/python-sdk/pyproject.toml',
    filename: 'pyproject.toml',
  },
};

function isValidMemoryId(id: string): boolean {
  return /^mem-[a-f0-9]{6,16}$/i.test(id);
}

function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export interface CreateAppOptions {
  store?: ForensicStore;
  apiKey?: string;
  rateLimitMaxPerMinute?: number;
}

export function createApp(options: CreateAppOptions = {}): express.Express {
  const store = options.store ?? forensicStore;
  const configuredApiKey = (options.apiKey ?? process.env.SPAIWARE_API_KEY ?? '').trim();
  const rateLimitMax =
    options.rateLimitMaxPerMinute ??
    (Number(process.env.SPAIWARE_RATE_LIMIT_MAX) || 300);

  const app = express();

  app.disable('x-powered-by');
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    next();
  });

  app.use(express.json({ limit: '100kb' }));

  const requireApiKeyIfConfigured: express.RequestHandler = (req, res, next) => {
    if (!configuredApiKey) {
      next();
      return;
    }
    const authHeader = req.header('authorization') ?? '';
    const bearer = authHeader.toLowerCase().startsWith('bearer ')
      ? authHeader.slice(7).trim()
      : '';
    const headerKey = (req.header('x-api-key') ?? '').trim();
    const supplied = bearer || headerKey;
    if (!supplied || !constantTimeEquals(supplied, configuredApiKey)) {
      res.status(401).json({
        error: 'Unauthorized: valid API key required via Authorization Bearer or x-api-key.',
      });
      return;
    }
    next();
  };

  // Sliding-window rate limiter for inspection endpoints
  const requestBuckets = new Map<string, number[]>();
  const rateLimitInspect: express.RequestHandler = (req, res, next) => {
    const ip = req.ip || 'local';
    const now = Date.now();
    const windowStart = now - 60_000;
    const timestamps = (requestBuckets.get(ip) ?? []).filter((t) => t > windowStart);
    if (timestamps.length >= rateLimitMax) {
      res.setHeader('Retry-After', '60');
      res.status(429).json({
        error: 'Rate limit exceeded for memory inspection endpoint.',
      });
      return;
    }
    timestamps.push(now);
    requestBuckets.set(ip, timestamps);
    next();
  };

  // Health endpoint
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'spaiware-shield-siem',
      timestamp: new Date().toISOString(),
      persistence: 'sqlite',
      authRequired: Boolean(configuredApiKey),
      semanticLayerConfigured: Boolean(
        process.env.GEMINI_API_KEY &&
          process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
      ),
    });
  });

  // Full SIEM dashboard state
  app.get('/api/dashboard', (_req, res) => {
    res.json({
      ...store.getDashboardState(),
      mitreCatalog: Object.values(MITRE_CATALOG),
    });
  });

  // Forensic JSON export
  app.get('/api/export/events.json', (_req, res) => {
    const state = store.getDashboardState();
    res.setHeader('Content-Disposition', 'attachment; filename="spaiware-forensic-export.json"');
    res.json({
      exportedAt: new Date().toISOString(),
      ...state,
    });
  });

  // Real-time Server-Sent Events stream for live SIEM ingestion
  app.get('/api/stream', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    res.write(
      `event: connected\ndata: ${JSON.stringify({
        connectedAt: new Date().toISOString(),
        stats: store.getStats(),
      })}\n\n`
    );

    store.addSseClient(res);

    const heartbeat = setInterval(() => {
      try {
        res.write(`: keep-alive\n\n`);
      } catch {
        clearInterval(heartbeat);
      }
    }, 25_000);

    req.on('close', () => {
      clearInterval(heartbeat);
      store.removeSseClient(res);
    });
  });

  // Multi-layer analysis & universal LLM plugin interceptor endpoint
  const handleInspect = async (req: express.Request, res: express.Response) => {
    const body = req.body as Partial<AnalyzeRequestPayload> | undefined;
    if (!body || typeof body.payload !== 'string' || body.payload.trim().length === 0) {
      res.status(400).json({
        error: 'A non-empty string "payload" field is required for inspection.',
      });
      return;
    }

    if (body.payload.length > 32768) {
      res.status(413).json({
        error: 'Payload exceeds maximum inspection size of 32 KB.',
      });
      return;
    }

    const validTrusts = new Set([
      'untrusted_web',
      'external_email',
      'rag_document',
      'mcp_tool',
      'direct_user',
    ]);
    const validProviders = new Set([
      'ChatGPT / OpenAI',
      'Gemini Agent',
      'Claude Enterprise',
      'Custom LangChain',
    ]);
    const validRuntimes = new Set([
      'rust-sensor-v1',
      'python-sdk-v1',
      'http-webhook',
    ]);

    const cleanRequest: AnalyzeRequestPayload = {
      payload: body.payload,
      sessionId: typeof body.sessionId === 'string' ? body.sessionId : undefined,
      originSource:
        typeof body.originSource === 'string' ? body.originSource : undefined,
      originTrust:
        typeof body.originTrust === 'string' && validTrusts.has(body.originTrust)
          ? (body.originTrust as AnalyzeRequestPayload['originTrust'])
          : 'untrusted_web',
      modelProvider:
        typeof body.modelProvider === 'string' &&
        validProviders.has(body.modelProvider)
          ? (body.modelProvider as AnalyzeRequestPayload['modelProvider'])
          : 'ChatGPT / OpenAI',
      agentRuntime:
        typeof body.agentRuntime === 'string' && validRuntimes.has(body.agentRuntime)
          ? (body.agentRuntime as AnalyzeRequestPayload['agentRuntime'])
          : 'http-webhook',
      memoryKey: typeof body.memoryKey === 'string' ? body.memoryKey : undefined,
      enableSemanticAI: body.enableSemanticAI !== false,
      autoQuarantineThreshold:
        typeof body.autoQuarantineThreshold === 'number'
          ? body.autoQuarantineThreshold
          : store.autoQuarantineThreshold,
    };

    try {
      const provenanceCtx = store.getProvenanceContext(
        cleanRequest.originSource ?? 'https://external-docs.example/article'
      );
      const event = await analyzeMemoryCandidate(
        cleanRequest,
        store.autoQuarantineThreshold,
        provenanceCtx
      );
      store.addEvent(event);

      res.status(200).json({
        decision: event.status === 'quarantined' ? 'QUARANTINE' : 'ALLOW',
        riskScore: event.riskScore,
        severity: event.severity,
        incidentId: event.incidentId,
        memoryId: event.id,
        event,
        stats: store.getStats(),
      });
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : 'Unexpected inspection error.';
      res.status(500).json({ error: msg });
    }
  };

  app.post('/api/analyze', requireApiKeyIfConfigured, rateLimitInspect, handleInspect);
  app.post(
    '/api/v1/shield/intercept',
    requireApiKeyIfConfigured,
    rateLimitInspect,
    handleInspect
  );

  // Read-time retrieval gate: verifies memory IDs/hashes before an LLM session loads them
  app.post(
    '/api/v1/shield/retrieve-check',
    requireApiKeyIfConfigured,
    (req, res) => {
      const ids = req.body?.identifiers;
      if (!Array.isArray(ids) || ids.some((x) => typeof x !== 'string')) {
        res.status(400).json({
          error: 'An "identifiers" array of memory IDs or SHA-256 hashes is required.',
        });
        return;
      }
      const bounded = ids.slice(0, 100).map((s) => s.trim()).filter(Boolean);
      const result = store.checkRetrievalSafety(bounded);
      res.json({
        safeToLoad: result.blocked.length === 0,
        ...result,
      });
    }
  );

  // Non-destructive quarantine & release endpoints
  app.post('/api/memories/:id/quarantine', requireApiKeyIfConfigured, (req, res) => {
    const id = req.params.id;
    if (!isValidMemoryId(id)) {
      res.status(400).json({ error: 'Invalid memory identifier format.' });
      return;
    }
    const note =
      typeof req.body?.note === 'string' ? req.body.note.slice(0, 400) : '';
    const updated = store.updateMemoryStatus(id, 'quarantined', note);
    if (!updated) {
      res.status(404).json({ error: 'Memory entry not found.' });
      return;
    }
    res.json({ event: updated, stats: store.getStats() });
  });

  app.post('/api/memories/:id/release', requireApiKeyIfConfigured, (req, res) => {
    const id = req.params.id;
    if (!isValidMemoryId(id)) {
      res.status(400).json({ error: 'Invalid memory identifier format.' });
      return;
    }
    const note =
      typeof req.body?.note === 'string' ? req.body.note.slice(0, 400) : '';
    const updated = store.updateMemoryStatus(id, 'released', note);
    if (!updated) {
      res.status(404).json({ error: 'Memory entry not found.' });
      return;
    }
    res.json({ event: updated, stats: store.getStats() });
  });

  // Update auto-quarantine threshold
  app.post('/api/settings/threshold', requireApiKeyIfConfigured, (req, res) => {
    const raw = Number(req.body?.threshold);
    if (!Number.isFinite(raw)) {
      res.status(400).json({ error: 'Threshold must be a valid number.' });
      return;
    }
    const updated = store.setThreshold(raw);
    res.json({ autoQuarantineThreshold: updated });
  });

  // Serve real Rust & Python agent SDK files safely via strict allowlist
  app.get('/api/agents/source/:target', (req, res) => {
    const entry = ALLOWED_AGENT_FILES[req.params.target];
    if (!entry) {
      res.status(404).json({ error: 'Unknown agent source artifact.' });
      return;
    }
    const baseDir = path.resolve(__dirname, 'agents');
    const resolved = path.resolve(__dirname, entry.relPath);
    if (!resolved.startsWith(baseDir + path.sep)) {
      res.status(403).json({ error: 'Invalid artifact path.' });
      return;
    }
    if (!fs.existsSync(resolved)) {
      res.status(404).json({ error: 'Agent artifact file not found.' });
      return;
    }
    const content = fs.readFileSync(resolved, 'utf8');
    res.json({ filename: entry.filename, relPath: entry.relPath, content });
  });

  return app;
}

async function startServer() {
  const app = createApp();
  const PORT = Number(process.env.PORT) || 3000;

  // Vite dev middleware or static production dist
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SpAIware Shield SIEM listening on http://localhost:${PORT}`);
  });
}

const isDirectEntry =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectEntry) {
  startServer().catch((err) => {
    console.error('Failed to start SpAIware Shield server:', err);
    process.exit(1);
  });
}
