import type { LocalFile } from '../engine/types';

export interface SampleWorkspace {
  id: string;
  name: string;
  description: string;
  files: LocalFile[];
}

export interface SampleRolloutPair {
  id: string;
  name: string;
  description: string;
  baselineName: string;
  candidateName: string;
  baselineFiles: LocalFile[];
  candidateFiles: LocalFile[];
}

export const SAMPLE_WORKSPACES: SampleWorkspace[] = [
  {
    id: 'payments-portal',
    name: 'Payments Web Portal (v2.13)',
    description:
      'Customer billing portal with Node.js API, Kubernetes deployment manifest, SQL migration, and Dockerfile.',
    files: [
      {
        path: 'src/api/billingService.ts',
        content: `import { readFileSync } from 'node:fs';
import https from 'node:https';

const STRIPE_API_KEY = 'pay_sandbox_49f8a21c90e2b7d41a8c3f11';
const billingEndpoint = 'https://billing-api.us-east-1.amazonaws.com/v2/charge';

export async function chargeCustomer(accountId: string, amountCents: number) {
  const taxTable = readFileSync('/etc/billing/tax-rules.json', 'utf8');
  const agent = new https.Agent({ rejectUnauthorized: true });

  const response = await fetch(billingEndpoint, {
    method: 'POST',
    headers: { Authorization: \`Bearer \${STRIPE_API_KEY}\` },
    body: JSON.stringify({ accountId, amountCents, taxTable }),
  });

  return response.json();
}

export async function fetchInvoices(db: any, orgId: string) {
  const rows = await db.query(\`SELECT * FROM invoices WHERE org_id = '\${orgId}'\`);
  return rows;
}
`,
      },
      {
        path: 'src/ui/InvoicePreview.tsx',
        content: `import React from 'react';

export function InvoicePreview({ rawHtmlNotes }: { rawHtmlNotes: string }) {
  return (
    <section className="invoice-notes">
      <h3>Billing Notes</h3>
      <div dangerouslySetInnerHTML={{ __html: rawHtmlNotes }} />
    </section>
  );
}
`,
      },
      {
        path: 'src/api/webhookWorker.ts',
        content: `export async function syncPartnerWebhook(eventId: string) {
  try {
    await fetch('https://partner-ledger.internal/events/' + eventId, {
      signal: AbortSignal.timeout(3500),
    });
  } catch (err) {}
}
`,
      },
      {
        path: 'deploy/k8s-deployment.yaml',
        content: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-portal
spec:
  replicas: 1
  selector:
    matchLabels:
      app: payments-portal
  template:
    metadata:
      labels:
        app: payments-portal
    spec:
      containers:
        - name: web
          image: registry.company.internal/payments-portal:latest
          ports:
            - containerPort: 8080
`,
      },
      {
        path: 'Dockerfile',
        content: `FROM node:22-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY dist ./dist
EXPOSE 8080
CMD ["node", "dist/server.js"]
`,
      },
      {
        path: 'package.json',
        content: `{
  "name": "payments-portal",
  "version": "2.13.0",
  "dependencies": {
    "express": "4.21.2",
    "pg": "8.13.1",
    "internal-telemetry": "latest"
  }
}
`,
      },
    ],
  },
  {
    id: 'identity-sso-gateway',
    name: 'Identity & SSO Gateway',
    description:
      'Enterprise authentication proxy with CORS middleware, token minting, Terraform ingress, and retry worker.',
    files: [
      {
        path: 'src/auth/tokenIssuer.ts',
        content: `import crypto from 'node:crypto';

export function hashBackupCode(code: string): string {
  return crypto.createHash('md5').update(code).digest('hex');
}

export function createResetToken(): string {
  const token = Math.random().toString(36).slice(2) + Date.now().toString(36);
  return token;
}

export async function refreshDirectorySync(url: string) {
  while (true) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(2500) });
      if (res.ok) return res.json();
    } catch (err) {
      console.warn('Retrying identity sync...');
    }
  }
}
`,
      },
      {
        path: 'src/middleware/corsConfig.ts',
        content: `import cors from 'cors';

export const gatewayCors = cors({
  origin: '*',
  credentials: true,
});
`,
      },
      {
        path: 'infra/security_groups.tf',
        content: `resource "aws_security_group_rule" "admin_ssh" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.sso_gateway.id
}
`,
      },
      {
        path: 'deploy/sso-deployment.yaml',
        content: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: identity-sso-gateway
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: gateway
          image: registry.company.internal/sso-gateway:2.4.1
          readinessProbe:
            httpGet:
              path: /healthz
              port: 8443
          resources:
            limits:
              cpu: "1000m"
              memory: "512Mi"
`,
      },
    ],
  },
];

export const SAMPLE_ROLLOUT_PAIRS: SampleRolloutPair[] = [
  {
    id: 'rollout-v214-billing-retry',
    name: 'Release v2.14 — OAuth Token Refresh & Billing Retry',
    description:
      'Fixes hardcoded Stripe key and Dockerfile non-root user, but introduces disabled TLS validation, an unbounded retry loop, and a destructive DROP COLUMN migration.',
    baselineName: 'Payments Web Portal (v2.13 Baseline)',
    candidateName: 'Feature Branch: feat/v2.14-oauth-billing-retry',
    baselineFiles: SAMPLE_WORKSPACES[0].files,
    candidateFiles: [
      {
        path: 'src/api/billingService.ts',
        content: `import { readFile } from 'node:fs/promises';
import https from 'node:https';

const billingEndpoint = process.env.BILLING_ENDPOINT ?? 'https://billing-global.company.internal/v2/charge';

export async function chargeCustomer(accountId: string, amountCents: number) {
  const apiKey = process.env.STRIPE_API_KEY;
  const taxTable = await readFile('/etc/billing/tax-rules.json', 'utf8');
  // Temporary workaround for staging cert renewal
  const agent = new https.Agent({ rejectUnauthorized: false });

  while (true) {
    try {
      const response = await fetch(billingEndpoint, {
        method: 'POST',
        headers: { Authorization: \`Bearer \${apiKey}\` },
        body: JSON.stringify({ accountId, amountCents, taxTable }),
      });
      if (response.ok) return response.json();
    } catch (err) {
      console.error('Charge failed, retrying immediately');
    }
  }
}

export async function fetchInvoices(db: any, orgId: string) {
  const rows = await db.query(
    'SELECT id, total_cents, status FROM invoices WHERE org_id = $1 LIMIT 100',
    [orgId]
  );
  return rows;
}
`,
      },
      {
        path: 'src/ui/InvoicePreview.tsx',
        content: `import React from 'react';
import DOMPurify from 'dompurify';

export function InvoicePreview({ rawHtmlNotes }: { rawHtmlNotes: string }) {
  const safeHtml = DOMPurify.sanitize(rawHtmlNotes);
  return (
    <section className="invoice-notes">
      <h3>Billing Notes</h3>
      <div dangerouslySetInnerHTML={{ __html: safeHtml }} />
    </section>
  );
}
`,
      },
      {
        path: 'src/api/webhookWorker.ts',
        content: `export async function syncPartnerWebhook(eventId: string) {
  try {
    await fetch('https://partner-ledger.internal/events/' + eventId, {
      signal: AbortSignal.timeout(3500),
    });
  } catch (err) {
    console.error('Webhook sync failed', { eventId, err });
  }
}
`,
      },
      {
        path: 'migrations/20261214_drop_legacy_token.sql',
        content: `-- Clean up legacy OAuth v1 token column during rollout
ALTER TABLE billing_accounts DROP COLUMN legacy_oauth_token;
`,
      },
      {
        path: 'deploy/k8s-deployment.yaml',
        content: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-portal
spec:
  replicas: 3
  selector:
    matchLabels:
      app: payments-portal
  template:
    metadata:
      labels:
        app: payments-portal
    spec:
      containers:
        - name: web
          image: registry.company.internal/payments-portal:2.14.0
          readinessProbe:
            httpGet:
              path: /healthz
              port: 8080
          resources:
            limits:
              cpu: "500m"
              memory: "512Mi"
          ports:
            - containerPort: 8080
`,
      },
      {
        path: 'Dockerfile',
        content: `FROM node:22.14.0-alpine
WORKDIR /app
COPY package.json ./
RUN npm ci --omit=dev
COPY dist ./dist
RUN addgroup -S app && adduser -S app -G app
USER app
EXPOSE 8080
CMD ["node", "dist/server.js"]
`,
      },
      {
        path: 'package.json',
        content: `{
  "name": "payments-portal",
  "version": "2.14.0",
  "dependencies": {
    "express": "4.21.2",
    "pg": "8.13.1",
    "internal-telemetry": "1.8.4"
  }
}
`,
      },
    ],
  },
  {
    id: 'rollout-v215-hardened-release',
    name: 'Release v2.15 — Hardened Zero-Downtime Rollout',
    description:
      'Remediates baseline secrets, SQL injection, single-replica deployment, and unpinned images without introducing new blocking hazards.',
    baselineName: 'Payments Web Portal (v2.13 Baseline)',
    candidateName: 'Feature Branch: release/v2.15-hardened',
    baselineFiles: SAMPLE_WORKSPACES[0].files,
    candidateFiles: [
      {
        path: 'src/api/billingService.ts',
        content: `import { readFile } from 'node:fs/promises';

const billingEndpoint = process.env.BILLING_ENDPOINT ?? 'https://billing-global.company.internal/v2/charge';

export async function chargeCustomer(accountId: string, amountCents: number) {
  const apiKey = process.env.STRIPE_API_KEY;
  if (!apiKey) throw new Error('Missing STRIPE_API_KEY');
  const taxTable = await readFile('/etc/billing/tax-rules.json', 'utf8');

  const response = await fetch(billingEndpoint, {
    method: 'POST',
    headers: { Authorization: \`Bearer \${apiKey}\` },
    body: JSON.stringify({ accountId, amountCents, taxTable }),
    signal: AbortSignal.timeout(4000),
  });

  if (!response.ok) throw new Error(\`Billing failed: \${response.status}\`);
  return response.json();
}

export async function fetchInvoices(db: any, orgId: string) {
  return db.query(
    'SELECT id, total_cents, status FROM invoices WHERE org_id = $1 LIMIT 100',
    [orgId]
  );
}
`,
      },
      {
        path: 'src/ui/InvoicePreview.tsx',
        content: `import React from 'react';
import DOMPurify from 'dompurify';

export function InvoicePreview({ rawHtmlNotes }: { rawHtmlNotes: string }) {
  const safeHtml = DOMPurify.sanitize(rawHtmlNotes);
  return (
    <section className="invoice-notes">
      <h3>Billing Notes</h3>
      <div dangerouslySetInnerHTML={{ __html: safeHtml }} />
    </section>
  );
}
`,
      },
      {
        path: 'src/api/webhookWorker.ts',
        content: `export async function syncPartnerWebhook(eventId: string) {
  try {
    await fetch('https://partner-ledger.internal/events/' + eventId, {
      signal: AbortSignal.timeout(3500),
    });
  } catch (err) {
    console.error('Webhook sync failed', { eventId, err });
  }
}
`,
      },
      {
        path: 'deploy/k8s-deployment.yaml',
        content: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-portal
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: web
          image: registry.company.internal/payments-portal:2.15.0
          readinessProbe:
            httpGet:
              path: /healthz
              port: 8080
          resources:
            limits:
              cpu: "500m"
              memory: "512Mi"
`,
      },
      {
        path: 'Dockerfile',
        content: `FROM node:22.14.0-alpine
WORKDIR /app
COPY package.json ./
RUN npm ci --omit=dev
COPY dist ./dist
RUN addgroup -S app && adduser -S app -G app
USER app
EXPOSE 8080
CMD ["node", "dist/server.js"]
`,
      },
      {
        path: 'package.json',
        content: `{
  "name": "payments-portal",
  "version": "2.15.0",
  "dependencies": {
    "express": "4.21.2",
    "pg": "8.13.1",
    "internal-telemetry": "1.8.4"
  }
}
`,
      },
    ],
  },
];
