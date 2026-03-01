#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import 'dotenv/config';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import express from 'express';
import { EC2Config } from './src/types.js';
import { registerEC2Tools } from './ec2-tools.js';

const SERVER_NAME = 'aws-ec2-mcp';
const SERVER_VERSION = '1.0.1';

function buildConfig(): EC2Config {
  return {
    accessKeyId: process.env.AWS_ACCESS_KEY_ID,
    secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
    region: process.env.AWS_DEFAULT_REGION ?? 'us-east-1',
    sessionToken: process.env.AWS_SESSION_TOKEN,
    timeout: process.env.AWS_TIMEOUT ? Number(process.env.AWS_TIMEOUT) : 30000,
  };
}

async function main() {
  const config = buildConfig();

  const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });
  registerEC2Tools(server, config);

  const transport = process.env.MCP_TRANSPORT ?? 'stdio';

  if (transport === 'http') {
    const port = Number(process.env.MCP_HTTP_PORT ?? 3006);
    const app = express();
    app.use(express.json());

    const httpTransport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => `session-${Date.now()}`,
    });
    app.all('/mcp', async (req, res) => {
      await httpTransport.handleRequest(req, res);
    });

    await server.connect(httpTransport);
    app.listen(port, () => {
      process.stderr.write(`[aws-ec2-mcp] HTTP transport listening on port ${port}\n`);
    });
  } else {
    const stdioTransport = new StdioServerTransport();
    await server.connect(stdioTransport);
    process.stderr.write(`[aws-ec2-mcp] stdio transport ready\n`);
  }
}

main().catch((err) => {
  process.stderr.write(`[aws-ec2-mcp] Fatal: ${err}\n`);
  process.exit(1);
});
