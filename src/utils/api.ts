// SPDX-License-Identifier: Apache-2.0
import { EC2Client } from '@aws-sdk/client-ec2';
import { EC2Config } from '../types.js';

const DEFAULT_REGION = 'us-east-1';
const DEFAULT_TIMEOUT = 30000;

export function createEC2Client(config: EC2Config, regionOverride?: string): EC2Client {
  const region =
    regionOverride ?? config.region ?? process.env.AWS_DEFAULT_REGION ?? DEFAULT_REGION;
  const timeout = config.timeout ?? DEFAULT_TIMEOUT;

  const cfg: ConstructorParameters<typeof EC2Client>[0] = {
    region,
    requestHandler: { requestTimeout: timeout } as Record<string, unknown>,
  };

  const accessKeyId = config.accessKeyId ?? process.env.AWS_ACCESS_KEY_ID;
  const secretAccessKey = config.secretAccessKey ?? process.env.AWS_SECRET_ACCESS_KEY;
  if (accessKeyId && secretAccessKey) {
    const sessionToken = config.sessionToken ?? process.env.AWS_SESSION_TOKEN;
    cfg.credentials = {
      accessKeyId,
      secretAccessKey,
      ...(sessionToken ? { sessionToken } : {}),
    };
  }

  return new EC2Client(cfg);
}
