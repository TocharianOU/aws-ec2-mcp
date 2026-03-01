// SPDX-License-Identifier: Apache-2.0
import { z } from 'zod';

export const EC2ConfigSchema = z.object({
  accessKeyId: z.string().optional(),
  secretAccessKey: z.string().optional(),
  region: z.string().optional(),
  sessionToken: z.string().optional(),
  timeout: z.number().optional(),
});

export type EC2Config = z.infer<typeof EC2ConfigSchema>;
