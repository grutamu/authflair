import type { Env as ServerEnv } from '../src/server/env.ts';
declare global {
  namespace Cloudflare {
    interface Env extends ServerEnv {}
    interface GlobalProps {
      mainModule: typeof import('../src/server/index.ts');
    }
  }
}
