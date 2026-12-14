import { neon } from '@neondatabase/serverless';
import { handleClick, insertClick } from './_lib/click.js';

export async function POST(request) {
  const url = process.env.DATABASE_URL;
  const write = url ? event => insertClick(neon(url, {
    fetchOptions: { signal: AbortSignal.timeout(5000) }
  }), event) : null;
  return handleClick(request, write, process.env.VERCEL === '1');
}
