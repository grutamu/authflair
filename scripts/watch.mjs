#!/usr/bin/env node
// Looks for anything that would leave the live instance outdated or exposed. Prints nothing but "All good" when there is nothing to do.
//
//   npm run watch -- https://auth.example.com
//
// Has to run from a network that may open the sign-in page, with `gh` signed in.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const [live] = process.argv.slice(2);
if (!live) {
  console.error('Usage: npm run watch -- https://auth.example.com');
  process.exit(2);
}
const gh = (...args) => execFileSync('gh', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const REPO = gh('repo', 'view', '--json', 'nameWithOwner', '-q', '.nameWithOwner');
const DAY = 86400_000;
const findings = [];
const check = async (name, run) => {
  try {
    await run();
  } catch (error) {
    findings.push(`${name}: the check itself failed: ${String(error.stderr || error.message).trim().split('\n')[0]}`);
  }
};

await check('Pocket ID advisories', () => {
  const { reviewed } = JSON.parse(readFileSync(new URL('../security/pocket-id-advisories.json', import.meta.url), 'utf8'));
  const all = gh('api', '--paginate', 'repos/pocket-id/pocket-id/security-advisories', '--jq', '.[]|[.ghsa_id,.severity,.summary]|@tsv').split('\n').filter(Boolean);
  if (!all.length) throw new Error('no advisories returned');
  for (const line of all) {
    const [id, severity, summary] = line.split('\t');
    if (!(id in reviewed)) findings.push(`New Pocket ID advisory to check Authflair against: ${id} (${severity}) ${summary}`);
  }
});

await check('Vulnerable dependencies', () => {
  for (const line of gh('api', '--paginate', `repos/${REPO}/dependabot/alerts?state=open`, '--jq', '.[]|[.security_advisory.severity,.dependency.package.name,.dependency.scope,.created_at]|@tsv').split('\n').filter(Boolean)) {
    const [severity, name, scope, created] = line.split('\t');
    // Renovate gets two days to update it by itself.
    if (Date.now() - Date.parse(created) > 2 * DAY) findings.push(`Open ${severity} vulnerability in ${name} (${scope}) since ${created.slice(0, 10)}`);
  }
});

await check('Deployments', () => {
  const [run] = JSON.parse(gh('run', 'list', '-R', REPO, '-w', 'CI', '-b', 'main', '-L', '1', '--json', 'conclusion,status,url,displayTitle'));
  if (run.status === 'completed' && run.conclusion !== 'success') findings.push(`The last run on main ended with ${run.conclusion}: ${run.displayTitle} ${run.url}`);
});

await check('Waiting updates', () => {
  const pulls = JSON.parse(gh('pr', 'list', '-R', REPO, '--json', 'title,url,createdAt,author'));
  for (const pull of pulls) if (Date.now() - Date.parse(pull.createdAt) > 7 * DAY) findings.push(`Pull request open for over a week: ${pull.title} ${pull.url}`);
  const [last] = JSON.parse(gh('pr', 'list', '-R', REPO, '--state', 'all', '--search', 'author:app/renovate', '-L', '1', '--json', 'createdAt'));
  if (!last || Date.now() - Date.parse(last.createdAt) > 21 * DAY) findings.push('Renovate has not opened a pull request in three weeks. Check that it still has access to the repository.');
});

await check('Live instance', async () => {
  const response = await fetch(new URL('/.well-known/authflair-health', live), { signal: AbortSignal.timeout(15_000) });
  if (response.status === 403) {
    findings.push('The live instance refuses this network, probably because of a Cloudflare firewall rule. Nobody can sign in from here.');
    return;
  }
  const health = await response.json();
  if (!health.healthy) findings.push(`The live instance reports a problem: ${JSON.stringify(health.checks)}`);
  if (!health.adminFromHere) findings.push('Administration doesn’t work from this network. If the home address changed, ADMIN_NETWORKS needs the new one. Signing in still works.');
  const [head] = JSON.parse(gh('api', `repos/${REPO}/commits?sha=main&per_page=1`));
  if (health.version !== head.sha.slice(0, 12) && Date.now() - Date.parse(head.commit.committer.date) > 3600_000) {
    findings.push(`The live instance runs ${health.version}, but main is at ${head.sha.slice(0, 12)}`);
  }
});

console.log(findings.length ? findings.map((finding) => `- ${finding}`).join('\n') : 'All good');
process.exit(findings.length ? 1 : 0);
