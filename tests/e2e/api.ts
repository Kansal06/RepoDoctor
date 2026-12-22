import type { Page, Request } from '../../frontend/node_modules/@playwright/test'

const version = '0.1.0'
const commit = 'a1b2c3d4'.repeat(5)
const categories = ['Code quality', 'Security', 'Dependencies', 'Documentation']
const severities = ['critical', 'high', 'unrated', 'medium', 'low', 'info']
const checks = [
  ['ruff', 'Python code', 'Ruff', '0.15.0', categories[0]],
  ['eslint', 'JS and TS code', 'ESLint', '9.39.0', categories[0]],
  ['gitleaks', 'Secrets', 'Gitleaks', '8.30.0', categories[1]],
  ['osv', 'Vulnerabilities', 'OSV-Scanner', '2.3.0', categories[2]],
  ['readme', 'README', 'built in', '4.0.0', categories[3]],
  ['links', 'Links', 'built in', '4.0.0', categories[3]],
].map(([key, label, tool, tool_version, category]) => ({ key, label, tool, tool_version, category }))

const unused = {
  key: '1'.repeat(16), title: 'Unused import', severity: 'low', check: 'ruff', rule_id: 'ruff:F401',
  category: categories[0], count: 1, files: 1, message: 'The os module is imported but unused.',
  why: 'This code has no effect. It makes the file harder to read and can hide a mistake.',
  remediation: 'Remove the import, or use it.', help_url: 'https://docs.astral.sh/ruff/rules/unused-import/',
  details: {},
}

export function group(overrides: Partial<typeof unused> = {}) {
  const why = overrides.severity === 'medium'
    ? 'This is likely a bug: the code can fail or do something other than intended.' : unused.why
  return { ...unused, why, ...overrides }
}

export function finding(g = group(), id = 1, path = 'src/main.py', line = 2, code = 'import os') {
  const check = checks.find(c => c.key === g.check)!
  return {
    id, check_key: g.check, category: g.category, rule_id: g.rule_id, title: g.title,
    severity: g.severity, confidence: 'medium', path, start_line: line, end_line: line,
    message: g.message, remediation: g.remediation, help_url: g.help_url,
    excerpt: [{ n: line - 1, t: '# Application', f: false }, { n: line, t: code, f: true }],
    excerpt_reason: null, details: g.details, validation: 'detected', group_key: g.key,
    fingerprint: id.toString(16).padStart(64, '0'),
    detections: [{ tool: check.tool, version: check.tool_version, rule: g.rule_id.split(':')[1] }],
    github_url: `https://github.com/owner/name/blob/${commit}/${path.split('/').map(encodeURIComponent).join('/')}#L${line}`,
  }
}

type Finding = ReturnType<typeof finding>
type Options = {
  id?: number
  owner?: string
  name?: string
  requested_ref?: string | null
  state?: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'
  stage?: 'resolving' | 'fetching' | 'inventory' | 'checking' | 'finalizing'
  gaps?: boolean
  findings?: Finding[]
  omitted?: number
  description?: string
}

export function scan({
  id = 42, owner = 'owner', name = 'name', requested_ref = null, state = 'completed',
  stage = 'checking', gaps = false, findings = [], omitted = 0, description = 'A small example project.',
}: Options = {}) {
  const done = state === 'completed'
  const queued = state === 'queued'
  const running = state === 'running'
  const active = queued || running
  const resolved = done || (running && stage !== 'resolving')
  const counts: Record<string, number> = {}
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1
  if (omitted) counts.low = (counts.low ?? 0) + omitted
  const total = findings.length + omitted
  const verdict = total
    ? `${total} ${total === 1 ? 'problem' : 'problems'} found, none critical or high.`
    : gaps ? 'No problems found in what was checked. Checking was incomplete.'
      : 'No problems found by the 5 checks that apply. These checks cannot prove the code is free of defects.'
  const created_at = '2026-12-22T08:35:00.000+00:00'
  return {
    id, repository: { id: id + 100, owner, name, url: `https://github.com/${owner}/${name}` },
    state, stage: running ? stage : null, cancel_requested: state === 'cancelled',
    requested_ref, branch: resolved ? requested_ref ?? 'main' : null, commit: resolved ? commit : null,
    created_at, started_at: queued ? null : created_at, finished_at: active ? null : '2026-12-22T08:35:48.000+00:00',
    error: state === 'failed' ? { code: 'interrupted',
      message: 'RepoDoctor was closed while this scan was running. Scan the repository again.' } : null,
    comparable: done ? true : null, source_deleted: !active,
    metadata: done ? { description, visibility: 'public', license: 'MIT', archived: false } : null,
    inventory: done ? {
      files: 412, languages: [['Python', 710], ['TypeScript', 240], ['Markdown', 50]],
      skipped: [{ reason: 'binary', gap: false, count: 2, examples: ['assets/a.png', 'assets/b.png'] },
        { reason: 'symlink', gap: false, count: 1, examples: ['docs/latest'] }],
    } : null,
    checks: checks.map((c, i) => {
      const empty = { ...c, tool_version: null, reason_code: null, reason: null, eligible: null,
        analysed: null, finding_count: null, suppressed_count: null, exit_code: null, duration_ms: null, notes: [] }
      if (!done && !active) return { ...empty, status: 'cancelled', reason_code: 'scan_ended', reason: 'The scan ended early.' }
      if (queued || (running && !['checking', 'finalizing'].includes(stage))) return { ...empty, status: 'pending' }
      const eligible = [212, 98, 409, 1, 1, 18][i]
      const row = { ...empty, ...c, eligible }
      if (running && stage === 'checking' && i > 0) return { ...row, status: 'running' }
      const finding_count = findings.filter(f => f.check_key === c.key).length + (i === 0 ? omitted : 0)
      const result = { ...row, status: finding_count ? 'findings' : 'passed', analysed: eligible,
        finding_count, duration_ms: 250 }
      if (running) return result
      if (i === 3 && !gaps) return { ...result, status: 'not_applicable', tool_version: null,
        eligible: 0, analysed: null, reason_code: 'nothing_to_check', reason: 'There are no dependency files.' }
      if (!gaps) return result
      if (i === 0) return { ...result, status: 'partial', analysed: 210, reason_code: 'coverage_unverified',
        reason: 'Ruff opened 210 of 212 files.', notes: ['Jupyter notebooks are not covered.'] }
      if (i === 3) return { ...result, status: 'unavailable', analysed: null, tool_version: null,
        reason_code: 'tool_missing', reason: 'OSV-Scanner is not installed on this computer.' }
      if (i === 4) return { ...result, status: 'failed', analysed: null,
        reason_code: 'check_failed', reason: 'The check stopped before it finished.' }
      if (i === 5) return { ...result, status: 'timed_out', analysed: null,
        reason_code: 'timed_out', reason: 'It took too long and was stopped.' }
      return result
    }),
    severities: counts,
    verdict: done ? verdict + (gaps ? ' 3 of 6 checks could not run and 1 was incomplete.' : '') : null,
    app_version: version, ruleset_version: '1',
  }
}

type Scan = ReturnType<typeof scan>
export type State = {
  scan?: Scan
  next?: Scan
  repositories?: Scan[]
  findings?: Finding[]
  missing?: string[]
  offline?: boolean
}

export async function install(page: Page, state: State = {}) {
  const requests: Request[] = []
  await page.route('**/*', async route => {
    const request = route.request()
    const { origin, pathname, searchParams: p } = new URL(request.url())
    if (origin !== 'http://localhost:4173') {
      await route.abort()
      throw new Error(`Off-origin request: ${request.url()}`)
    }
    if (!pathname.startsWith('/api/')) return route.continue()
    requests.push(request)
    if (state.offline) return route.abort('connectionrefused')
    const send = (json: unknown, status = 200) => route.fulfill({ status, json })
    const method = request.method()
    if (method === 'GET' && pathname === '/api/status') {
      const tools = [...checks, { key: null, label: 'Download', tool: 'Git', tool_version: null }]
        .map(({ key: check, label, tool, tool_version }) => {
          const found = !state.missing?.includes(tool)
          return { check, label, tool, found, version: found ? tool_version : null,
            reason: found ? null : `${tool} is not installed on this computer.` }
        })
      return send({ version, tools, categories, severities })
    }
    if (method === 'GET' && pathname === '/api/repositories') {
      const items = (state.repositories ?? []).map(s => {
        const { id, owner, name } = s.repository
        const { state, branch, created_at, finished_at, severities } = s
        const gaps = s.checks.filter(c => ['unavailable', 'partial', 'timed_out', 'failed'].includes(c.status)).length
        return { id, owner, name, scan: { id: s.id, state, branch, created_at, finished_at, gaps,
          severities: state === 'completed' ? severities : null } }
      })
      return send({ items })
    }
    if (method === 'DELETE' && state.repositories?.some(s => pathname === `/api/repositories/${s.repository.id}`)) {
      state.repositories = state.repositories.filter(s => pathname !== `/api/repositories/${s.repository.id}`)
      return route.fulfill({ status: 204 })
    }
    if (method === 'POST' && pathname === '/api/scans') {
      state.scan = state.next ?? scan({ state: 'queued' })
      return send(state.scan, 202)
    }
    const s = state.scan
    const path = `/api/scans/${s?.id}`
    if (!s || ![path, path + '/groups', path + '/findings', path + '/cancel'].includes(pathname))
      return send({ error: { code: 'scan_not_found', message: 'This scan does not exist. It may have been removed.' } }, 404)
    if (method === 'POST' && pathname === path + '/cancel') {
      state.scan = scan({ id: s.id, state: 'cancelled' })
      return send(state.scan)
    }
    if (method !== 'GET') throw new Error(`Unexpected ${method} ${pathname}`)
    if (pathname === path) return send(s)

    const offset = Number(p.get('offset') ?? 0)
    const limit = Number(p.get('limit') ?? 50)
    if (limit < 1 || limit > 100 || offset < 0)
      return send({ error: { code: 'invalid_request', message: 'This request is not valid.' } }, 422)
    const all = state.findings ?? []
    const rows = all.filter(f =>
      (!p.get('group') || p.get('group') === f.group_key) &&
      (!p.get('check') || p.get('check') === f.check_key) &&
      (!p.get('category') || p.get('category') === f.category) &&
      (!p.get('severity') || p.get('severity') === f.severity) &&
      (!p.get('q') || [f.title, f.path, f.message, f.rule_id].some(t => t.toLowerCase().includes(p.get('q')!.toLowerCase())))
    )
    const rank = (f: Finding) => severities.indexOf(f.severity)
    rows.sort((a, b) => rank(a) - rank(b) || a.path.localeCompare(b.path) || a.start_line - b.start_line || a.id - b.id)
    if (pathname === path + '/findings')
      return send({ items: rows.slice(offset, offset + limit).map(f => ({
        ...f, github_url: f.github_url.replace('https://github.com/owner/name/', s.repository.url + '/'),
      })), filtered_total: rows.length })

    const groups = [...Map.groupBy(rows, f => f.group_key)].map(([key, places]) => {
      const { title, severity, check_key, rule_id, category, message, remediation, help_url, details } = places[0]
      return group({ key, title, severity, check: check_key, rule_id, category, message, remediation, help_url, details,
        count: places.length, files: new Set(places.map(f => f.path)).size })
    })
    groups.sort((a, b) => severities.indexOf(a.severity) - severities.indexOf(b.severity) ||
      b.count - a.count || a.title.localeCompare(b.title) || a.key.localeCompare(b.key))
    return send({ items: groups.slice(offset, offset + limit), group_total: groups.length,
      filtered_total: rows.length, stored_total: all.length,
      detected_total: Object.values(s.severities).reduce((a, b) => a + b, 0) })
  })
  return requests
}
