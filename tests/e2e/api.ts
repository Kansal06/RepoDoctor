import type { Page, Request } from '../../frontend/node_modules/@playwright/test'
import type { Details, Past, Repair, Score, Severity, Step } from '../../frontend/src/api'

const version = '0.1.0'
const commit = 'a1b2c3d4'.repeat(5)
const categories = ['Code quality', 'Security', 'Dependencies', 'Documentation'] as const
const severities: Severity[] = ['critical', 'high', 'unrated', 'medium', 'low', 'info']
const checkRows = [
  ['ruff', 'Python code', 'Ruff', '0.15.0', categories[0]],
  ['eslint', 'JS and TS code', 'ESLint', '9.39.0', categories[0]],
  ['gitleaks', 'Secrets', 'Gitleaks', '8.30.0', categories[1]],
  ['osv', 'Vulnerabilities', 'OSV-Scanner', '2.3.0', categories[2]],
  ['readme', 'README', 'built in', '4.0.0', categories[3]],
  ['links', 'Links', 'built in', '4.0.0', categories[3]],
  ['pmd', 'Java code', 'PMD', '7.30.0', categories[0]],
  ['history', 'Secrets in old versions', 'Gitleaks', '8.30.0', categories[1]],
] as const
const checks = checkRows.map(([key, label, tool, tool_version, category]) => ({ key, label, tool, tool_version, category }))

const controls = [
  ['decompression', 'Decompression bombs', 'bombs'], ['nested_archive', 'Nested archives', 'bombs'],
  ['xml', 'XML bombs', 'bombs'], ['folders', 'Recursive folders', 'bombs'], ['sparse', 'Sparse files', 'bombs'],
  ['malware', 'Malware and programs', 'malware'], ['install_scripts', 'Install scripts', 'malware'],
  ['signature', 'File type mismatch', 'files'], ['archive_paths', 'Unsafe archive paths', 'files'],
  ['symlinks', 'Unsafe symbolic links', 'files'], ['file_size', 'Oversized files', 'limits'],
  ['file_count', 'Number of files', 'limits'], ['git_objects', 'Large Git objects', 'limits'],
  ['resources', 'Resource use', 'limits'],
] as const
const worst = ['threat', 'suspicious', 'limit', 'unverified', 'passed', 'not_applicable']

/** All 14 controls passed, apart from the ones given as [status, findings, reason]. */
export function safety(results: Record<string, [status: string, count?: number, reason?: string]> = {}, blocked = false) {
  const rows = controls.map(([key, label, group]) => {
    const [status, count = 0, reason = null] = results[key] ?? ['passed']
    return { key, label, group, status, count, checked: status === 'passed' ? 412 : null, reason }
  })
  const sum = (kind: string) => rows.reduce((n, c) => n + (c.status === kind ? c.count : 0), 0)
  return { status: worst.find(s => rows.some(c => c.status === s))!, blocked, critical: sum('threat'), suspicious: sum('suspicious'),
    controls: rows, usage: { duration_ms: 900, cpu_ms: 700, peak_memory: 90_000_000 } }
}

const unused = {
  key: '1'.repeat(16), title: 'Unused import', severity: 'low' as Severity, check: 'ruff', rule_id: 'ruff:F401',
  category: categories[0] as string, count: 1, files: 1, message: 'The os module is imported but unused.',
  why: 'This code has no effect. It makes the file harder to read and can hide a mistake.',
  remediation: 'Remove the import, or use it.', help_url: 'https://docs.astral.sh/ruff/rules/unused-import/',
  details: {} as Details,
}

export function group(overrides: Partial<typeof unused> = {}) {
  const why = overrides.severity === 'medium'
    ? 'This is likely a bug: the code can fail or do something other than intended.' : unused.why
  return { ...unused, why, ...overrides }
}

export function finding(g = group(), id = 1, path = 'src/main.py', line = 2, code = 'import os') {
  const check = checks.find(c => c.key === g.check) ?? { tool: 'built in', tool_version: null }
  return {
    id, check_key: g.check, category: g.category, rule_id: g.rule_id, title: g.title,
    severity: g.severity, confidence: 'medium', path, start_line: line, end_line: line,
    message: g.message, why: g.why, remediation: g.remediation, help_url: g.help_url,
    excerpt: [{ n: line - 1, t: '# Application', f: false }, { n: line, t: code, f: true }],
    excerpt_reason: null, details: g.details, validation: 'detected', group_key: g.key,
    fingerprint: id.toString(16).padStart(64, '0'),
    detections: [{ tool: check.tool, version: check.tool_version, rule: g.rule_id.split(':')[1] }],
    github_url: `https://github.com/owner/name/blob/${commit}/${path.split('/').map(encodeURIComponent).join('/')}#L${line}`,
  }
}

type Finding = ReturnType<typeof finding>

export function osv(id: number, name: string, version: string, fixed: string | null, severity: Severity = 'high') {
  const advisory = `GHSA-example-${id}`
  return finding(group({
    key: id.toString(16).padStart(16, '0'), check: 'osv', category: 'Dependencies', severity,
    rule_id: `osv:${advisory}`, title: 'Known vulnerability in a dependency',
    message: `${name} ${version}: Package issue ${id}`, why: 'This version has a known problem.',
    remediation: fixed ? `Update ${name} to ${fixed} or a later fixed version.` : 'Look for another package.',
    help_url: `https://osv.dev/vulnerability/${advisory}`,
    details: { package: name, version, ecosystem: 'npm', advisories: [advisory], fixed_versions: fixed ? [fixed] : [] },
  }), id, 'package-lock.json', id, JSON.stringify({ name, version }))
}

function stepKey(f: Finding) {
  if (f.check_key !== 'osv') return f.group_key
  const { ecosystem, package: name } = f.details
  return `osv ${ecosystem} ${ecosystem === 'PyPI' ? name?.toLowerCase().replace(/[-_.]+/g, '-') : name}`
}

function steps(rows: Finding[]): Step[] {
  const groups = Map.groupBy(rows.filter(f => f.severity !== 'info'), stepKey)
  const items = [...groups].map(([key, places]): Step => {
    const first = places[0]!
    const counts: Step['counts'] = {}
    for (const f of places) counts[f.severity] = (counts[f.severity] ?? 0) + 1
    const files = new Set(places.map(f => f.path)).size
    const pkg = first.check_key === 'osv' ? first.details.package : null
    const versions = pkg ? [...new Set(places.map(f => f.details.version!))].sort() : []
    const fixes = places.flatMap(f => f.details.fixed_versions ?? [])
    const fixed = pkg && places.every(f => f.details.fixed_versions?.length) &&
      [...versions, ...fixes].every(v => /^\d+(\.\d+)*$/.test(v))
      ? fixes.sort((a, b) => a.localeCompare(b, 'en', { numeric: true })).at(-1)! : null
    const remediation = fixed ? `Update ${pkg} to ${fixed} or a later fixed version.`
      : pkg && places.some(f => f.remediation !== first.remediation)
      ? 'No single version is known to fix all of these. Check each one.' : first.remediation
    return { key, check: first.check_key, rule_id: first.rule_id, title: first.title,
      severity: severities.find(s => counts[s])!, counts, count: places.length, files,
      path: files === 1 ? first.path : null, package: pkg ?? null, versions, fixed, remediation, why: first.why,
      fixable: first.rule_id === 'ruff:F401' }
  })
  return items.sort((a, b) => severities.indexOf(a.severity) - severities.indexOf(b.severity) ||
    b.counts[b.severity]! - a.counts[a.severity]! || b.count - a.count || a.key.localeCompare(b.key))
}

/** Seven areas, all with 100 points apart from the ones given. Null: not checked. */
export function score(total: number | null, points: Record<string, number | null> = {}, changes: Partial<Score> = {}): Score {
  const areas = ([['security', 25, 'Security'], ['code', 20, 'Code quality'], ['tests', 15, null], ['docs', 15, 'Documentation'],
    ['packages', 15, 'Dependencies'], ['upkeep', 5, null], ['setup', 5, null]] as const).map(([key, weight, category]) => {
    const n = points[key] === undefined ? 100 : points[key]
    return { key, weight, category, points: n, needed: true, partial: false, reason: n === null ? 'OSV-Scanner is not installed on this computer.' : null,
      items: n === null ? [] : n === 100 ? [{ text: 'Nothing is missing', ok: true, lost: 0, paths: [] }]
        : [{ text: 'Something is missing', ok: false, lost: 100 - n, paths: key === 'upkeep' ? ['src/' + 'long-name-'.repeat(12) + '.py (1200 lines)'] : [] },
           { text: 'One more thing is there', ok: true, lost: 0, paths: [] }] }
  })
  const lowest = areas.filter(a => a.points !== null).sort((a, b) => a.points! - b.points!)[0]!
  return { total, reason: total === null ? 'There is no score, because the check for passwords and keys gave no result.' : null,
    limited: false, areas, focus: lowest.key, after: 96, ...changes }
}

type Options = {
  score?: Score | null
  id?: number
  owner?: string
  name?: string
  requested_ref?: string | null
  state?: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'
  stage?: 'resolving' | 'fetching' | 'safety' | 'inventory' | 'checking' | 'finalizing'
  gaps?: boolean
  findings?: Finding[]
  omitted?: number
  description?: string
  safety?: ReturnType<typeof safety> | null
  fixable?: boolean
}

export function scan({
  id = 42, owner = 'owner', name = 'name', requested_ref = null, state = 'completed',
  stage = 'checking', gaps = false, findings = [], omitted = 0, description = 'A small example project.',
  safety = null, fixable = false, score = null,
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
  const problems = total - (counts.info ?? 0)
  const verdict = safety?.critical ? `${safety.critical} confirmed threat found. The other checks were not run.`
    : counts.high ? `${counts.high} high problem found.`
    : problems
    ? `${problems} ${problems === 1 ? 'problem' : 'problems'} found, none critical or high.`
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
    comparable: done ? true : null, source_deleted: !active, score,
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
      if (safety?.blocked) return { ...empty, status: 'unavailable', reason_code: 'blocked',
        reason: safety.critical ? 'Not run, because the safety check found a confirmed threat.'
          : 'Not run, because this repository has more files than RepoDoctor reads.' }
      const eligible = [212, 98, 409, 1, 1, 18][i]
      const row = { ...empty, ...c, eligible }
      if (running && stage === 'checking' && i > 0) return { ...row, status: 'running' }
      const finding_count = findings.filter(f => f.check_key === c.key).length + (i === 0 ? omitted : 0)
      const result = { ...row, status: finding_count ? 'findings' : 'passed', analysed: eligible,
        finding_count, duration_ms: 250 }
      if (running) return result
      if (i === 3 && !gaps && !finding_count) return { ...result, status: 'not_applicable', tool_version: null,
        eligible: 0, analysed: null, reason_code: 'nothing_to_check', reason: 'There are no dependency files.' }
      if (!gaps) return result
      if (i === 0) return { ...result, status: 'partial', analysed: 210, reason_code: 'coverage_unverified',
        reason: 'Ruff opened 210 of 212 files.', notes: ['Jupyter notebooks are not covered.'] }
      if (i === 3 && !finding_count) return { ...result, status: 'unavailable', analysed: null, tool_version: null,
        reason_code: 'tool_missing', reason: 'OSV-Scanner is not installed on this computer.' }
      if (i === 4) return { ...result, status: 'failed', analysed: null,
        reason_code: 'check_failed', reason: 'The check stopped before it finished.' }
      if (i === 5) return { ...result, status: 'timed_out', analysed: null,
        reason_code: 'timed_out', reason: 'It took too long and was stopped.' }
      return result
    }),
    safety,
    severities: counts, fixable,
    verdict: done ? verdict + (gaps ? ' 3 of 8 checks could not run and 1 was incomplete.' : '')
      + (!safety?.critical && safety?.controls.some(c => ['limit', 'unverified'].includes(c.status)) ? ' The safety check was incomplete.' : '') : null,
    app_version: version, ruleset_version: '1',
  }
}

type Scan = ReturnType<typeof scan>
function gapCount(s: Scan) {
  return s.checks.filter(c => ['unavailable', 'partial', 'timed_out', 'failed'].includes(c.status)).length +
    Number(!s.safety || s.safety.controls.some(c => ['limit', 'unverified'].includes(c.status) || c.reason))
}

export type State = {
  scan?: Scan
  next?: Scan
  repositories?: Scan[]
  findings?: Finding[]
  history?: Past[]
  /** What the server says about the repair now, and after the button is pressed. */
  repair?: Repair
  started?: Repair
  missing?: string[]
  offline?: boolean
  key?: { saved: boolean; login: string | null; expires: string | null }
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
    if (pathname === '/api/key') {
      if (method === 'GET') return send(state.key ??= { saved: false, login: null, expires: null })
      if (method === 'DELETE') {
        state.key = undefined
        return route.fulfill({ status: 204 })
      }
      if (request.postDataJSON().key !== 'github_pat_right') return send({ error: { code: 'invalid_key', message: 'This is not a GitHub key.' } }, 422)
      return send(state.key = { saved: true, login: 'octo', expires: '2027-03-22' })
    }
    if (method === 'GET' && pathname === '/api/repositories') {
      const items = (state.repositories ?? []).map(s => {
        const { id, owner, name } = s.repository
        const { state, branch, created_at, finished_at, severities } = s
        const gaps = gapCount(s)
        return { id, owner, name, scan: { id: s.id, state, branch, created_at, finished_at, gaps,
          checked: s.checks.some(c => ['passed', 'findings', 'partial'].includes(c.status)), score: s.score?.total ?? null,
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
    if (!s || ![path, path + '/steps', path + '/history', path + '/findings', path + '/cancel', path + '/fix'].includes(pathname))
      return send({ error: { code: 'scan_not_found', message: 'This scan does not exist. It may have been removed.' } }, 404)
    if (method === 'POST' && pathname === path + '/cancel') {
      state.scan = scan({ id: s.id, state: 'cancelled' })
      return send(state.scan)
    }
    if (pathname === path + '/fix') {
      if (method === 'POST') state.repair = state.started
      return send(state.repair ?? { state: 'none', stage: null, error: null, result: null }, method === 'POST' ? 202 : 200)
    }
    if (method !== 'GET') throw new Error(`Unexpected ${method} ${pathname}`)
    if (pathname === path) return send(s)
    if (pathname === path + '/history') {
      const current = { id: s.id, finished_at: s.finished_at!, severities: s.severities, gaps: gapCount(s) }
      return send({ items: state.history?.slice(-12) ?? (s.state === 'completed' ? [current] : []) })
    }

    const offset = Number(p.get('offset') ?? 0)
    const limit = Number(p.get('limit') ?? 50)
    if (limit < 1 || limit > 100 || offset < 0)
      return send({ error: { code: 'invalid_request', message: 'This request is not valid.' } }, 422)
    const all = state.findings ?? []
    if (pathname === path + '/steps') {
      const items = steps(all).filter(s => !p.has('key') || s.key === p.get('key'))
      return send({ items: items.slice(offset, offset + limit), total: items.length,
        filtered_total: items.reduce((n, s) => n + s.count, 0) })
    }
    const rows = all.filter(f =>
      (!p.has('id') || p.get('id') === String(f.id)) &&
      (!p.has('step') || p.get('step') === stepKey(f)) &&
      (!p.get('check') || p.get('check') === f.check_key) &&
      (!p.get('category') || p.get('category') === f.category) &&
      (!p.get('severity') || p.get('severity') === f.severity) &&
      (!p.get('q') || [f.title, f.path, f.message, f.rule_id].some(t => t.toLowerCase().includes(p.get('q')!.toLowerCase())))
    )
    const rank = (f: Finding) => severities.indexOf(f.severity)
    rows.sort((a, b) => rank(a) - rank(b) || a.path.localeCompare(b.path) || a.start_line - b.start_line || a.id - b.id)
    return send({ items: rows.slice(offset, offset + limit).map(f => ({
      ...f, github_url: f.github_url.replace('https://github.com/owner/name/', s.repository.url + '/'),
    })), filtered_total: rows.length, stored_total: all.length,
      detected_total: Object.values(s.severities).reduce((a, b) => a + b, 0) })
  })
  return requests
}
