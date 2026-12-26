import { expect, test, type Locator, type Page } from '../../frontend/node_modules/@playwright/test'
import { AxeBuilder } from '../../frontend/node_modules/@axe-core/playwright'
import type { Repair, RepairResult } from '../../frontend/src/api'
import { finding, group, install, osv, safety, scan, score, type State } from './api'

const url = 'https://github.com/owner/name'
const reportURL = '/?scan=42'
const clockTime = new Date('2026-12-22T08:35:12Z')
const button = (root: Page | Locator, name: string | RegExp) => root.getByRole('button', { name, exact: typeof name === 'string' })
const address = (page: Page) => page.getByRole('textbox', { name: 'GitHub repository URL', exact: true })
const main = (page: Page) => page.getByRole('main')
const headline = (page: Page) => page.getByRole('heading', { level: 1 })
const section = (page: Page, name: string) => page.getByRole('region', { name, exact: true })
const trend = (page: Page) => main(page).locator('section').filter({
  has: page.getByRole('heading', { name: 'Problems over time', level: 2, exact: true }),
})
const problems = (page: Page) => page.getByRole('region', { name: /^(All problems|Notices)/ })
const results = (page: Page) => problems(page).getByRole('link')
const search = (page: Page) => page.getByRole('searchbox', { name: 'Search problems' })
const where = (page: Page) => page.getByRole('combobox', { name: 'Where' })
const chips = (page: Page) => page.getByRole('group', { name: 'How serious' })
const dialog = (page: Page) => page.getByRole('dialog')
const places = (page: Page) => dialog(page).getByRole('listitem').getByRole('link')
const code = (page: Page) => dialog(page).getByRole('region', { name: 'The code' })
const step = (page: Page) => section(page, 'Fix these first').getByRole('link', { name: /Unused import/ })
const query = (page: Page) => Object.fromEntries(new URL(page.url()).searchParams)
const noMatch = 'Nothing matches. Try another word or select Clear.'
const checkLabels = ['Python code', 'JavaScript code', 'Passwords and keys', 'Packages', 'README', 'Links', 'Java code', 'Old passwords']
const forbidden = /\b(safe|secure|clean|healthy)\b/i

const repoNames = { owner: 'w'.repeat(39), name: 'm'.repeat(100) }

function report(long = false) {
  const undefinedName = group({ key: '2'.repeat(16), severity: 'medium', rule_id: 'ruff:F821',
    title: 'Undefined name', message: 'Undefined name run.', remediation: 'Define or import the name, or correct its spelling.',
    help_url: 'https://docs.astral.sh/ruff/rules/undefined-name/' })
  const debuggerRule = group({ key: '3'.repeat(16), severity: 'medium', check: 'eslint', rule_id: 'eslint:no-debugger',
    title: 'Disallow debugger statements', message: 'Unexpected debugger statement.',
    remediation: 'Remove the debugger statement.', help_url: 'https://eslint.org/docs/latest/rules/no-debugger' })
  const findings = [
    ...Array.from({ length: 12 }, (_, i) => finding(group(), i + 1,
      i % 7 ? `src/mod-${i % 7}.py` : 'src/main.py', i < 7 ? 2 : 7)),
    finding(undefinedName, 13, 'src/start.py', 3, 'run()'),
    finding(undefinedName, 14, 'src/stop.py', 3, 'run()'),
    finding(debuggerRule, 15, 'src/view.ts', 2, 'debugger;'),
  ]
  return { scan: scan({ safety: safety(), gaps: true, findings, ...(long && repoNames) }), findings }
}

const noClamAV = 'ClamAV is not installed on this computer. Known malware was not looked for, only suspicious patterns.'
const safetyGroup = (key: string, severity: ReturnType<typeof group>['severity'], title: string, message: string, details = {}) => group({
  key: key.repeat(16), severity, check: 'safety', category: 'Security', rule_id: `safety:rule-${key}`, title, message,
  remediation: 'Look at this file before you open it.', help_url: '', details })
const bomb = finding(safetyGroup('a', 'critical', 'Decompression bomb', 'This archive unpacks to more than 1 GB from 1 MB.',
  { kind: 'threat', member: 'inner.zip > data/zeros.bin' }), 101, 'assets/bundle.zip')
const program = finding(safetyGroup('b', 'high', 'Program with a misleading name', 'This image file is a Windows program.',
  { kind: 'suspicious', files: ['docs/logo.png', 'docs/icon.png'] }), 102, 'docs/logo.png')
const script = finding(safetyGroup('c', 'medium', 'Install script downloads code', 'The postinstall script downloads a file.',
  { kind: 'suspicious' }), 103, 'package.json')
const large = finding(safetyGroup('d', 'info', 'File larger than the limit', 'This file is 240 MB.', { kind: 'limit' }), 104, 'data/map.bin')

function completed(findings: ReturnType<typeof finding>[], result = safety()) {
  return { findings, scan: scan({ findings, safety: result }) }
}

const safetyStates = {
  threat: [completed([bomb, program], safety({ decompression: ['threat', 1], signature: ['suspicious', 1],
    malware: ['unverified', 0, noClamAV] }, true)), 'Dangerous file found', 'Threat found', 'Not checked', '1', '1'],
  suspicious: [completed([program, script], safety({ malware: ['unverified', 0, noClamAV],
    install_scripts: ['suspicious', 1], signature: ['suspicious', 1] })),
    'Suspicious files found', 'None found', 'Suspicious', '0', '2'],
  limit: [completed([large], safety({ file_size: ['limit', 1] })),
    'Too large to check fully', 'None found', 'None found', '0', '0'],
  unverified: [completed([], safety({ malware: ['unverified', 0, noClamAV], nested_archive: ['not_applicable'] })),
    'Not fully checked', 'None found', 'Not checked', '0', '0'],
  passed: [completed([]), 'No threats found', 'None found', 'None found', '0', '0'],
  not_applicable: [completed([], safety(Object.fromEntries(safety().controls.map(c => [c.key, ['not_applicable']])))),
    'Not needed here', 'Not needed here', 'Not needed here', '0', '0'],
} satisfies Record<string, [ReturnType<typeof completed>, string, string, string, string, string]>

const long = 'Text before the link that is much longer than the panel is wide, so most of it is cut. '
const repaired: RepairResult = {
  fixed: { links: 2, osv: 13, ruff: 0 },
  files: [
    { path: 'packages/web/package-lock.json', changes: null, more: 0, hidden: null, packages: [
      { name: 'vite', from: ['7.3.6'], to: ['7.3.8'] }, { name: '@scope/' + 'very-long-name-'.repeat(5), from: ['1.0.0', '2.0.0'], to: ['2.0.1'] },
      { name: 'helper', from: [], to: ['1.0.0'] }] },
    { path: 'README.md', packages: null, hidden: null, more: 3, changes: [
      { line: 38, old: long + '[me](github.com/me)' + long, new: long + '[me](https://github.com/me)' + long },
      { line: 40, old: '[line withheld: possible secret]', new: '[line withheld: possible secret]' },
      { line: 1, old: 'import os', new: null }] },
    { path: 'setup.py', packages: null, changes: null, more: 0, hidden: 'The secret check could not read this file, so its lines are not shown here.' },
  ],
  left: [{ what: 'vitest 3.2.7', path: 'packages/web/package-lock.json', count: 2,
    why: 'The fix is in version 4.1.11. That is a big step, and it can break your code. Update it yourself and run your tests.' }],
  new: [], notes: ['RepoDoctor did not open the web addresses it completed. Click each of them once.'], unchecked: [],
}
const repair = (changes: Partial<Repair>): Repair => ({ state: 'running', stage: 'download', error: null, result: null, ...changes })

async function noOverflow(page: Page) {
  expect(await page.evaluate(() => [document.documentElement, ...document.querySelectorAll('dialog[open]')]
    .map(el => el.scrollWidth - el.clientWidth).filter(x => x > 0)), 'horizontal overflow').toEqual([])
}

async function checkGaps(page: Page) {
  const note = main(page).getByRole('paragraph').filter({ hasText: /Not everything could be checked/i })
  const checks = section(page, 'What was checked')
  for (const [name, label, reason] of [
    ['Python code', 'Partly checked', 'Ruff opened 210 of 212 files.'],
    ['Packages', 'Not checked', 'OSV-Scanner is not installed on this computer.'],
    ['README', 'Failed', 'The check stopped before it finished.'],
    ['Links', 'Took too long', 'It took too long and was stopped.'],
  ] as const) {
    await expect(note).toContainText(new RegExp(name, 'i'))
    const card = checks.locator('div').filter({ has: page.getByRole('heading', { name, exact: true }) })
      .filter({ has: page.getByText(label, { exact: true }) }).last()
    await expect(card).toContainText(reason)
    await expect(card).not.toContainText(/No problems|\b0 problems/)
    await expect(card.getByText(label, { exact: true })).toBeVisible()
  }
  await expect(button(note, 'See why')).toBeVisible()
  await expect(note.locator('..')).toHaveCSS('background-color', /^rgb\((246, 227, 178|53, 42, 16)\)$/)
}

async function panelReady(page: Page, name: string) {
  const panel = page.getByRole('dialog', { name, exact: true })
  await expect(panel.getByRole('heading', { level: 2, name, exact: true })).toBeFocused()
  expect(await panel.evaluate(d => d instanceof HTMLDialogElement && d.matches(':modal'))).toBe(true)
}

async function checkCode(page: Page) {
  await expect(code(page)).toHaveText(/^1\s*# Application\s*2\s*import os$/)
  for (const text of [group().why, group().remediation, 'Ruff', 'F401', 'Medium', 'a1b2c3d'])
    await expect(dialog(page)).toContainText(text)
  await expect(dialog(page).getByRole('link', { name: 'Open on GitHub' }))
    .toHaveAttribute('href', url + '/blob/' + 'a1b2c3d4'.repeat(5) + '/src/main.py#L2')
  await expect(dialog(page).getByRole('link', { name: 'Read more' })).toHaveAttribute('href', group().help_url)
}

for (const colorScheme of ['light', 'dark'] as const) {
  for (const width of [320, 768, 1366]) {
    test.describe(colorScheme + ' ' + width, () => {
      test.use({ colorScheme, viewport: { width, height: 768 } })
      test.beforeEach(async ({ page }) => { await page.clock.setFixedTime(clockTime) })

      async function inspect(page: Page, name: string) {
        await page.evaluate(() => document.fonts.ready)
        await expect(page.locator('html')).toHaveAttribute('data-theme', colorScheme)
        await expect(page.locator('body')).not.toContainText(forbidden)
        const y = await page.evaluate(() => scrollY)
        await page.screenshot({ path: 'test-results/shots/' + [name, colorScheme, width].join('-') + '.png', fullPage: true })
        await page.evaluate(y => scrollTo(0, y), y) // the picture moves the page, and the next click would miss
        await noOverflow(page)
        if (width !== 768) {
          const { violations } = await new AxeBuilder({ page })
            .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
          expect.soft(violations.map(v => [v.id, v.nodes.map(n => [n.target, n.failureSummary])]), name).toEqual([])
        }
      }

      test('start, recent scans and return home', async ({ page }) => {
        const repositories = Array.from({ length: 10 }, (_, i) => scan({
          id: 42 - i, name: 'project-' + i, safety: safety(), findings: [finding()],
        }))
        await install(page, { repositories, scan: repositories[0], findings: [finding()], missing: ['Gitleaks', 'OSV-Scanner'] })
        await page.goto('/')
        await expect(address(page)).toBeFocused()
        await expect(button(page, 'Scan repository')).toBeVisible()
        await expect(headline(page)).toHaveText('Check a GitHub repository')
        for (const text of ['Scan only repositories you own or trust', 'on this computer', 'package names and versions', 'osv.dev', 'Gitleaks', 'The check "Passwords and keys" cannot run.', 'OSV-Scanner'])
          await expect(main(page)).toContainText(text)
        const recent = section(page, 'Recent scans').getByRole('link')
        await expect(recent).toHaveCount(4)
        for (let i = 0; i < 4; i++) await expect(recent.nth(i)).toHaveAccessibleName(new RegExp('project-' + i))
        await inspect(page, 'start')
        await page.getByText('Check a private repository').click()
        await page.getByLabel('Copy the key and paste it here').fill('wrong')
        await button(page, 'Save the key').click()
        await expect(page.getByRole('alert')).toBeVisible()
        await inspect(page, 'start-key')
        await page.getByLabel('Copy the key and paste it here').fill('github_pat_right')
        await button(page, 'Save the key').click()
        await expect(button(page, 'Remove the key')).toBeVisible()
        await inspect(page, 'start-key-saved')
        await recent.first().click()
        await expect(page).toHaveURL(reportURL)
        await expect(main(page)).toContainText('owner/project-0')
        await page.getByRole('link', { name: 'New scan', exact: true }).click()
        await expect(page).toHaveURL('/')
        await expect(address(page)).toBeFocused()
      })

      test('the Fix button, from the report to the changed files', async ({ page }) => {
        const state: State = { ...report(), started: repair({}) }
        state.scan!.fixable = true
        const requests = await install(page, state)
        await page.goto(reportURL)
        await expect(step(page)).toContainText('Easy fix')
        await main(page).getByRole('link', { name: 'Fix the easy ones' }).click()
        await panelReady(page, 'Fix the easy problems')
        await expect(dialog(page)).toContainText('Unused import')
        await expect(dialog(page)).toContainText('sends nothing to GitHub')
        await expect(dialog(page)).not.toContainText('Undefined name')
        await inspect(page, 'fix-start')
        expect(requests.filter(r => r.method() === 'POST')).toEqual([])
        await button(dialog(page), 'Start fixing').click()
        await panelReady(page, 'Fixing your project')
        const now = dialog(page).locator('[aria-current=step]')
        await expect(now).toContainText('Getting the code')
        state.repair = repair({ stage: 'repair' })
        await expect(now).toContainText('Repairing the files')
        await expect(dialog(page).getByRole('status')).toHaveText('Repairing the files')
        await inspect(page, 'fix-working')

        state.repair = repair({ state: 'done', stage: 'recheck', result: {
          ...repaired, new: [{ what: 'vite 7.3.8', path: 'package-lock.json', why: 'No fix is published yet.', count: 1 }], unchecked: ['ruff'] } })
        await panelReady(page, '15 problems fixed')
        await expect(dialog(page)).toContainText('2 in links and 13 in packages. Checked again after the change.')
        await expect(dialog(page)).toContainText('RepoDoctor did not run it')
        for (const text of ['1 new problem came with the changes', 'Not everything could be checked this time: Python code.', '2 problems still open', 'did not open the web addresses'])
          await expect(dialog(page)).toContainText(text)
        await expect(dialog(page).locator('.gap').first()).toHaveCSS('background-color', /^rgb\((246, 227, 178|53, 42, 16)\)$/)
        const line = dialog(page).getByRole('group', { name: 'Line 38' })
        await expect(line.locator('ins')).toHaveText('https://')
        await expect(line).toContainText('…')
        await expect(dialog(page).getByRole('group', { name: 'Line 40' })).toHaveText('40[line withheld: possible secret]')
        await expect(dialog(page)).toContainText('3 more changes in the downloaded file.')
        await expect(dialog(page).getByRole('link', { name: 'the upload page of GitHub' })).toHaveAttribute('href', url + '/upload/main')
        await inspect(page, 'fix-done')
        const download = page.waitForEvent('download')
        await dialog(page).getByRole('link', { name: 'Download 3 files' }).click()
        expect((await download).url()).toMatch(/\/api\/scans\/42\/fix\/files$/) // a download never reaches the mock server
        await page.reload()
        await panelReady(page, '15 problems fixed')
        expect(requests.filter(r => r.method() === 'POST')).toHaveLength(1)
        await button(dialog(page), 'Close').click()
        await expect(page).toHaveURL(reportURL)
      })

      test('queued, cancel and retry', async ({ page }) => {
        const requests = await install(page, { scan: scan({ state: 'queued' }), next: scan({ id: 43, state: 'queued' }) })
        await page.goto(reportURL)
        await expect(headline(page)).toContainText('Waiting for another scan to finish')
        await inspect(page, 'queued')
        await button(page, 'Cancel').click()
        await expect(main(page)).toContainText('Scan cancelled')
        await expect(main(page)).toContainText('No results were saved.')
        await expect(button(page, 'Cancel')).toHaveCount(0)
        await inspect(page, 'cancelled')
        await button(page, 'Scan again').click()
        await expect(page).toHaveURL('/?scan=43')
        const posts = requests.filter(r => r.method() === 'POST')
        expect(posts.map(r => [new URL(r.url()).pathname, r.headers()['x-repodoctor']])).toEqual([
          ['/api/scans/42/cancel', '1'], ['/api/scans', '1'],
        ])
        expect(posts[1]!.postDataJSON()).toEqual({ url })
      })

      test('running, reconnecting and finished live', async ({ page }) => {
        const state: State = { scan: scan({ state: 'running', safety: safety() }) }
        await install(page, state)
        await page.goto(reportURL)
        await expect(headline(page)).toHaveText('Checking the code')
        await expect(page.getByTestId('elapsed')).toHaveText('0:12')
        await expect(main(page)).not.toContainText('%')
        await expect(page.getByRole('progressbar')).toHaveCount(0)
        await expect(button(page, 'Cancel')).toBeVisible()
        await expect(main(page)).toContainText('3 of 10 steps done')
        await inspect(page, 'running')
        state.offline = true
        await expect(page.getByRole('alert')).toHaveText('Reconnecting. The last known state is shown.')
        await expect(headline(page)).toHaveText('Checking the code')
        for (const text of ['owner/name', '3 of 10 steps done', 'No problems', ...checkLabels])
          await expect(main(page)).toContainText(text)
        await inspect(page, 'stopped')
        state.scan = scan({ safety: safety() })
        state.offline = false
        await expect(button(page, 'See the report')).toBeVisible()
        await expect(page.getByRole('alert')).toHaveCount(0)
        await expect(main(page)).toContainText('10 of 10 steps done')
        await expect(button(page, 'Scan again')).toHaveCount(0)
        await inspect(page, 'finished-live')
        await button(page, 'See the report').click()
        await expect(button(page, 'Scan again')).toBeVisible()
      })

      test('failed scan', async ({ page }) => {
        const failed = scan({ state: 'failed' })
        await install(page, { next: failed })
        await page.goto('/')
        await address(page).fill(url)
        await button(page, 'Scan repository').click()
        await expect(page).toHaveURL(reportURL)
        await expect(page.getByRole('alert')).toContainText(failed.error!.message)
        await expect(button(page, 'Scan again')).toBeVisible()
        await expect(button(page, 'Delete')).toBeVisible()
        await inspect(page, 'failed')
      })

      for (const gaps of [false, true]) {
        test('no findings ' + (gaps ? 'with' : 'without') + ' gaps', async ({ page }) => {
          await install(page, { scan: scan({ gaps, safety: safety() }) })
          await page.goto(reportURL)
          await expect(headline(page)).toHaveText(gaps ? 'No problems found in what was checked' : 'No problems found')
          await expect(trend(page)).toContainText('This is the first scan.')
          await expect(problems(page)).toHaveCount(0)
          const checks = section(page, 'What was checked')
          await expect(checks.getByText('No problems', { exact: true })).toHaveCount(gaps ? 4 : 7)
          if (gaps) await checkGaps(page)
          else await expect(checks).toContainText('Not needed here')
          await inspect(page, gaps ? 'zero-gaps' : 'zero')
        })
      }

      test('full report with gaps and maximum length names', async ({ page }) => {
        const full = report(true)
        await install(page, { ...full, history: [
          { id: 40, finished_at: '2026-12-20T08:30:00Z', severities: { high: 2, low: 18 }, gaps: 0 },
          { id: 41, finished_at: '2026-12-21T08:30:00Z', severities: { high: 1, low: 17 }, gaps: 0 },
          { id: 42, finished_at: full.scan.finished_at!, severities: full.scan.severities, gaps: 4 },
        ] })
        await page.goto(reportURL)
        await expect(trend(page)).toContainText('Not fully checked')
        await expect(main(page)).toContainText(repoNames.owner + '/' + repoNames.name)
        await expect(headline(page)).toHaveText('No serious problems found in what was checked')
        await expect(main(page).getByRole('heading', { level: 2 })).toHaveText([
          'Problems over time', 'Where the problems are', 'Fix these first', 'Repository safety', 'What was checked', 'All problems',
        ])
        await checkGaps(page)
        const checks = section(page, 'What was checked')
        for (const label of checkLabels) await expect(checks.getByRole('heading', { name: label, exact: true })).toBeVisible()
        await expect(checks.getByRole('link', { name: '14 problems', exact: true })).toBeVisible()
        await expect(checks.getByRole('link', { name: '1 problem', exact: true })).toBeVisible()
        await expect(section(page, 'Fix these first').getByRole('link')).toHaveText([
          /Undefined name/, /debugger statements/, /Unused import/,
        ])
        await expect(results(page)).toHaveCount(10)
        await inspect(page, 'gaps')
      })

      test('score with every kind of area', async ({ page }) => {
        const points = { packages: 13, upkeep: 72, docs: 85, code: 97, setup: null }
        const full = score(61, points, { limited: true })
        full.areas.find(a => a.key === 'tests')!.partial = true
        Object.assign(full.areas.find(a => a.key === 'setup')!, { needed: false, reason: 'There is no program code.' })
        const findings = [finding(), osv(20, 'tinypool', '1.0', '1.2', 'critical')]
        const long = scan({ safety: safety(), gaps: true, findings, score: full, ...repoNames })
        await install(page, { scan: long, findings, repositories: [long, scan({ id: 41, name: 'good', score: score(95) }), scan({ id: 40, name: 'poor', score: score(9) }), scan({ id: 39, name: 'old' })] })
        await page.goto(reportURL)
        await expect(headline(page)).toHaveText('Packages is the weakest area')
        for (const area of await page.locator('.points summary').all()) if (!await area.evaluate(el => (el.parentElement as HTMLDetailsElement).open)) await area.click()
        await page.getByText('How the score works').click()
        await inspect(page, 'score')
        await page.goto('/')
        await expect(section(page, 'Recent scans').getByRole('link')).toHaveCount(4)
        await inspect(page, 'start-scores')
      })

      for (const [name, [state, overall, ...facts]] of Object.entries(safetyStates)) {
        test('repository safety ' + name, async ({ page }) => {
          await install(page, state)
          await page.goto(reportURL)
          const safety = section(page, 'Repository safety')
          await expect(safety.getByRole('paragraph').first()).toHaveText(overall)
          await expect(safety.getByRole('term')).toHaveText(['File bombs', 'Malware', 'Critical findings', 'Suspicious files'])
          await expect(safety.getByRole('definition')).toHaveText(facts)
          if (name === 'threat') {
            await expect(headline(page)).toHaveText('1 dangerous file found')
            await expect(main(page)).toContainText('Do not download or open')
            await expect(section(page, 'What was checked').getByText('Not checked', { exact: true })).toHaveCount(8)
          }
          if (name === 'limit' || name === 'unverified') {
            await expect(headline(page)).toContainText('in what was checked')
            await expect(main(page)).toContainText(/Not everything could be checked: dangerous files/i)
          }
          if (name === 'limit') {
            await expect(safety).toContainText('This says nothing about intent.')
            await expect(section(page, 'Nothing found to fix').getByRole('link')).toHaveCount(0)
            await expect(section(page, 'Notices')).toBeVisible()
          }
          if (state.findings.length) await expect(results(page)).toHaveCount(state.findings.length)
          if (state.scan.safety!.critical || state.scan.safety!.suspicious)
            await expect(section(page, 'Fix these first').getByRole('link')).toHaveCount(2)
          const toggle = button(safety, 'Show all 14 checks')
          await expect(toggle).toHaveAttribute('aria-expanded', 'false')
          await inspect(page, 'safety-' + name)
          await toggle.press('Enter')
          const controls = safety.getByRole('listitem')
          await expect(controls).toHaveCount(14)
          await expect(button(safety, 'Hide the checks')).toHaveAttribute('aria-expanded', 'true')
          if (name === 'unverified') {
            await expect(controls.filter({ hasText: 'Malware and programs' })).toContainText(noClamAV)
            await expect(controls.filter({ hasText: 'Nested archives' })).toContainText(/not needed here/i)
          }
          await inspect(page, 'safety-' + name + '-open')
          await button(safety, 'Hide the checks').press('Enter')
          await expect(controls).toHaveCount(0)
        })
      }

      test('missing safety data is explicitly unchecked and has no filter', async ({ page }) => {
        await install(page, { scan: scan({ findings: [finding()] }), findings: [finding()] })
        await page.goto(reportURL)
        await expect(section(page, 'Repository safety')).toContainText('Not checked')
        await expect(headline(page)).toContainText('in what was checked')
        await expect(results(page)).toHaveCount(1)
        await expect(where(page).getByRole('option', { name: 'Dangerous files' })).toHaveCount(0)
        await inspect(page, 'safety-missing')
      })

      test('safety in progress and suspicious result while checking', async ({ page }) => {
        const state: State = { scan: scan({ state: 'running', stage: 'safety' }) }
        await install(page, state)
        await page.goto(reportURL)
        await expect(page.getByRole('status')).toContainText('Looking for dangerous files')
        await expect(main(page).getByText('Waiting', { exact: true })).toHaveCount(8)
        await inspect(page, 'safety-running')
        state.scan = scan({ state: 'running', safety: safety({ signature: ['suspicious', 2] }) })
        await expect(main(page)).toContainText('Suspicious files')
        await expect(main(page).getByRole('link')).toHaveCount(0)
        await inspect(page, 'safety-checking')
      })

      test('step, finding, Back, Close and Escape restore focus', async ({ page }) => {
        await install(page, report())
        await page.goto(reportURL)
        const opener = step(page)
        await expect(opener).toHaveAccessibleName(/7 files.*12 low/)
        await opener.click()
        await panelReady(page, 'Unused import')
        expect(query(page)).toEqual({ scan: '42', step: group().key })
        await expect(places(page)).toHaveCount(12)
        await inspect(page, 'step')
        await places(page).filter({ hasText: 'src/main.py, line 2' }).click()
        await panelReady(page, group().message)
        expect(query(page)).toEqual({ scan: '42', step: group().key, finding: '1' })
        await checkCode(page)
        await inspect(page, 'finding')
        await button(dialog(page), 'Back').click()
        await panelReady(page, 'Unused import')
        expect(query(page)).toEqual({ scan: '42', step: group().key })
        await button(dialog(page), 'Close').click()
        await expect(page).toHaveURL(reportURL)
        await expect(opener).toBeFocused()
        await opener.press('Enter')
        await panelReady(page, 'Unused import')
        await page.keyboard.press('Escape')
        await expect(dialog(page)).toHaveCount(0)
        await expect(opener).toBeFocused()
        await expect(page).toHaveURL(reportURL)
      })

      test('delete starts on Keep it, restores focus and deletes once', async ({ page }) => {
        const s = scan({ safety: safety() })
        const requests = await install(page, { scan: s, repositories: [s] })
        await page.goto(reportURL)
        const remove = button(page, 'Delete')
        await remove.click()
        const confirm = page.getByRole('dialog', { name: 'Delete owner/name?', exact: true })
        await expect(button(confirm, 'Keep it')).toBeFocused()
        expect(await confirm.evaluate(d => d instanceof HTMLDialogElement && d.matches(':modal'))).toBe(true)
        const box = (await confirm.boundingBox())!
        expect(box.height).toBeLessThan(420)
        expect(Math.abs(box.y * 2 + box.height - 768)).toBeLessThan(3) // in the middle
        await inspect(page, 'delete')
        await button(confirm, 'Keep it').click()
        await expect(confirm).toBeHidden()
        await expect(remove).toBeFocused()
        expect(requests.filter(r => r.method() === 'DELETE')).toHaveLength(0)
        await remove.click()
        await button(confirm, 'Delete all results').click()
        await expect(page).toHaveURL('/')
        await expect(address(page)).toBeFocused()
        await expect(page.getByRole('link', { name: /^name\b/ })).toHaveCount(0)
        expect(requests.filter(r => r.method() === 'DELETE').map(r => [new URL(r.url()).pathname, r.headers()['x-repodoctor']]))
          .toEqual([['/api/repositories/142', '1']])
      })

      test('no match and Clear', async ({ page }) => {
        await install(page, report())
        await page.goto(reportURL)
        await search(page).fill('absent')
        await expect(problems(page)).toContainText(noMatch)
        await expect(page).toHaveURL(reportURL)
        await inspect(page, 'no-match')
        await button(page, 'Clear').click()
        await expect(search(page)).toHaveValue('')
        await expect(results(page)).toHaveCount(10)
        await expect(button(page, 'Clear')).toHaveCount(0)
      })
    })
  }
}

test('invalid and empty addresses send nothing and leave the text', async ({ page }) => {
  const requests = await install(page)
  await page.goto('/')
  for (const value of ['', 'https://example.org/owner/project']) {
    await address(page).fill(value)
    await button(page, 'Scan repository').click()
    await expect(page.getByRole('alert')).toHaveText('Enter a GitHub repository URL, such as https://github.com/owner/project.')
    await expect(address(page)).toHaveValue(value)
    await expect(address(page)).toBeFocused()
  }
  expect(requests.filter(r => r.method() === 'POST')).toHaveLength(0)
})

test('server rejection keeps the entered address', async ({ page }) => {
  await install(page)
  const message = 'This repository is private.'
  await page.route('**/api/scans', route => route.fulfill({ status: 422, json: { error: { code: 'private', message } } }))
  await page.goto('/')
  const value = 'github.com/owner/project/tree/feature'
  await address(page).fill(value)
  await button(page, 'Scan repository').click()
  await expect(page.getByRole('alert')).toHaveText(message)
  await expect(address(page)).toHaveValue(value)
  await expect(button(page, 'Scan repository')).toBeEnabled()
})

test('the key for private repositories is sent once and then forgotten by the page', async ({ page }) => {
  await page.clock.setFixedTime(clockTime)
  const requests = await install(page)
  await page.goto('/')
  const field = page.getByLabel('Copy the key and paste it here')
  await expect(field).toBeHidden()
  await page.getByText('Check a private repository').click()
  const link = page.getByRole('link', { name: 'Open the key page on GitHub' })
  const target = new URL((await link.getAttribute('href'))!)
  expect(target.origin + target.pathname).toBe('https://github.com/settings/personal-access-tokens/new')
  const { name, expires_in, contents, ...rest } = Object.fromEntries(target.searchParams)
  expect([name, expires_in, contents, Object.keys(rest)]).toEqual(['RepoDoctor', '90', 'read', ['description']])
  await expect(field).toHaveAttribute('type', 'password')
  await expect(button(page, 'Save the key')).toBeDisabled()

  await field.fill('github_pat_wrong')
  await button(page, 'Save the key').click()
  await expect(page.getByRole('alert')).toHaveText('This is not a GitHub key.')
  await expect(field).toBeFocused()
  await field.fill('github_pat_right')
  await field.press('Enter')
  await expect(page.getByText('Private repositories are on.')).toBeVisible()
  await expect(main(page)).toContainText('with the key of octo, until 22 Mar 2027.')
  await expect(field).toHaveCount(0)
  expect(await page.evaluate(() => document.documentElement.outerHTML + JSON.stringify({ ...localStorage, ...sessionStorage }) + location.href))
    .not.toContain('github_pat_right')
  expect(requests.filter(r => r.method() === 'PUT')).toHaveLength(2)

  await button(page, 'Remove the key').click()
  await expect(page.getByRole('link', { name: 'Delete it on GitHub too' })).toBeVisible()
  await expect(page.getByText('Check a private repository')).toBeVisible()
})

test('an expired key asks for a new one', async ({ page }) => {
  await page.clock.setFixedTime(clockTime)
  await install(page, { key: { saved: true, login: 'octo', expires: '2026-12-21' } })
  await page.goto('/')
  await expect(page.getByText('Your GitHub key has expired')).toBeVisible()
  await expect(page.getByLabel('Copy the key and paste it here')).toBeVisible()
  await button(page, 'Remove the key').click()
  await expect(page.getByRole('link', { name: 'Delete it on GitHub too' })).toBeVisible()
  await expect(button(page, 'Remove the key')).toHaveCount(0)
})

test('the score shows the weakest area first and explains every lost point', async ({ page }) => {
  await page.clock.setFixedTime(clockTime)
  const findings = [finding(), osv(20, 'tinypool', '1.0', '1.2', 'critical')]
  const scored = scan({ safety: safety(), findings, score: score(61, { packages: 13, tests: 0, setup: null }, { focus: 'packages' }) })
  await install(page, { scan: scored, findings, repositories: [scored] })
  await page.goto(reportURL)
  // Testing has fewer points, but a serious problem comes first.
  await expect(headline(page)).toHaveText('Start with packages')
  await expect(main(page)).toContainText('the score goes from 61 to 96.')
  await expect(main(page)).toContainText('61out of 100')
  await expect(page.getByRole('complementary').getByRole('link', { name: /61 of 100 points.*Needs work/ })).toHaveCount(1)
  const areas = section(page, 'Points for each area')
  await expect(areas.locator('.points > li')).toHaveText([/^Testing.*0\/100/, /^Packages.*13\/100/, /^Security/, /^Code quality/, /^Documentation/, /^Maintainability/, /^Project setup.*Not checked/])
  await expect(areas.locator('.points details[open]')).toHaveCount(1)
  await expect(areas).toContainText('6 of 7 areas count for this project.')
  await expect(areas.getByRole('listitem').filter({ hasText: 'Something is missing' }).first()).toContainText('−100 points')
  await expect(section(page, 'Where the problems are')).toHaveCount(0)
  await areas.locator('summary', { hasText: 'Packages' }).focus()
  await page.keyboard.press('Enter')
  await areas.getByRole('link', { name: 'See these problems' }).click()
  await expect(results(page)).toHaveCount(1)
  expect(query(page)).toMatchObject({ category: 'Dependencies' })
})

test('no score for a threat, without the secret check, and for an old scan', async ({ page }) => {
  const area = section(page, 'Points for each area')
  await install(page, completed([bomb], safety({ decompression: ['threat', 1] }, true)))
  await page.goto(reportURL)
  await expect(headline(page)).toHaveText('1 dangerous file found')
  await expect(area).toHaveCount(0)
  await expect(main(page)).not.toContainText(/out of 100/)

  await install(page, { scan: scan({ safety: safety(), gaps: true, findings: [finding()], score: score(null, { security: null }) }), findings: [finding()] })
  await page.goto(reportURL)
  await expect(main(page)).toContainText('There is no score, because the check for passwords and keys gave no result.')
  await expect(main(page)).not.toContainText('out of 100')
  await expect(area).toContainText('Not checked')

  await install(page, { scan: scan({ safety: safety(), findings: [finding()] }), findings: [finding()] })
  await page.goto(reportURL)
  await expect(main(page)).toContainText('Scan again to get a score out of 100.')
  await expect(area).toHaveCount(0)
})

test('full points still say what a scan cannot prove', async ({ page }) => {
  const perfect = scan({ safety: safety(), score: score(100) })
  await install(page, { scan: perfect, repositories: [perfect] })
  await page.goto(reportURL)
  await expect(headline(page)).toHaveText('No problems found')
  await expect(main(page)).toContainText('This does not prove that the code has no mistakes.')
  await expect(section(page, 'Points for each area').locator('details[open]')).toHaveCount(0)
})

test('two submits while waiting start one scan', async ({ page }) => {
  const requests = await install(page)
  const gate = Promise.withResolvers<void>()
  await page.route('**/api/scans', async route => {
    await gate.promise
    await route.fallback()
  })
  await page.goto('/')
  await address(page).fill('owner/project')
  await address(page).press('Enter')
  await expect(button(page, 'Scan repository')).toBeDisabled()
  await address(page).press('Enter')
  gate.resolve()
  await expect(page).toHaveURL(reportURL)
  await expect(button(page, 'Cancel')).toBeVisible()
  expect(requests.filter(r => r.method() === 'POST').map(r => r.postDataJSON())).toEqual([{ url: 'owner/project' }])
})

async function freeze(page: Page) {
  await page.clock.install({ time: new Date(clockTime.getTime() - 60000) })
  await page.clock.pauseAt(clockTime)
}

test('polls once a second, announces only stage changes and waits after completion', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 360 })
  await freeze(page)
  const state: State = { scan: scan({ state: 'running' }) }
  const requests = await install(page, state)
  const reads = () => requests.filter(r => new URL(r.url()).pathname === '/api/scans/42').length
  await page.goto(reportURL)
  const status = page.getByRole('status')
  await expect(status).toHaveCount(1)
  await expect(status).toHaveText(/Checking the code/)
  const announcements = await status.evaluateHandle(element => {
    const changes: string[] = []
    new MutationObserver(() => changes.push(element.textContent!))
      .observe(element, { childList: true, characterData: true, subtree: true })
    return changes
  })
  await button(page, 'Cancel').focus()
  await page.evaluate(async () => { await document.fonts.ready; scrollTo(0, 160) })
  expect(await page.evaluate(() => scrollY)).toBe(160)
  for (let i = 1; i <= 3; i++) {
    if (i === 2) state.scan = scan({ state: 'running', stage: 'finalizing' })
    if (i === 3) state.scan = scan({ safety: safety() })
    await page.clock.runFor(999)
    expect(reads()).toBe(i)
    const received = page.waitForEvent('requestfinished', r => new URL(r.url()).pathname === '/api/scans/42')
    await page.clock.runFor(1)
    await received
    expect(reads()).toBe(i + 1)
    if (i === 1) {
      await expect(page.getByTestId('elapsed')).toHaveText('0:13')
      expect(await announcements.jsonValue()).toEqual([])
    } else if (i === 2) {
      await expect(status).toHaveText(/Writing the report/)
      await expect(main(page).getByText('No problems', { exact: true })).toHaveCount(8)
    }
    await expect(button(page, i === 3 ? 'See the report' : 'Cancel')).toBeFocused()
    expect(await page.evaluate(() => scrollY)).toBeGreaterThan(100) // no jump to the top
  }
  await page.clock.runFor(5000)
  expect(reads()).toBe(4)
  expect(await announcements.jsonValue()).toEqual([expect.stringMatching(/Writing the report/), expect.stringMatching(/finished|No problems found/i)])
  await expect(button(page, 'See the report')).toBeVisible()
  await expect(button(page, 'Scan again')).toHaveCount(0)
  await page.reload()
  await expect(button(page, 'Scan again')).toBeVisible()
  await expect(button(page, 'See the report')).toHaveCount(0)
})

test('Cancel on a running scan shows Stopping until the server finishes', async ({ page }) => {
  const state: State = { scan: scan({ state: 'running' }) }
  await install(page, state)
  await page.route('**/api/scans/42/cancel', route => {
    expect(route.request().method()).toBe('POST')
    state.scan!.cancel_requested = true
    return route.fulfill({ json: state.scan })
  })
  await page.goto(reportURL)
  await button(page, 'Cancel').click()
  await expect(button(page, 'Stopping')).toBeDisabled()
  state.scan = scan({ state: 'cancelled' })
  await expect(headline(page)).toHaveText('Scan cancelled')
  await expect(main(page)).toContainText('No results were saved.')
})

async function tabTo(page: Page, target: Locator) {
  await expect(target).toBeVisible()
  for (let i = 0; i < 45 && !await target.evaluate(el => el === document.activeElement); i++)
    await page.keyboard.press('Tab')
  await expect(target).toBeFocused()
}

test('keyboard only from the address to a finding and its code', async ({ page }) => {
  const result = report()
  const state: State = { ...result, next: scan({ state: 'queued' }) }
  const requests = await install(page, state)
  await page.goto('/')
  await expect(address(page)).toBeFocused()
  await page.keyboard.type(url)
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(reportURL)
  await expect(button(page, 'Cancel')).toBeVisible()
  expect(requests.filter(r => r.method() === 'POST').map(r => [r.postDataJSON(), r.headers()['x-repodoctor']]))
    .toEqual([[{ url }, '1']])
  state.scan = result.scan
  async function activate(target: Locator) {
    await tabTo(page, target)
    await expect(target).toHaveCSS('outline-style', 'solid')
    await page.keyboard.press('Enter')
  }
  await activate(button(page, 'See the report'))
  await activate(section(page, 'What was checked').getByRole('link', { name: '14 problems' }))
  await expect(page).toHaveURL(reportURL + '&check=ruff')
  await expect(problems(page)).toBeFocused()
  await activate(results(page).filter({ hasText: 'src/main.py, line 2' }))
  await panelReady(page, group().message)
  await tabTo(page, code(page))
  await checkCode(page)
})

test('graph shows real totals and marks the incomplete scan on keyboard focus', async ({ page }) => {
  const current = completed([finding()])
  await install(page, { ...current, history: [
    { id: 40, finished_at: '2026-12-20T08:30:00Z', severities: { critical: 1, high: 2, low: 5, info: 1 }, gaps: 0 },
    { id: 41, finished_at: '2026-12-21T08:30:00Z', severities: { high: 1, medium: 3 }, gaps: 2 },
    { id: 42, finished_at: current.scan.finished_at!, severities: current.scan.severities, gaps: 0 },
  ] })
  await page.goto(reportURL)
  const graph = trend(page)
  await expect(graph).toContainText('3 fewer than the scan before')
  await expect(graph).toContainText('Not fully checked')
  const points = graph.getByRole('list', { name: 'Scans, oldest first' }).getByRole('listitem')
  await expect(points).toHaveCount(3)
  await tabTo(page, points.first())
  for (const [i, total, serious] of [[0, 8, 3], [1, 4, 1], [2, 1, 0]] as const) {
    if (i) await page.keyboard.press('Tab')
    const point = points.nth(i)
    await expect(point).toBeFocused()
    await expect(point.getByText(total === 1 ? '1 problem' : total + ' problems', { exact: true })).toBeVisible()
    await expect(point.getByText(serious + ' serious', { exact: true })).toBeVisible()
    await expect(point.getByText('Not everything was checked', { exact: true })).toHaveCount(i === 1 ? 1 : 0)
  }
  const words = points.last().getByText('1 problem', { exact: true })
  expect((await words.boundingBox())!.height).toBeLessThan(30) // one line, not a narrow column
  await page.keyboard.press('Escape')
  await expect(points.last()).toBeFocused()
  await expect.poll(() => points.last().getByText('1 problem', { exact: true }).evaluate(el => el.getBoundingClientRect().width)).toBe(0)
})

test('the graph shows the score, and the problems on request', async ({ page }) => {
  const past = (id: number, total: number | null, critical: number) =>
    ({ id, finished_at: `2026-12-${id - 20}T08:30:00Z`, severities: critical ? { critical } : {}, gaps: 0, score: total })
  const scored = scan({ safety: safety(), score: score(96) })
  const state: State = { scan: scored, history: [past(39, null, 5), past(40, 60, 4), past(41, 61, 4), past(42, 96, 0)] }
  await install(page, state)
  await page.goto(reportURL)
  const graph = main(page).locator('section.trend')
  const points = graph.getByRole('list', { name: 'Scans, oldest first' }).getByRole('listitem')
  await expect(graph.getByRole('heading')).toHaveText('Score over time')
  await expect(graph).toContainText('35 points higher than the scan before.')
  await expect(points).toHaveText([/60 of 100 points, 4 problems/, /61 of 100 points/, /96 of 100 points, 0 problems/])
  await button(graph, 'Problems').click()
  await expect(graph.getByRole('heading')).toHaveText('Problems over time')
  await expect(graph).toContainText('4 fewer than the scan before.')
  await expect(points).toHaveCount(4) // the old scan has no score, but it has problems
  await noOverflow(page)

  state.history = [past(41, null, 1), past(42, 96, 0)] // one score is not a line
  await page.reload()
  await expect(graph.getByRole('heading')).toHaveText('Problems over time')
  await expect(button(graph, 'Score')).toHaveCount(0)
})

test('Save as PDF prints the whole report in light colours', async ({ page }) => {
  await page.clock.setFixedTime(clockTime)
  await page.emulateMedia({ colorScheme: 'dark' })
  const findings = [finding(), ...Array.from({ length: 24 }, (_, i) => osv(20 + i, 'package-' + i, '1.0', '1.2', 'critical'))]
  const long = scan({ safety: safety(), gaps: true, findings, score: score(61, { packages: 13, upkeep: 72 }, { limited: true }), ...repoNames })
  await install(page, { scan: long, findings })
  await page.addInitScript(() => { window.print = () => { document.body.dataset.printed = 'yes' } })
  await page.goto(reportURL)
  const fixes = section(page, 'Fix these first')
  await expect(fixes.getByRole('link')).toHaveCount(4)
  await button(page, 'Save as PDF').click()
  await expect(page.locator('body')).toHaveAttribute('data-printed', 'yes')

  await page.emulateMedia({ media: 'print' })
  await page.setViewportSize({ width: 718, height: 1000 }) // the width of A4 between its margins
  await expect(main(page)).toContainText('Report by RepoDoctor on 22 Dec 2026 for commit a1b2c3d of main.')
  await expect(page.locator('.hero')).toHaveCSS('background-color', 'rgb(255, 255, 255)')
  await expect(fixes.getByRole('link')).toHaveCount(20)
  await expect(fixes).toContainText('5 more steps in RepoDoctor.')
  await expect(main(page).getByRole('button')).toHaveCount(0)
  await expect(problems(page)).toBeHidden()
  for (const reason of await page.locator('.points .why').all()) await expect(reason).toBeVisible() // also in a closed area
  await noOverflow(page)
  await page.screenshot({ path: 'test-results/shots/paper.png', fullPage: true })
  const pages = (await page.pdf({ path: 'test-results/shots/paper.pdf', format: 'A4', printBackground: true })).toString('latin1').match(/\/Type \/Page\b/g)!.length
  expect(pages).toBeLessThan(7)
})

test('category totals exclude notices and package steps combine versions and advisories', async ({ page }) => {
  const docs = finding(group({ key: '4'.repeat(16), check: 'readme', category: 'Documentation',
    rule_id: 'readme:missing', title: 'Add a README', message: 'No README found.' }), 24)
  const findings = [...report().findings, program, docs, large, osv(20, 'tinypool', '1.0', '1.2'),
    osv(21, 'tinypool', '1.1', '1.10'), osv(22, 'other', '1.0', null, 'unrated')]
  await install(page, completed(findings, safety({ signature: ['suspicious', 1], file_size: ['limit', 1] })))
  await page.goto(reportURL)
  await expect(headline(page)).toHaveText('3 serious problems to fix first')
  await expect(main(page)).toContainText('20 problems in total')
  const bars = section(page, 'Where the problems are').getByRole('link')
  await expect(bars).toHaveText([/Code\s*15/, /Packages\s*3/, /Security\s*1/, /Docs\s*1/])
  expect((await bars.allTextContents()).reduce((sum, text) => sum + Number(text.match(/\d+/)![0]), 0)).toBe(20)
  const fixes = section(page, 'Fix these first')
  await expect(fixes).toContainText('20 problems in 7 steps')
  const links = fixes.getByRole('link')
  await expect(links).toHaveCount(4)
  await expect(links.first()).toHaveAccessibleName(/Update tinypool to 1\.10.*2 old versions.*2 high/)
  await expect(links.nth(2)).toHaveAccessibleName(/Update or replace other/)
  await button(fixes, 'Show all 7 steps').click()
  await expect(links).toHaveCount(7)
  await expect(fixes).not.toContainText(large.title)
  await links.first().click()
  await panelReady(page, 'Update tinypool to 1.10')
  await expect(places(page)).toHaveText([/Package issue 20/, /Package issue 21/])
  await places(page).first().click()
  await panelReady(page, 'Package issue 20')
  await expect(dialog(page)).toContainText('Fixed in 1.2')
  await expect(dialog(page)).toContainText('GHSA-example-20')
  await button(dialog(page), 'Close').click()
  await bars.filter({ hasText: 'Packages' }).click()
  await expect(problems(page)).toBeFocused()
  await expect(results(page)).toHaveCount(3)
  expect(query(page)).toEqual({ scan: '42', category: 'Dependencies' })
})

test('severity, Where by area and check, paging, reload, Back and Clear', async ({ page }) => {
  await install(page, report())
  await page.goto(reportURL)
  await expect(chips(page).getByRole('button')).toHaveText(['All 15', 'Medium 3', 'Low 12'])
  await expect(problems(page)).toContainText('1 to 10 of 15')
  await button(chips(page), 'Medium 3').click()
  await expect(results(page)).toHaveCount(3)
  await expect(button(chips(page), 'Medium 3')).toHaveAttribute('aria-pressed', 'true')
  await where(page).selectOption({ label: 'Code' })
  expect(query(page)).toEqual({ scan: '42', severity: 'medium', category: 'Code quality' })
  await expect(chips(page).getByRole('button')).toHaveText(['All', 'Medium', 'Low'])
  await where(page).selectOption({ label: 'Python code' })
  await expect(results(page)).toHaveText([/src\/start.py/, /src\/stop.py/])
  expect(query(page)).toEqual({ scan: '42', severity: 'medium', check: 'ruff' })
  await page.reload()
  await expect(where(page).getByRole('option', { selected: true })).toHaveText('Python code')
  await expect(button(chips(page), 'Medium')).toHaveAttribute('aria-pressed', 'true')
  await expect(results(page)).toHaveCount(2)
  await page.goBack()
  await expect(where(page).getByRole('option', { selected: true })).toHaveText('Code')
  await expect(results(page)).toHaveCount(3)
  await button(chips(page), 'Low').click()
  await expect(problems(page)).toContainText('1 to 10 of 12')
  await expect(button(page, 'Previous')).toBeDisabled()
  await button(page, 'Next').click()
  await expect(problems(page)).toContainText('11 to 12 of 12')
  expect(query(page)).toEqual({ scan: '42', severity: 'low', category: 'Code quality', page: '2' })
  await expect(results(page)).toHaveCount(2)
  await expect(button(page, 'Next')).toBeDisabled()
  await button(page, 'Previous').click()
  await expect(problems(page)).toContainText('1 to 10 of 12')
  expect(query(page)).not.toHaveProperty('page')
  await page.goBack()
  await expect(problems(page)).toContainText('11 to 12 of 12')
  await button(page, 'Clear').click()
  await expect(page).toHaveURL(reportURL)
  await expect(problems(page)).toContainText('1 to 10 of 15')
  await expect(where(page).getByRole('option', { selected: true })).toHaveText('Everywhere')
})

test('search waits 250 ms, stays out of the URL and ignores a late reply', async ({ page }) => {
  await freeze(page)
  await install(page, report())
  const queries: string[] = []
  const late = Promise.withResolvers<void>()
  await page.route('**/findings?*', async route => {
    const q = new URL(route.request().url()).searchParams.get('q')
    if (q) queries.push(q)
    if (q === 'main.py') await late.promise
    await route.fallback()
  })
  await page.goto(reportURL)
  await expect(results(page)).toHaveCount(10)
  await search(page).focus()
  for (const char of 'main.py') {
    await page.keyboard.type(char)
    await page.clock.runFor(30)
  }
  await page.clock.runFor(219)
  expect(queries).toEqual([])
  await page.clock.runFor(1)
  await expect.poll(() => queries).toEqual(['main.py'])
  await expect(page).toHaveURL(reportURL)
  await search(page).fill('view.ts')
  await page.clock.runFor(250)
  await expect(results(page)).toHaveText([/Unexpected debugger statement/])
  expect(queries).toEqual(['main.py', 'view.ts'])
  await expect(page).toHaveURL(reportURL)
  const arrived = page.waitForEvent('requestfinished', r => new URL(r.url()).searchParams.get('q') === 'main.py')
  late.resolve()
  await arrived
  await page.clock.runFor(500)
  await expect(results(page)).toHaveText([/Unexpected debugger statement/])
  await expect(search(page)).toHaveValue('view.ts')
  await page.reload()
  await expect(search(page)).toHaveValue('')
  await expect(results(page)).toHaveCount(10)
})

test('a secret in an old version names the version and the line there', async ({ page }) => {
  const made = group({ check: 'history', category: 'Security', rule_id: 'history:aws-access-token', title: 'Possible AWS key in old versions',
    details: { commit: 'f'.repeat(40), line: 12 }, severity: 'high' })
  const findings = [{ ...finding(made, 1, 'config/prod.env', 12), start_line: null as never, end_line: null as never, excerpt: null as never }]
  await install(page, { scan: scan({ safety: safety(), findings }), findings })
  await page.goto(reportURL + '&finding=1')
  await expect(dialog(page).getByRole('heading', { level: 2 })).toHaveText('Possible AWS key in old versions')
  await expect(dialog(page)).toContainText('config/prod.env, line 12, in version fffffff')
  await expect(section(page, 'Fix these first')).toContainText('Check the possible AWS key in old versions')
  await expect(dialog(page)).not.toContainText('a1b2c3d')
})

test('deep link, Escape, unknown finding and unknown step preserve filters', async ({ page }) => {
  await install(page, report())
  const filtered = reportURL + '&severity=low'
  await page.goto(filtered + '&finding=1')
  await panelReady(page, group().message)
  await checkCode(page)
  await expect(button(dialog(page), 'Back')).toHaveCount(0)
  await page.keyboard.press('Escape')
  await expect(page).toHaveURL(filtered)
  const opener = results(page).first()
  await opener.click()
  await panelReady(page, group().message)
  await page.mouse.click(5, 200)
  await expect(opener).toBeFocused()
  await expect(page).toHaveURL(filtered)
  for (const unknown of ['finding=9999', 'step=unknown']) {
    await page.goto(filtered + '&' + unknown)
    await expect(page).toHaveURL(filtered)
    await expect(dialog(page)).toHaveCount(0)
  }
})

test('tools, coverage, notes and skipped files', async ({ page }) => {
  await install(page, report())
  await page.goto(reportURL)
  await button(page, 'See why').click()
  const checks = section(page, 'What was checked')
  await expect(checks).toBeFocused()
  const toggle = button(checks, 'Show tools and skipped files')
  await expect(toggle).toHaveAttribute('aria-expanded', 'false')
  await toggle.click()
  await expect(button(checks, 'Hide the details')).toHaveAttribute('aria-expanded', 'true')
  const tools = checks.getByRole('list', { name: 'Checks and their tools' })
  for (const text of ['Ruff 0.15.0', '210 of 212 files', 'Jupyter notebooks are not covered.', 'Took under 1 s.'])
    await expect(tools).toContainText(text)
  const skipped = checks.getByRole('list', { name: 'Files that were not read' })
  await expect(skipped.getByRole('listitem')).toHaveText([/2.*Binary files.*assets\/a.png, assets\/b.png/, /1.*Symbolic links.*docs\/latest/])
  await button(checks, 'Hide the details').click()
  await expect(skipped).toHaveCount(0)
})

test('safety count filters findings, including archive members and related files', async ({ page }) => {
  await install(page, safetyStates.threat[0])
  await page.goto(reportURL)
  await page.getByRole('link', { name: 'Suspicious files: 1' }).press('Enter')
  await expect(page).toHaveURL(reportURL + '&check=safety')
  await expect(problems(page)).toBeFocused()
  await expect(where(page).getByRole('option', { selected: true })).toHaveText('Dangerous files')
  await expect(results(page)).toHaveCount(2)
  await results(page).first().click()
  await expect(dialog(page)).toContainText('assets/bundle.zip > inner.zip > data/zeros.bin')
  await expect(dialog(page)).toContainText(bomb.message)
  await button(dialog(page), 'Close').click()
  await results(page).last().click()
  await expect(dialog(page)).toContainText('docs/logo.png, docs/icon.png')
})

test('large report pages ten findings and loads step locations fifty at a time', async ({ page }) => {
  const findings = Array.from({ length: 5000 }, (_, i) => finding(group(), i + 1, 'src/main.py', i + 2))
  const requests = await install(page, completed(findings))
  await page.goto(reportURL)
  await expect(problems(page)).toContainText('1 to 10 of 5,000')
  await expect(results(page)).toHaveCount(10)
  await expect(step(page)).toHaveAccessibleName(/Unused import.*src\/main.py.*5,000 low/)
  const pages = () => requests.filter(r => r.url().includes('/findings?')).map(r => {
    const p = new URL(r.url()).searchParams
    return [p.get('step'), p.get('limit'), p.get('offset') ?? '0']
  })
  expect(pages()).toEqual([[null, '10', '0']])
  await step(page).click()
  await expect(places(page)).toHaveCount(50)
  await button(dialog(page), 'Show more').click()
  await expect(places(page)).toHaveCount(100)
  await expect(places(page).nth(50)).toBeFocused()
  await expect(places(page).last()).toHaveAccessibleName(/src\/main.py, line 101/)
  expect(pages().slice(1)).toEqual([[group().key, '50', '0'], [group().key, '50', '50']])
})

for (const width of [320, 1366]) {
  test('keyboard focus stays visible within the findings at ' + width, async ({ page }) => {
    await page.setViewportSize({ width, height: 600 })
    await install(page, report())
    await page.goto(reportURL)
    await expect(results(page)).toHaveCount(10)
    await results(page).last().focus()
    for (let i = 8; i >= 0; i--) {
      await page.keyboard.press('Shift+Tab')
      const row = results(page).nth(i)
      await expect(row).toBeFocused()
      await expect.poll(() => row.evaluate(el => {
        const box = el.getBoundingClientRect()
        return el.contains(document.elementFromPoint(box.left + 40, box.top + 2))
      })).toBe(true)
    }
  })
}

test('colour choice overrides the system and survives reload', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'light' })
  await install(page)
  await page.goto('/')
  const colours = page.getByRole('group', { name: 'Colours' })
  await expect(button(colours, 'Light')).toHaveAttribute('aria-pressed', 'true')
  await button(colours, 'Dark').click()
  await page.reload()
  await expect(button(colours, 'Dark')).toHaveAttribute('aria-pressed', 'true')
  await expect(button(colours, 'Light')).toHaveAttribute('aria-pressed', 'false')
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
})

test('closed drawer is outside tab order and Escape returns focus', async ({ page }) => {
  await page.setViewportSize({ width: 768, height: 768 })
  const repositories = Array.from({ length: 10 }, (_, i) => scan({ id: 42 - i, name: 'project-' + i }))
  await install(page, { repositories })
  await page.goto('/')
  const menu = button(page, 'Your repositories')
  const drawer = page.getByRole('complementary', { name: 'Repositories' })
  await expect(address(page)).toBeFocused()
  await expect(menu).toHaveAttribute('aria-expanded', 'false')
  await expect(drawer).toHaveCount(0)
  for (let i = 0; i < 10; i++) {
    await page.keyboard.press('Tab')
    expect(await page.evaluate(() => document.activeElement?.closest('aside') === null)).toBe(true)
  }
  await menu.press('Enter')
  await expect(menu).toHaveAttribute('aria-expanded', 'true')
  await expect(drawer.getByRole('link', { name: /project-/ })).toHaveCount(10)
  await expect(drawer.getByRole('link').first()).toBeFocused()
  await page.keyboard.press('Escape')
  await expect(menu).toBeFocused()
  await expect(menu).toHaveAttribute('aria-expanded', 'false')
  await expect(drawer).toHaveCount(0)
  await menu.click()
  await expect(drawer).toBeVisible()
  await page.mouse.click(750, 300)
  await expect(menu).toBeFocused()
  await expect(drawer).toHaveCount(0)
})

test('the Fix button fails, says why and can be pressed again', async ({ page }) => {
  const state: State = { ...report(), started: repair({ state: 'failed', error: { code: 'project_changed', message: 'The project on GitHub has changed since this scan.' } }) }
  state.scan!.fixable = true
  const requests = await install(page, state)
  await page.goto(reportURL)
  await step(page).click()
  await dialog(page).getByRole('link', { name: 'Let RepoDoctor fix it' }).click()
  await panelReady(page, 'Fix the easy problems')
  expect(query(page)).toEqual({ scan: '42', fix: '1' })
  await button(dialog(page), 'Start fixing').click()
  await panelReady(page, 'Nothing was fixed')
  await expect(dialog(page).getByRole('alert')).toHaveText('The project on GitHub has changed since this scan.')
  await expect(dialog(page).getByRole('link', { name: /Download/ })).toHaveCount(0)
  state.started = repair({ state: 'done', result: { ...repaired, fixed: { links: 0 }, files: [], notes: [] } })
  await button(dialog(page), 'Try again').click()
  await panelReady(page, 'Nothing could be fixed')
  await expect(dialog(page).getByRole('link', { name: /Download/ })).toHaveCount(0)
  await expect(dialog(page)).toContainText('2 problems still open')
  expect(requests.filter(r => r.method() === 'POST')).toHaveLength(2)
  await page.keyboard.press('Escape')
  await expect(page).toHaveURL(reportURL)
})

test('a report without an easy problem has no Fix button', async ({ page }) => {
  const findings = [osv(1, 'vitest', '3.2.7', '4.1.11')]
  await install(page, { ...completed(findings), findings })
  await page.goto(reportURL)
  await expect(button(page, 'See what to fix')).toBeVisible()
  await expect(main(page).getByRole('link', { name: 'Fix the easy ones' })).toHaveCount(0)
  await expect(main(page)).not.toContainText('Easy fix')
  await page.goto(reportURL + '&fix=1')
  await panelReady(page, 'Nothing to fix here')
  await expect(button(dialog(page), 'Start fixing')).toHaveCount(0)
})

test('Scan again repeats the requested ref, encoded once', async ({ page }) => {
  const requested_ref = 'fix/café#1'
  const requests = await install(page, { scan: scan({ requested_ref }), next: scan({ id: 43, state: 'queued', requested_ref }) })
  await page.goto(reportURL)
  await button(page, 'Scan again').click()
  await expect(page).toHaveURL('/?scan=43')
  expect(requests.filter(r => r.method() === 'POST').map(r => r.postDataJSON()))
    .toEqual([{ url: url + '/tree/fix/caf%C3%A9%231' }])
})

test('a repository that was not checked at all gets no result', async ({ page }) => {
  const blocked = { ...safety({ file_count: ['limit', 1] }), blocked: true }
  const nothing = scan({ safety: blocked })
  await install(page, { scan: nothing, repositories: [nothing] })
  await page.goto('/')
  for (const place of [main(page), page.getByRole('complementary')]) {
    await expect(place.getByRole('link', { name: /^name/ })).toContainText('Could not be checked')
  }
  await main(page).getByRole('link', { name: /^name/ }).click()
  await expect(headline(page)).toHaveText('This repository could not be checked')
  await expect(main(page)).toContainText('It has more files than RepoDoctor reads. This says nothing about intent.')
  await expect(main(page)).toContainText(/Not everything could be checked: dangerous files, Python code/)
  await expect(main(page)).not.toContainText(/No problems|Nothing found to fix|0 problems/)
  await expect(section(page, 'Where the problems are')).not.toContainText('0')
})

test('a suspicious file does not hide that known malware was not looked for', async ({ page }) => {
  const state: State = { scan: scan({ state: 'running' }) }
  await install(page, state)
  await page.goto(reportURL)
  await expect(button(page, 'Cancel')).toBeVisible()
  Object.assign(state, completed([program], safety({ malware: ['suspicious', 1, noClamAV] })))
  await expect(main(page)).toContainText('this could not be fully checked: dangerous files')
  await expect(main(page)).toContainText('9 of 10 steps done, 1 not fully')
  await button(page, 'See the report').click()
  await expect(main(page)).toContainText(/Not everything could be checked: dangerous files/)
  await expect(section(page, 'Where the problems are')).toContainText('1, not fully checked')
})

for (const loaded of [true, false]) test('a late answer about another scan changes nothing, loaded: ' + loaded, async ({ page }) => {
  const other = scan({ id: 41, name: 'other', safety: safety() })
  const state: State = { scan: scan({ state: 'running' }), repositories: [other] }
  await install(page, state)
  const late = Promise.withResolvers<void>()
  await page.route('**/api/scans/42/cancel', async route => {
    await late.promise
    await route.fulfill({ json: scan({ state: 'cancelled' }) })
  })
  const slow = Promise.withResolvers<void>()
  await page.route('**/api/scans/41', async route => {
    if (!loaded) await slow.promise
    await route.fallback()
  })
  await page.goto(reportURL)
  await button(page, 'Cancel').click()
  state.scan = other
  await page.getByRole('complementary').getByRole('link', { name: /^other/ }).click()
  await expect(loaded ? headline(page) : main(page)).toHaveText(loaded ? 'No problems found' : 'Loading the report')
  const arrived = page.waitForEvent('requestfinished', r => r.url().endsWith('/cancel'))
  late.resolve()
  await arrived
  await page.evaluate(() => new Promise(requestAnimationFrame))
  slow.resolve()
  await expect(headline(page)).toHaveText('No problems found')
  await expect(main(page)).toContainText('owner/other')
})

test('the list follows a scan that nobody watches', async ({ page }) => {
  await freeze(page)
  const state: State = { repositories: [scan({ state: 'running' })] }
  const requests = await install(page, state)
  const reads = () => requests.filter(r => r.url().endsWith('/api/repositories')).length
  await page.goto('/')
  const row = page.getByRole('complementary').getByRole('link', { name: /^name/ })
  await expect(row).toContainText('Scanning now')
  state.repositories = [scan({ safety: safety() })]
  await page.clock.runFor(5000)
  await expect(row).toContainText('No problems found')
  const before = reads()
  await page.clock.runFor(20000)
  expect(reads()).toBe(before)
})

test('Back in the panel leaves no address twice in the history', async ({ page }) => {
  await install(page, report())
  await page.goto(reportURL)
  await step(page).click()
  await places(page).first().click()
  await button(dialog(page), 'Back').click()
  await panelReady(page, 'Unused import')
  await page.goBack()
  await expect(page).toHaveURL(reportURL)
  await expect(dialog(page)).toHaveCount(0)
})

test('search discloses the exact storage cut', async ({ page }) => {
  const findings = Array.from({ length: 10000 }, (_, i) => finding(group(), i + 1, 'src/main.py', i + 2))
  await install(page, { scan: scan({ findings, omitted: 4212 }), findings })
  await page.goto(reportURL)
  await expect(page.getByText('Showing 10,000 of 14,212 problems. Search covers these 10,000.', { exact: true })).toBeVisible()
  await expect(step(page)).toHaveAccessibleName(/10,000 low/)
  await expect(section(page, 'Fix these first')).toContainText('10,000 problems in 1 step. 4,212 more were too many to keep.')
  await expect(results(page)).toHaveCount(10)
})

test('repository HTML and Markdown stay literal in report, step, finding and code', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 768 })
  const payload = '<img src=x onerror=window.injected=1> [a](javascript:window.injected=1)'
  const title = 'Title ' + payload
  const message = 'Message ' + payload
  const why = 'Why ' + payload
  const remediation = 'Fix ' + payload
  const path = 'src/' + 'x'.repeat(90) + payload + '.py'
  const details = { advisories: ['Advisory ' + payload], fixed_versions: ['Version ' + payload],
    files: ['Related ' + payload, 'other.py'], member: 'Member ' + payload }
  const item = finding(group({ title, message, why, remediation, details, help_url: 'javascript:window.injected=1' }), 1, path, 2, payload)
  item.github_url = 'javascript:window.injected=1'
  const findings = [item]
  const s = scan({ findings, safety: safety({ malware: ['unverified', 0, 'Reason ' + payload] }),
    description: 'Description ' + payload, requested_ref: 'Branch ' + payload })
  s.repository.name = 'Name ' + payload
  s.inventory!.skipped[0]!.examples.push('Skipped ' + payload)
  await install(page, { scan: s, findings, repositories: [s] })
  async function literal() {
    await expect(page.locator('img[src=x], [onerror], a[href^="javascript:"]')).toHaveCount(0)
    expect(await page.evaluate(() => 'injected' in window)).toBe(false)
    await noOverflow(page)
  }
  await page.goto('/')
  const recent = section(page, 'Recent scans').getByRole('link')
  await expect(recent).toContainText(s.repository.name)
  await literal()
  await recent.click()
  await expect(main(page)).toContainText('owner/' + s.repository.name)
  await expect(section(page, 'What was checked')).toContainText('Branch ' + payload)
  await button(page, 'Show tools and skipped files').click()
  await expect(main(page)).toContainText('Skipped ' + payload)
  await button(page, 'Show all 14 checks').click()
  await expect(main(page)).toContainText('Reason ' + payload)
  await expect(results(page)).toContainText(message)
  const opener = section(page, 'Fix these first').getByRole('link')
  await expect(opener).toContainText(title)
  await literal()
  await opener.click()
  await panelReady(page, title)
  for (const text of [why, remediation, path]) await expect(dialog(page)).toContainText(text)
  await literal()
  await places(page).click()
  await panelReady(page, message)
  for (const text of [why, remediation, path, details.member, ...details.advisories, ...details.fixed_versions, ...details.files])
    await expect(dialog(page)).toContainText(text)
  await expect(code(page)).toContainText(payload)
  await literal()
})

test('reduced motion allows pulses but no animated transforms or smooth scrolling', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  const state: State = { scan: scan({ state: 'running' }) }
  await install(page, state)
  async function still() {
    expect(await page.evaluate(() => document.getAnimations().filter(a =>
      a.playState === 'running' && a.effect instanceof KeyframeEffect &&
      a.effect.getKeyframes().some(frame => ['transform', 'translate', 'rotate', 'scale'].some(key => key in frame))
    ).map(a => a instanceof CSSAnimation ? a.animationName : a.id))).toEqual([])
    expect(await page.evaluate(() => [...document.querySelectorAll('*')].some(el =>
      getComputedStyle(el).scrollBehavior === 'smooth'))).toBe(false)
  }
  await page.goto(reportURL)
  await expect(button(page, 'Cancel')).toBeVisible()
  await still()
  Object.assign(state, report())
  await button(page, 'See the report').click()
  await step(page).click()
  await panelReady(page, 'Unused import')
  await still()
  await places(page).first().click()
  await expect(code(page)).toBeVisible()
  await still()
})

test('the Animations switch starts and stops the moving cells, and is remembered', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  const problems: string[] = []
  page.on('console', m => { if (['error', 'warning'].includes(m.type()) && /background|Content Security/.test(m.text())) problems.push(m.text()) })
  await install(page, {})
  await page.goto('/')
  const animations = page.getByRole('switch', { name: 'Animations' })
  // The strip between the menu and the page shows only the cells.
  const picture = async () => (await page.screenshot({ clip: { x: 264, y: 0, width: 28, height: 700 } })).toString('base64')
  const moves = async () => { const before = await picture(); await page.waitForTimeout(700); return before !== await picture() }
  await expect(animations).not.toBeChecked()
  await expect(page.locator('.cells canvas')).toHaveCount(1)
  await expect.poll(moves).toBe(false)
  await animations.click()
  await expect.poll(moves).toBe(true)
  await page.reload()
  await expect(animations).toBeChecked()
  await expect.poll(moves).toBe(true)
  await animations.click()
  await expect.poll(moves).toBe(false)
  expect(problems).toEqual([])
})

test('on a touch phone everything is large enough to tap, and a field does not zoom the page', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 360, height: 740 }, isMobile: true, hasTouch: true })
  const page = await context.newPage()
  const findings = [finding()]
  await install(page, { scan: scan({ safety: safety(), findings, score: score(61) }), findings })
  for (const address of ['/', '/?scan=42']) {
    await page.goto(address)
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
    const bad = await page.evaluate(() => [...document.querySelectorAll<HTMLElement>('main :is(a, button, input, select, summary), .bar :is(a, button)')]
      .filter(e => e.checkVisibility() && !e.matches('.stretch')) // the card around .stretch takes the tap
      .filter(e => e.getBoundingClientRect().height < 43.5 || (e.matches('input, select') && parseFloat(getComputedStyle(e).fontSize) < 16))
      .map(e => `${e.tagName} ${e.textContent || e.ariaLabel}`))
    expect(bad).toEqual([])
  }
  await context.close()
})
