import { expect, test, type Page } from '../../frontend/node_modules/@playwright/test'
import { AxeBuilder } from '../../frontend/node_modules/@axe-core/playwright'
import { finding, group, install, safety, scan, type State } from './api'

const url = 'https://github.com/owner/name'
const reportURL = '/?scan=42'
const clockTime = new Date('2026-12-22T08:35:12Z')
const button = (page: Page, name: string | RegExp) => page.getByRole('button', { name, exact: typeof name === 'string' })
const address = (page: Page) => page.getByRole('textbox', { name: 'GitHub repository address', exact: true })
const table = (page: Page) => page.getByRole('table', { name: 'What was checked', exact: true })
const checkLabels = ['Python code', 'JS and TS code', 'Secrets', 'Vulnerabilities', 'README', 'Links']
const unused = /low.*Unused import.*12 places, 7 files/i
const noMatch = 'No problems match these filters.'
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
  return { scan: scan({ gaps: true, findings, ...(long && repoNames) }), findings }
}

const noClamAV = 'ClamAV is not installed on this computer. Known malware was not looked for, only suspicious patterns.'
const safetyGroup = (key: string, severity: string, title: string, message: string, details = {}) => group({
  key: key.repeat(16), severity, check: 'safety', category: 'Security', rule_id: `safety:rule-${key}`, title, message,
  remediation: 'Look at this file before you open it.', help_url: '', details })
const bomb = finding(safetyGroup('a', 'critical', 'Decompression bomb', 'This archive unpacks to more than 1 GB from 1 MB.',
  { kind: 'threat', member: 'inner.zip > data/zeros.bin' }), 101, 'assets/bundle.zip')
const program = finding(safetyGroup('b', 'high', 'Program with a misleading name', 'This image file is a Windows program.',
  { kind: 'suspicious', files: ['docs/logo.png', 'docs/icon.png'] }), 102, 'docs/logo.png')
const script = finding(safetyGroup('c', 'medium', 'Install script downloads code', 'The postinstall script downloads a file.',
  { kind: 'suspicious' }), 103, 'package.json')
const large = finding(safetyGroup('d', 'info', 'File larger than the limit', 'This file is 240 MB.', { kind: 'limit' }), 104, 'data/map.bin')

// name: [state, overall status, file bombs, malware, critical findings, suspicious files, gaps in the section]
const safetyStates = {
  threat: [() => {
    const findings = [bomb, program]
    return { findings, scan: scan({ findings, safety: safety({ decompression: ['threat', 1], signature: ['suspicious', 1],
      malware: ['unverified', 0, noClamAV] }, true) }) }
  }, 'Confirmed threat', 'Confirmed threat', 'Not verified', '1', '1 finding', 1],
  suspicious: [() => {
    const findings = [program, script, ...report().findings]
    return { findings, scan: scan({ findings, gaps: true, safety: safety({ malware: ['unverified', 0, noClamAV],
      install_scripts: ['suspicious', 1], signature: ['suspicious', 1] }) }) }
  }, 'Suspicious files found', 'Nothing found', 'Suspicious', '0', '2 findings', 0],
  limit: [() => ({ findings: [large], scan: scan({ findings: [large], safety: safety({ file_size: ['limit', 1] }) }) }),
    'Limit reached', 'Nothing found', 'Nothing found', '0', '0', 1],
  unverified: [() => ({ scan: scan({ safety: safety({ malware: ['unverified', 0, noClamAV], nested_archive: ['not_applicable'] }) }) }),
    'No threats found, not fully verified', 'Nothing found', 'Not verified', '0', '0', 2],
  passed: [() => ({ scan: scan({ safety: safety() }) }),
    'No threats found', 'Nothing found', 'Nothing found', '0', '0', 0],
} satisfies Record<string, [() => State, ...(string | number)[]]>

for (const colorScheme of ['light', 'dark'] as const) {
  for (const width of [320, 768, 1366]) {
    test.describe(`${colorScheme} ${width}`, () => {
      test.use({ colorScheme, viewport: { width, height: 768 } })
      test.beforeEach(async ({ page }) => { await page.clock.setFixedTime(clockTime) })

      async function inspect(page: Page, name: string) {
        await page.evaluate(() => document.fonts.ready)
        if (width !== 768 || name.startsWith('safety')) {
          await page.screenshot({ path: `test-results/shots/${name}-${colorScheme}-${width}.png`, fullPage: true })
        }
        expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth),
          `${name} horizontal overflow`).toBe(0)
        if (width === 1366 && ['start', 'running', 'gaps', 'details', 'dialog'].includes(name) || width === 1366 && name.startsWith('safety')) {
          const { violations } = await new AxeBuilder({ page })
            .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
          expect.soft(violations.map(v => [v.id, v.nodes.map(n => [n.target, n.failureSummary])]), name).toEqual([])
        }
      }

      test('start and recent repositories', async ({ page }) => {
        const repositories = Array.from({ length: 10 }, (_, i) => scan({ id: 42 - i, name: `project-${i}` }))
        await install(page, { repositories, scan: repositories[0], missing: ['Gitleaks', 'OSV-Scanner'] })
        await page.goto('/')
        await expect(address(page)).toBeFocused()
        await expect(button(page, 'Scan')).toBeVisible()
        await expect(page.getByRole('heading', { level: 1, name: 'Scan a repository', exact: true })).toBeVisible()
        await expect(page.locator('body')).toContainText('Scan only repositories you own or trust. Code is downloaded from GitHub and checked on this computer. Package names and versions are sent to osv.dev.')
        for (const tool of ['Gitleaks', 'OSV-Scanner']) await expect(page.locator('body')).toContainText(tool)
        const recent = page.getByRole('table', { name: 'Recent repositories', exact: true })
        const names = repositories.map(s => `owner/${s.repository.name}`)
        await expect(recent.getByRole('link')).toHaveText(names.slice(0, 8))
        await expect(recent.getByRole('button', { name: /^Remove owner\// })).toHaveCount(8)
        await inspect(page, 'start')
        await button(page, 'Show more').click()
        await expect(recent.getByRole('link')).toHaveText(names)
        await expect(button(page, 'Show more')).toHaveCount(0)
        await recent.getByRole('link', { name: names[0], exact: true }).click()
        await expect(page).toHaveURL(reportURL)
        await expect(page.getByRole('heading', { level: 1 })).toHaveText(names[0])
        await page.getByRole('link', { name: 'RepoDoctor', exact: true }).click()
        await expect(page).toHaveURL('/')
        await expect(address(page)).toBeFocused()
      })

      test('queued, cancel and retry', async ({ page }) => {
        const requests = await install(page, { scan: scan({ state: 'queued' }), next: scan({ id: 43, state: 'queued' }) })
        await page.goto(reportURL)
        await expect(page.getByRole('paragraph').filter({ hasText: /^Waiting for another scan to finish\.$/ })).toBeVisible()
        await expect(button(page, 'Cancel')).toBeVisible()
        await inspect(page, 'queued')
        await button(page, 'Cancel').click()
        await expect(page.getByText('Scan cancelled. No results were saved.', { exact: true })).toBeVisible()
        await expect(button(page, 'Scan again')).toBeVisible()
        await expect(button(page, 'Cancel')).toHaveCount(0)
        await inspect(page, 'cancelled')
        await button(page, 'Scan again').click()
        await expect(page).toHaveURL('/?scan=43')
        const posts = requests.filter(r => r.method() === 'POST')
        expect(posts.map(r => [new URL(r.url()).pathname, r.headers()['x-repodoctor']])).toEqual([
          ['/api/scans/42/cancel', '1'], ['/api/scans', '1'],
        ])
        expect(posts[1].postDataJSON()).toEqual({ url })
      })

      test('running, backend stops and recovers', async ({ page }) => {
        const state: State = { scan: scan({ state: 'running' }) }
        await install(page, state)
        await page.goto(reportURL)
        await expect(table(page).getByRole('rowheader')).toHaveText(checkLabels)
        await expect(button(page, 'Cancel')).toBeVisible()
        await expect(page.getByRole('status')).toHaveText('Running the checks.')
        await expect(page.getByTestId('elapsed')).toHaveText('12 s')
        await expect(page.locator('body')).not.toContainText('%')
        await expect(page.getByRole('progressbar')).toHaveCount(0)
        await inspect(page, 'running')
        state.offline = true
        await expect(page.getByRole('alert')).toHaveText('RepoDoctor is not responding. Check that it is still running.')
        await expect(page.getByRole('heading', { level: 1 })).toHaveText('owner/name')
        await expect(table(page).getByRole('rowheader')).toHaveText(checkLabels)
        await expect(table(page).getByText('No problems', { exact: true })).toBeVisible()
        await inspect(page, 'stopped')
        state.scan = scan()
        state.offline = false
        await expect(page.getByTestId('verdict')).toHaveText(state.scan.verdict!)
        await expect(page.getByRole('alert')).toHaveCount(0)
      })

      test('failed scan keeps the submitted address', async ({ page }) => {
        const failed = scan({ state: 'failed' })
        await install(page, { next: failed })
        await page.goto('/')
        await address(page).fill(url)
        await button(page, 'Scan').click()
        await expect(page).toHaveURL(reportURL)
        await expect(page.getByRole('alert')).toHaveText('RepoDoctor was closed while this scan was running. Scan the repository again.')
        await expect(address(page)).toHaveValue(url)
        await expect(button(page, 'Scan again')).toBeVisible()
        await inspect(page, 'failed')
      })

      for (const gaps of [false, true]) {
        test(`no findings ${gaps ? 'with' : 'without'} gaps`, async ({ page }) => {
          await install(page, { scan: scan({ gaps }) })
          await page.goto(reportURL)
          await expect(page.getByTestId('verdict')).toHaveText(gaps
            ? 'No problems found in what was checked. Checking was incomplete. 3 of 6 checks could not run and 1 was incomplete.'
            : 'No problems found by the 5 checks that apply. These checks cannot prove the code is free of defects.')
          await expect(table(page).getByText('No problems', { exact: true })).toHaveCount(gaps ? 2 : 5)
          await expect(page.locator('[data-gap]')).toHaveCount(gaps ? 4 : 0)
          if (!gaps) await expect(table(page).getByText('Does not apply', { exact: true })).toBeVisible()
          await inspect(page, gaps ? 'zero-gaps' : 'zero')
        })
      }

      test('completed report with gaps and maximum length names', async ({ page }) => {
        await install(page, report(true))
        await page.goto(reportURL)
        const heading = page.getByRole('heading', { level: 1 })
        await expect(heading).toHaveText(`${repoNames.owner}/${repoNames.name}`)
        const verdict = page.getByTestId('verdict')
        await expect(verdict).toHaveText('15 problems found, none critical or high. 3 of 6 checks could not run and 1 was incomplete.')
        await expect(table(page).getByRole('rowheader')).toHaveText(checkLabels)
        await expect(page.locator('[data-gap]')).toHaveText(['Partly checked', 'Not checked', 'Failed', 'Timed out'])
        const rows = table(page).getByRole('row').filter({ has: page.getByRole('rowheader') })
        await expect(rows).toHaveCount(6)
        await expect(rows.nth(0).getByRole('link')).toHaveText('14 problems')
        await expect(rows.nth(0).locator('[data-gap]')).toHaveText('Partly checked')
        await expect(rows.nth(1).getByRole('link')).toHaveText('1 problem')
        await expect(rows.nth(2)).toContainText('No problems')
        const groups = [button(page, /Undefined name/), button(page, /Disallow debugger statements/), button(page, unused)]
        for (const g of groups) await expect(g).toHaveAttribute('aria-expanded', 'false')
        await inspect(page, 'gaps')
        if (width === 1366) {
          expect(await page.evaluate(() => scrollY)).toBe(0)
          const filters = ['Check', 'Category', 'Severity'].map(name => page.getByRole('combobox', { name, exact: true }))
          for (const item of [heading, button(page, 'Scan again'), button(page, 'Remove'), verdict,
            ...await rows.all(), page.getByRole('searchbox', { name: 'Search problems' }), ...filters, ...groups]) {
            await expect(item).toBeInViewport({ ratio: 1 })
          }
        }
      })

      for (const [name, [state, overall, bombs, malware, critical, suspicious, gaps]] of Object.entries(safetyStates)) {
        test(`repository safety: ${name}`, async ({ page }) => {
          await install(page, state())
          await page.goto(reportURL)
          const section = page.getByRole('region', { name: 'Repository safety', exact: true })
          await expect(section.getByRole('heading', { level: 2 })).toHaveText('Repository safety')
          const status = section.getByTestId('safety-status')
          await expect(status).toHaveText(overall)
          await expect(section.getByRole('term')).toHaveText(['File bombs', 'Malware', 'Critical findings', 'Suspicious files'])
          await expect(section.getByRole('definition')).toHaveText([bombs, malware, critical, suspicious])
          await expect(section.locator('[data-gap]')).toHaveCount(gaps)
          await expect(section.locator('.text-critical')).toHaveCount(name === 'threat' ? 3 : 0)
          await expect(section.locator('.border-l-critical')).toHaveCount(name === 'threat' ? 1 : 0)
          await expect(section.getByText('This says nothing about intent.')).toHaveCount(name === 'limit' ? 1 : 0)
          await expect(section).not.toContainText(/\b(safe|secure|clean)\b/i)
          if (name === 'threat') await expect(table(page).locator('[data-gap]')).toHaveText(Array(6).fill('Not checked'))
          const problems = page.getByRole('heading', { level: 2, name: /^Problems/ })
          if (state().findings) await expect(button(page, /\d places?/).first()).toBeVisible()
          await inspect(page, `safety-${name}`)
          if (width === 1366) {
            const seen = [page.getByTestId('verdict'), section, ...await table(page).getByRole('row').all()]
            if (state().findings) seen.push(problems)
            for (const item of seen) await expect(item).toBeInViewport({ ratio: 1 })
          }

          const details = section.getByRole('button', { name: 'Safety details', exact: true })
          await expect(details).toHaveAttribute('aria-expanded', 'false')
          await details.focus()
          await page.keyboard.press('Enter')
          await expect(details).toHaveAttribute('aria-expanded', 'true')
          const controls = section.getByRole('table', { name: 'Safety details', exact: true })
          await expect(controls.getByRole('rowheader')).toHaveCount(14)
          if (name === 'unverified') {
            await expect(controls.getByRole('row', { name: /Malware and programs/ })).toContainText(`Not verified${noClamAV}`)
            await expect(controls.getByRole('row', { name: /Nested archives/ })).toContainText('Does not apply')
          }
          await inspect(page, `safety-${name}-open`)
          await page.keyboard.press('Enter')
          await expect(controls).toHaveCount(0)
        })
      }

      test('repository safety: running', async ({ page }) => {
        const state: State = { scan: scan({ state: 'running', stage: 'safety' }) }
        await install(page, state)
        await page.goto(reportURL)
        await expect(page.getByRole('status')).toHaveText('Checking repository safety.')
        await expect(page.getByRole('heading', { name: 'Repository safety' })).toHaveCount(0)
        await expect(table(page).getByText('Waiting', { exact: true })).toHaveCount(6)
        await inspect(page, 'safety-running')
        state.scan = scan({ state: 'running', safety: safety({ signature: ['suspicious', 2] }) })
        await expect(page.getByTestId('safety-status')).toHaveText('Suspicious files found')
        await expect(page.getByText('2 findings', { exact: true })).toBeVisible()
        await expect(page.getByRole('link', { name: '2 findings' })).toHaveCount(0) // there is no list to go to yet
        await inspect(page, 'safety-checking')
      })

      test('open details, places and excerpt', async ({ page }) => {
        await install(page, report())
        await page.goto(reportURL)
        for (const label of ['3 files not checked', 'Details: Python code']) {
          const toggle = button(page, label)
          await expect(toggle).toHaveAttribute('aria-expanded', 'false')
          await toggle.click()
          await expect(toggle).toHaveAttribute('aria-expanded', 'true')
        }
        const body = page.locator('body')
        for (const text of ['assets/a.png', 'assets/b.png', 'docs/latest', 'Ruff opened 210 of 212 files.',
          'Jupyter notebooks are not covered.']) await expect(body).toContainText(text)
        await expect(body).toContainText(/2\s*Binary files\./)
        await expect(body).toContainText(/1\s*Symbolic links\./)
        await expect(table(page)).toContainText('Took under 1 s.')
        await button(page, unused).click()
        await expect(button(page, unused)).toHaveAttribute('aria-expanded', 'true')
        const place = button(page, 'src/main.py:2')
        await expect(place).toHaveAttribute('aria-expanded', 'false')
        await place.click()
        await expect(place).toHaveAttribute('aria-expanded', 'true')
        await expect(page.getByText(group().why, { exact: true })).toHaveCount(1)
        await expect(page.getByText(group().remediation)).toHaveCount(1)
        await expect(page.getByTestId('excerpt')).toHaveText(/^1\s*# Application\s*2\s*import os$/)
        await expect(page.getByText('Ruff F401', { exact: true })).toBeVisible()
        await expect(page.getByText('Medium confidence', { exact: true })).toBeVisible()
        await expect(page.getByRole('link', { name: 'View on GitHub', exact: true }))
          .toHaveAttribute('href', `${url}/blob/${'a1b2c3d4'.repeat(5)}/src/main.py#L2`)
        await inspect(page, 'details')
        await button(page, 'Close all').click()
        await expect(button(page, unused)).toHaveAttribute('aria-expanded', 'false')
        await expect(page.getByTestId('excerpt')).toHaveCount(0)
      })

      test('no match and clear filters', async ({ page }) => {
        await install(page, report())
        await page.goto(reportURL + '&q=absent')
        await expect(page.getByText(noMatch, { exact: true })).toBeVisible()
        await expect(button(page, 'Clear filters')).toBeVisible()
        await inspect(page, 'no-match')
        await button(page, 'Clear filters').click()
        await expect(page).toHaveURL(reportURL)
        await expect(button(page, unused)).toBeVisible()
        await expect(button(page, 'Clear filters')).toHaveCount(0)
      })

      test('5,000 findings stay grouped and load 50 at a time', async ({ page }) => {
        const findings = Array.from({ length: 5000 }, (_, i) => finding(group(), i + 1, 'src/main.py', i + 2))
        const requests = await install(page, { scan: scan({ findings }), findings })
        await page.goto(reportURL)
        const groupRow = button(page, /Low.*Unused import.*5,000 places, 1 file/)
        await expect(groupRow).toHaveCount(1)
        const pages = () => requests.filter(r => r.url().includes('/findings?')).map(r => {
          const params = new URL(r.url()).searchParams
          return [params.get('group'), params.get('limit'), params.get('offset') ?? '0']
        })
        expect(pages()).toEqual([])
        expect(await page.locator('*').count()).toBeLessThan(500)
        await inspect(page, 'large')
        await groupRow.click()
        const places = button(page, /^src\/main\.py:\d+$/)
        await expect(places).toHaveCount(50)
        await button(page, 'src/main.py:2').click()
        await expect(page.getByTestId('excerpt')).toBeVisible()
        const more = button(page, 'Show 50 more')
        await more.scrollIntoViewIfNeeded()
        const y = await page.evaluate(() => scrollY)
        expect(y).toBeGreaterThan(0)
        await expect(page.getByRole('searchbox')).toBeInViewport({ ratio: 1 })
        await more.click()
        await expect(places).toHaveCount(100)
        await expect(places.last()).toHaveAccessibleName('src/main.py:101')
        expect(await page.evaluate(() => scrollY)).toBe(y)
        await expect(button(page, 'src/main.py:2')).toHaveAttribute('aria-expanded', 'true')
        await expect(page.getByTestId('excerpt')).toHaveCount(1)
        expect(pages()).toEqual([[group().key, '50', '0'], [group().key, '50', '50']])
      })

      test('remove dialog, focus restoration and deletion', async ({ page }) => {
        const s = scan()
        const requests = await install(page, { scan: s, repositories: [s] })
        await page.goto('/')
        const remove = button(page, 'Remove owner/name')
        await remove.click()
        const dialog = page.getByRole('dialog', { name: 'Remove owner/name?', exact: true })
        await expect(dialog).toBeVisible()
        expect(await dialog.evaluate(d => d instanceof HTMLDialogElement && d.matches(':modal'))).toBe(true)
        await inspect(page, 'dialog')
        await button(page, 'Keep it').click()
        await expect(dialog).toBeHidden()
        await expect(remove).toBeFocused()
        expect(requests.filter(r => r.method() === 'DELETE')).toHaveLength(0)
        await remove.click()
        await button(page, 'Remove repository and its results').click()
        await expect(remove).toHaveCount(0)
        await expect(page.getByRole('link', { name: 'owner/name' })).toHaveCount(0)
        expect(requests.filter(r => r.method() === 'DELETE').map(r => [new URL(r.url()).pathname, r.headers()['x-repodoctor']]))
          .toEqual([['/api/repositories/142', '1']])
      })
    })
  }
}

test('polls once a second without moving focus, scroll or disclosures, then stops', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 360 })
  await page.clock.install({ time: new Date(clockTime.getTime() - 60000) })
  await page.clock.pauseAt(clockTime)
  const state: State = { scan: scan({ state: 'running' }) }
  const requests = await install(page, state)
  const reads = () => requests.filter(r => new URL(r.url()).pathname === '/api/scans/42').length
  await page.goto(reportURL)
  const status = page.getByRole('status')
  await expect(status).toHaveText('Running the checks.')
  const announcements = await status.evaluateHandle(element => {
    const changes: string[] = []
    new MutationObserver(() => changes.push(element.textContent!))
      .observe(element, { childList: true, characterData: true, subtree: true })
    return changes
  })
  const details = button(page, 'Details: Python code')
  await details.focus()
  await page.keyboard.press('Enter')
  await expect(details).toHaveAttribute('aria-expanded', 'true')
  await page.evaluate(async () => { await document.fonts.ready; scrollTo(0, 160) })
  expect(await page.evaluate(() => scrollY)).toBe(160)

  for (let i = 1; i <= 3; i++) {
    if (i === 2) state.scan = scan({ state: 'running', stage: 'finalizing' })
    if (i === 3) state.scan = scan()
    await page.clock.runFor(999)
    expect(reads()).toBe(i)
    const received = page.waitForEvent('requestfinished', r => new URL(r.url()).pathname === '/api/scans/42')
    await page.clock.runFor(1)
    await received
    expect(reads()).toBe(i + 1)
    if (i === 1) {
      await expect(page.getByTestId('elapsed')).toHaveText('13 s')
      expect(await announcements.jsonValue()).toEqual([])
    } else if (i === 2) {
      await expect(status).toHaveText('Writing the report.')
      await expect(table(page).getByText('No problems', { exact: true })).toHaveCount(6)
    } else {
      await expect(page.getByTestId('verdict')).toHaveText(state.scan!.verdict!)
      await expect(button(page, 'Cancel')).toHaveCount(0)
    }
    await expect(details).toBeFocused()
    await expect(details).toHaveAttribute('aria-expanded', 'true')
    await expect(table(page)).toContainText('Took under 1 s.')
    expect(await page.evaluate(() => scrollY)).toBe(160)
  }
  await page.clock.runFor(5000)
  expect(reads()).toBe(4)
  expect(await announcements.jsonValue()).toEqual(['Writing the report.', `Scan finished. ${state.scan!.verdict}`])
})

test('keyboard only from address to excerpt', async ({ page }) => {
  const { scan: result, findings } = report()
  const state = { next: scan({ state: 'queued' }), scan: result, findings }
  const requests = await install(page, state)
  await page.goto('/')
  await expect(address(page)).toBeFocused()
  await page.keyboard.type(url)
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(reportURL)
  const posts = requests.filter(r => r.method() === 'POST')
  expect(posts.map(r => [r.postDataJSON(), r.headers()['x-repodoctor']])).toEqual([[{ url }, '1']])
  await expect(button(page, 'Cancel')).toBeVisible()
  state.scan = result
  const link = page.getByRole('link', { name: '14 problems', exact: true })
  async function activate(target: typeof link) {
    await expect(target).toBeVisible()
    for (let i = 0; i < 24 && !await target.evaluate(el => el === document.activeElement); i++)
      await page.keyboard.press('Tab')
    await expect(target).toBeFocused()
    await expect(target).toHaveCSS('outline-style', 'solid')
    await page.keyboard.press('Enter')
  }
  await activate(link)
  await expect(page.getByRole('heading', { level: 2, name: /^Problems/ })).toBeFocused()
  await expect(page).toHaveURL(reportURL + '&check=ruff')
  await activate(button(page, unused))
  await activate(button(page, 'src/main.py:2'))
  await expect(page.getByTestId('excerpt')).toHaveText(/^1\s*# Application\s*2\s*import os$/)
})

test('suspicious files lead to the filtered problems, and a place names the archive member', async ({ page }) => {
  const findings = [bomb, program, ...report().findings]
  await install(page, { findings, scan: scan({ findings, safety: safety({ decompression: ['threat', 1], signature: ['suspicious', 1] }, true) }) })
  await page.goto(reportURL)
  await page.getByRole('link', { name: '1 finding', exact: true }).focus()
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(reportURL + '&check=safety')
  await expect(page.getByRole('heading', { level: 2, name: 'Problems 2 of 17', exact: true })).toBeFocused()
  const filter = page.getByRole('combobox', { name: 'Check', exact: true })
  await expect(filter).toHaveValue('safety')
  await expect(filter.getByRole('option')).toHaveText(['All checks', 'Repository safety', ...checkLabels])
  await button(page, /^Critical Decompression bomb/).click()
  await button(page, 'assets/bundle.zip > inner.zip > data/zeros.bin').click()
  await expect(page.getByText('This archive unpacks to more than 1 GB from 1 MB.', { exact: true })).toBeVisible()
  await button(page, /^High Program with a misleading name/).click()
  await expect(page.getByText('docs/logo.png, docs/icon.png', { exact: true })).toBeVisible()
})

test('a scan without a safety result has no safety section or filter', async ({ page }) => {
  await install(page, report())
  await page.goto(reportURL)
  await expect(button(page, unused)).toBeVisible()
  await expect(page.getByText('Repository safety')).toHaveCount(0)
  await expect(page.getByRole('combobox', { name: 'Check', exact: true }).getByRole('option')).toHaveText(['All checks', ...checkLabels])
})

test('filters survive refresh, apply to places, and Back restores the earlier selection', async ({ page }) => {
  await install(page, report())
  await page.goto(reportURL)
  const combo = (name: string) => page.getByRole('combobox', { name, exact: true })
  const search = page.getByRole('searchbox', { name: 'Search problems', exact: true })
  await combo('Check').selectOption('ruff')
  await expect(button(page, /Undefined name/)).toBeVisible()
  await expect(button(page, /Disallow debugger statements/)).toHaveCount(0)
  await combo('Category').selectOption('Code quality')
  await combo('Severity').selectOption('low')
  await search.fill('main.py')
  const filtered = button(page, /Low.*Unused import.*2 places, 1 file/)
  await expect(filtered).toBeVisible()
  expect(Object.fromEntries(new URL(page.url()).searchParams)).toEqual({
    scan: '42', check: 'ruff', category: 'Code quality', severity: 'low', q: 'main.py',
  })
  await page.reload()
  await expect(search).toHaveValue('main.py')
  await expect(combo('Check')).toHaveValue('ruff')
  await expect(combo('Category')).toHaveValue('Code quality')
  await expect(combo('Severity')).toHaveValue('low')
  await filtered.click()
  await expect(button(page, /^src\//)).toHaveText(['src/main.py:2', 'src/main.py:7'])
  await combo('Category').selectOption('Documentation')
  await expect(page.getByText(noMatch, { exact: true })).toBeVisible()
  await page.goBack()
  await expect(combo('Category')).toHaveValue('Code quality')
  await expect(filtered).toBeVisible()
})

test('keyboard focus is never hidden under the filter row, and the heading counts what is shown', async ({ page }) => {
  const findings = Array.from({ length: 40 }, (_, i) => finding(group(), i + 1, 'src/main.py', i + 2))
  findings.push(finding(group({ key: '2'.repeat(16), severity: 'medium', title: 'Undefined name' }), 41, 'src/start.py'))
  await install(page, { scan: scan({ findings }), findings })
  for (const width of [1366, 320]) {
    await page.setViewportSize({ width, height: 600 })
    await page.goto(reportURL + '&severity=low')
    await expect(page.getByRole('heading', { level: 2, name: 'Problems 40 of 41', exact: true })).toBeVisible()
    await button(page, /Unused import/).click()
    await button(page, 'src/main.py:41').focus()
    for (let i = 0; i < 35; i++) {
      await page.keyboard.press('Shift+Tab')
      expect(await page.evaluate(() => {
        const box = document.activeElement!.getBoundingClientRect()
        return document.activeElement!.contains(document.elementFromPoint(box.left + 40, box.top + 2))
      })).toBe(true)
    }
  }
})

test('the remove dialog starts on the button that keeps the data', async ({ page }) => {
  await install(page, report())
  await page.goto(reportURL)
  await button(page, 'Remove').click()
  await expect(button(page, 'Keep it')).toBeFocused()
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

test('search discloses the exact storage cut', async ({ page }) => {
  const findings = Array.from({ length: 10000 }, (_, i) => finding(group(), i + 1, 'src/main.py', i + 2))
  await install(page, { scan: scan({ findings, omitted: 4212 }), findings })
  await page.goto(reportURL)
  await expect(page.getByText('Showing 10,000 of 14,212 problems. Search covers these 10,000.', { exact: true })).toBeVisible()
  await expect(button(page, /Unused import.*10,000 places, 1 file/i)).toBeVisible()
})

test('repository HTML and Markdown stay literal in every field', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 768 })
  const payload = '<img src=x onerror=window.injected=1> [a](javascript:window.injected=1)'
  const description = 'Description ' + payload
  const title = 'Title ' + payload
  const message = 'Message ' + payload
  const path = 'src/' + 'x'.repeat(90) + payload + '.py'
  const findings = [finding(group({ title, message }), 1, path, 2, payload)]
  await install(page, { scan: scan({ findings, description }), findings })
  await page.goto(reportURL)
  await page.getByText(title, { exact: true }).click()
  const place = button(page, `${path}:2`)
  await expect(place).toHaveText(`${path}:2`)
  await place.click()
  await expect(page.getByText(message, { exact: true })).toBeVisible()
  await expect(page.getByTestId('excerpt')).toContainText(payload)
  await expect(page.locator('img[src=x], [onerror], a[href^="javascript:"]')).toHaveCount(0)
  expect(await page.evaluate(() => 'injected' in window)).toBe(false)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320)
  await expect(page.getByText(description, { exact: true })).toBeVisible()
})

test('reduced motion applies to disclosures and scrolling', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await install(page, report())
  await page.goto(reportURL)
  await button(page, unused).click()
  await button(page, 'src/main.py:2').click()
  await expect(page.getByTestId('excerpt')).toBeVisible()
  expect(await page.evaluate(() => [...document.querySelectorAll('*')].filter(el => {
    const css = getComputedStyle(el)
    return css.animationName !== 'none' || css.transitionDuration !== '0s' || css.scrollBehavior === 'smooth'
  }).map(el => el.tagName))).toEqual([])
})
