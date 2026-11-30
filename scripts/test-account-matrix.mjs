import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir } from 'node:fs/promises'
import path from 'node:path'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.PLAYWRIGHT_MODULE_PATH || 'playwright')
const baseURL = process.env.SITEADMIN_TEST_URL || 'http://127.0.0.1:5173'
const output = path.resolve('.runtime/account-matrix')
await mkdir(output, { recursive: true })
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE || 'C:/Program Files/Google/Chrome/Application/chrome.exe',
})
const end = Math.floor(Date.now() / 1000) - 5
const start = end - 86400
const user = { id: 101, username: 'matrix-user', display_name: '矩阵账号', group: 'default', role: 1, status: 1 }
const evidence = {
  type: 'shared_login_ip', strength: 'low', key: '8.8.8.8', source: 'login',
  description: '共享公网登录出口仅供人工复核。', events: 4, users: 2,
  first_seen: start + 100, last_seen: end - 100, event_ids: ['native-a', 'native-b'], truncated: false,
}
const group = {
  id: 'accounts-fixture', strength: 'low', level: 'review', reason: '直接观测关系',
  members: [{ user, login_ips: ['8.8.8.8'], call_ips: ['1.1.1.1'], token_ids: ['9'],
    login_events: 2, call_events: 3, first_seen: start + 100, last_seen: end - 100 }],
  evidence: [evidence], total_users: 2, total_events: 4, login_events: 4, call_events: 0,
  first_seen: start + 100, last_seen: end - 100, truncated: false, evidence_truncated: false,
}
const fixture = {
  as_of: end - 1, window_start: start, window_end: end, log_read_start: start,
  timezone: 'Asia/Shanghai', history_complete: false, groups: [group], warnings: [],
  total_groups: 1, all_groups: 1, linked_users: 2, limit: 10, offset: 0, has_more: false, sync_state: 'completed',
  coverage: { login_events: 4, call_events: 6, native_login_events: 4, browser_events: 0, user_agent_events: 4,
    missing_ip_events: 0, invalid_ip_events: 0, non_public_ip_events: 0, unknown_user_events: 0 },
  login_audit: { state: 'available', complete: true, last_sync: end - 1, message: '原生来源可读' },
}
try {
  for (const width of [1440, 390, 320]) {
    const context = await browser.newContext({ viewport: { width, height: 1000 }, reducedMotion: 'reduce' })
    const page = await context.newPage()
    const errors = []
    const matrixQueries = []
    const observationQueries = []
    const ipQueries = []
    const tokenQueries = []
    page.on('pageerror', error => errors.push(error.message))
    await page.route('**/api/risk/account-matrix?*', async route => {
      const query = new URL(route.request().url()).searchParams
      matrixQueries.push(Object.fromEntries(query))
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: fixture }) })
    })
    await page.route('**/api/users/101/observations*', async route => {
      observationQueries.push(Object.fromEntries(new URL(route.request().url()).searchParams))
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: {
        user_id: 101, as_of: end, window_start: start, window_end: end, timezone: 'Asia/Shanghai',
        history_complete: false, logins: [], calls: [], unverified_attempts: [], devices: [],
        latest_login: null, latest_call: null, totals: { login: 0, call: 0, devices: 0, unverified_attempts: 0 }, limit: 20,
      } }) })
    })
    await page.route('**/api/ip/details/8.8.8.8?*', async route => {
      ipQueries.push(Object.fromEntries(new URL(route.request().url()).searchParams))
      await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: 'Fixture inspection complete' }) })
    })
    page.on('request', request => {
      if (request.url().includes('/api/tokens/9/')) tokenQueries.push(new URL(request.url()))
    })
    await page.goto(baseURL)
    await page.getByPlaceholder('输入站长账号').fill('root')
    await page.getByPlaceholder('输入登录密码').fill('123456')
    await page.getByRole('button', { name: '登录工作区' }).click()
    await page.getByRole('button', { name: '退出登录' }).waitFor()
    await page.goto(`${baseURL}/risk?view=matrix`)
    const matrix = page.getByRole('region', { name: '账号矩阵', exact: true })
    await matrix.getByRole('button', { name: /2 个账号.*出口线索/ }).waitFor()
    await matrix.getByText('共享登录 IP', { exact: true }).last().waitFor()
    await matrix.getByRole('textbox', { name: '账号、IP、令牌或分组' }).fill('8.8.8.8')
    await matrix.getByRole('button', { name: '查询', exact: true }).click()
    await page.waitForTimeout(150)
    assert.equal(matrixQueries.at(-1).search, '8.8.8.8')
    assert.equal(Number(matrixQueries.at(-1).start), start)
    assert.equal(Number(matrixQueries.at(-1).end), end)
    await matrix.getByRole('button', { name: /用户 #101/ }).click()
    await page.getByRole('tab', { name: '登录与设备', exact: true }).waitFor()
    await page.waitForTimeout(250)
    assert.equal(Number(observationQueries.at(-1)?.start), start, 'Account drilldown lost matrix start')
    assert.equal(Number(observationQueries.at(-1)?.end), end, 'Account drilldown lost matrix end')
    await page.keyboard.press('Escape')
    if (width >= 768) await matrix.getByRole('table').evaluate(element => { element.parentElement.scrollLeft = 0 })
    await matrix.getByRole('button', { name: '8.8.8.8', exact: true }).first().click()
    await page.waitForTimeout(250)
    assert.equal(Number(ipQueries.at(-1)?.start), start, 'IP drilldown lost matrix start')
    assert.equal(Number(ipQueries.at(-1)?.end), end, 'IP drilldown lost matrix end')
    assert.equal(ipQueries.at(-1)?.source, 'login')
    await page.keyboard.press('Escape')
    const tokenRequest = page.waitForRequest(request => request.url().includes('/api/tokens/9/analysis'))
    await matrix.getByRole('button', { name: '#9', exact: true }).click()
    await tokenRequest
    const tokenQuery = tokenQueries.at(-1)?.searchParams
    assert.equal(Number(tokenQuery?.get('start_time')), start, 'Token drilldown lost matrix start')
    assert.equal(Number(tokenQuery?.get('end_time')), end - 1, 'Token drilldown did not preserve half-open range')
    await page.keyboard.press('Escape')
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `Matrix page overflow at ${width}`)
    assert.ok(await matrix.evaluate(element => element.scrollWidth <= element.clientWidth + 1), `Matrix region overflow at ${width}`)
    await page.evaluate(() => scrollTo(0, 0))
    await page.screenshot({ path: path.join(output, `${width}-matrix.png`), fullPage: true })
    assert.deepEqual(errors, [])
    console.log(`Account matrix ${width}px passed: filters, pinned window, account/IP/token drilldowns, no page overflow.`)
    await context.close()
  }
} finally {
  await browser.close()
}
