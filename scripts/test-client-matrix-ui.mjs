import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir, readFile } from 'node:fs/promises'
import path from 'node:path'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.PLAYWRIGHT_MODULE_PATH || 'playwright')
const baseURL = process.env.SITEADMIN_TEST_URL || 'http://127.0.0.1:5173'
const output = path.resolve('.runtime/client-matrix')
const storagePath = process.env.SITEADMIN_TEST_STORAGE_STATE || path.join(output, 'owner-storage.json')
const baseline = process.env.SITEADMIN_CLOSE_BASELINE === '1'
await mkdir(output, { recursive: true })
let ownerStorage
try { ownerStorage = JSON.parse(await readFile(storagePath, 'utf8')) } catch (cause) {
  if (cause.code !== 'ENOENT') throw cause
}
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ||
    (process.platform === 'win32' ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : undefined),
})
const end = Math.floor(Date.now() / 1000) - 5
const start = end - 86400
const user = { id: 101, username: 'matrix-user', display_name: '矩阵账号', group: 'default', role: 1, status: 1 }
const agents = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
  'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
  'SiteAdmin-OwnerLogin/1.0',
  '',
]
const observations = Array.from({ length: 20 }, (_, index) => ({
  id: `native-client-${index}`, source: 'login', occurred_at: end - index * 30,
  user_agent: agents[index % agents.length], browser_id: '', device: {}, result: 'success',
  method: 'password', identity: 'verified', ip: '8.8.8.8',
  ip_info: { ip: '8.8.8.8', address_class: 'public', country: '美国', network_type: 'unknown' },
}))
const group = {
  id: 'accounts-clients', strength: 'low', level: 'review', reason: '直接观测关系',
  members: [101, 102].map(id => ({
    user: { ...user, id, username: `matrix-user-${id}` }, login_ips: ['8.8.8.8'], call_ips: ['1.1.1.1'],
    token_ids: ['9'], login_events: 10, call_events: 3, first_seen: start + 100, last_seen: end - 10,
    details_truncated: false,
  })),
  evidence: [{
    type: 'shared_login_ip', strength: 'low', key: '8.8.8.8', source: 'login',
    description: '共享公网登录出口仅供人工复核。', events: 20, users: 2,
    first_seen: start + 100, last_seen: end - 10, event_ids: ['native-a', 'native-b'], truncated: false,
  }],
  total_users: 2, total_events: 20, login_events: 20, call_events: 0, first_seen: start + 100,
  last_seen: end - 10, truncated: false, evidence_truncated: false,
}
const matrixFixture = {
  as_of: end, window_start: start, window_end: end, log_read_start: start, timezone: 'Asia/Shanghai',
  history_complete: false, groups: [group, {
    ...group, id: 'accounts-truncated', total_users: 3, truncated: true,
    evidence: [{ ...group.evidence[0], key: '9.9.9.9', users: 3 }],
  }], warnings: [], total_groups: 2, all_groups: 2, linked_users: 3,
  limit: 10, offset: 0, has_more: false, sync_state: 'completed',
  coverage: { login_events: 20, call_events: 6, native_login_events: 20, browser_events: 0,
    user_agent_events: 16, missing_ip_events: 0, invalid_ip_events: 0, non_public_ip_events: 0, unknown_user_events: 0 },
  login_audit: { state: 'available', complete: true, last_sync: end, message: '原生来源可读' },
}

async function login(page, context) {
  if (ownerStorage) {
    const response = await page.request.get(`${baseURL}/api/auth/session`)
    const body = await response.json().catch(() => null)
    if (response.status() !== 200 || body?.data?.authenticated !== true) {
      ownerStorage = undefined
      await context.clearCookies()
    }
  }
  await page.goto(baseURL)
  if (!ownerStorage) {
    await page.getByPlaceholder('输入站长账号').fill('root')
    await page.getByPlaceholder('输入登录密码').fill('123456')
    const response = page.waitForResponse(r => new URL(r.url()).pathname === '/api/auth/login' && r.request().method() === 'POST')
    await page.getByRole('button', { name: '登录工作区', exact: true }).click()
    assert.equal((await response).status(), 200)
    ownerStorage = await context.storageState({ path: storagePath })
  }
  await page.getByRole('button', { name: '退出登录', exact: true }).waitFor()
}

async function fixtures(page) {
  const queries = { observations: [], ip: [], token: [], scans: [] }
  await page.route('**/api/risk/account-matrix?*', route => route.fulfill({
    status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: matrixFixture }),
  }))
  await page.route('**/api/users/101/observations*', route => {
    queries.observations.push(Object.fromEntries(new URL(route.request().url()).searchParams))
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: {
      user_id: 101, as_of: end, window_start: start, window_end: end, timezone: 'Asia/Shanghai',
      history_complete: false, coverage: { api_call: false, login: false },
      logins: observations, calls: [], unverified_attempts: [], devices: [],
      latest_login: observations[0], latest_call: null,
      totals: { login: observations.length, call: 0, devices: 0, unverified_attempts: 0 }, limit: 20,
    } }) })
  })
  await page.route('**/api/ip/details/8.8.8.8?*', route => {
    const query = Object.fromEntries(new URL(route.request().url()).searchParams)
    queries.ip.push(query)
    const summary = { events: 20, success: 20, failure: 0, pending: 0, users: 1, tokens: 0, browsers: 0,
      unassociated_events: 0, first_seen_at: start, last_seen_at: end - 1 }
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: {
      info: { ip: '8.8.8.8', address_class: 'public', country: '美国', network_type: 'unknown',
        proxy: {}, data_source: 'unavailable', updated_at: end, field_sources: {} },
      source: query.source || 'login', window_start: start, window_end: end, as_of: end,
      timezone: 'Asia/Shanghai', quota_per_unit: 500000, summary,
      sources: [{ source: 'login', applicable: true, summary }, { source: 'api_call', applicable: true, summary: { ...summary, events: 0 } }],
      users: [{ user: { ...user, status: 1, role: 1, known: true }, events: 20, success: 20, failure: 0,
        first_seen_at: start, last_seen_at: end - 1, token_count: 0, browser_count: 0 }],
      tokens: [], events: observations.map(item => ({ ...item, user_id: 101 })), devices: [],
      user_labels: { 101: { ...user, known: true, status: 1, role: 1 } },
      totals: { users: 1, tokens: 0, events: 20, devices: 0 }, view: query.view || 'users',
      page: 1, page_size: 15, warnings: [], sync_complete: true, metadata: { history_complete: false },
    } }) })
  })
  await page.route('**/api/tokens/9/analysis?*', route => {
    queries.token.push(Object.fromEntries(new URL(route.request().url()).searchParams))
    return route.fulfill({ status: 503, contentType: 'application/json',
      body: JSON.stringify({ success: false, error: '令牌测试来源不可用' }) })
  })
  await page.route('**/api/risk/scan', route => {
    queries.scans.push(route.request().postDataJSON())
    return route.fulfill({ status: 503, contentType: 'application/json',
      body: JSON.stringify({ success: false, error: '复核范围校验完成，未启动任务' }) })
  })
  page.on('request', request => {
    if (request.url().includes('/api/tokens/9/analysis')) queries.token.push(Object.fromEntries(new URL(request.url()).searchParams))
  })
  return queries
}

async function closeAfterScroll(page, label, { preservesParent = false } = {}) {
  const dialog = page.getByRole('dialog').last()
  const close = dialog.getByRole('button', { name: '关闭', exact: true }).last()
  await close.waitFor()
  const before = await close.boundingBox()
  assert.ok(before)
  await dialog.evaluate(element => {
    const scrollable = [element, ...element.querySelectorAll('*')].filter(item =>
      item.scrollHeight > item.clientHeight + 50 && ['auto', 'scroll'].includes(getComputedStyle(item).overflowY))
    for (const item of scrollable) item.scrollTop = item.scrollHeight
  })
  const after = await close.boundingBox()
  const screenshotPath = path.join(output, `${page.viewportSize().width}-${baseline ? 'baseline' : label}.png`)
  await page.screenshot({ path: screenshotPath })
  if (baseline) {
    await page.touchscreen.tap(before.x + before.width / 2, before.y + before.height / 2)
    const remained = await dialog.isVisible()
    console.log(JSON.stringify({ baseline: true, before, after, remained, screenshotPath }))
    assert.equal(remained, false, 'Mobile close became unreachable after scrolling the long detail dialog')
    return
  }
  assert.ok(after && after.x >= 0 && after.y >= 0 &&
    after.x + after.width <= page.viewportSize().width + 1 &&
    after.y + after.height <= page.viewportSize().height + 1, `${label}: close is outside viewport`)
  assert.ok(after.width >= 44 && after.height >= 44, `${label}: close touch target is under 44px`)
  assert.ok(await close.evaluate(element => {
    const r = element.getBoundingClientRect()
    return element.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2))
  }), `${label}: close is covered`)
  if (page.viewportSize().width < 640) await page.touchscreen.tap(after.x + after.width / 2, after.y + after.height / 2)
  else await close.click()
  if (preservesParent) await page.getByRole('dialog', { name: /用户详情/ }).waitFor()
  else await page.getByRole('dialog').waitFor({ state: 'hidden' })
}

async function verifyNativeClients(page) {
  const dialog = page.getByRole('dialog', { name: /用户详情/ })
  const clients = dialog.getByRole('region', { name: '登录客户端记录，可上下滚动' })
  await clients.waitFor()
  const text = await clients.innerText()
  for (const expected of ['Chrome 131', 'Windows 10', 'Mobile Safari 18', 'iOS 18.1', 'Android 14',
    '浏览器未识别', '系统未识别', '未记录客户端', '登录 UA 识别', '审计未提供客户端']) {
    assert.ok(text.includes(expected), `Native client summary omitted ${expected}`)
  }
  assert.ok(!text.includes('已识别 5 台设备'), 'UA records must not become unique physical devices')
  await clients.locator('details').first().locator(':scope > summary').click()
  await clients.getByText('原始 User-Agent', { exact: true }).first().click()
  await clients.getByText(agents[0], { exact: true }).first().waitFor()
  await page.screenshot({ path: path.join(output, `${page.viewportSize().width}-native-clients.png`) })
}

try {
  for (const viewport of baseline ? [{ width: 390, height: 640 }] :
    [{ width: 320, height: 568 }, { width: 390, height: 640 }, { width: 1440, height: 900 }]) {
    const context = await browser.newContext({ viewport, hasTouch: viewport.width < 640, reducedMotion: 'reduce',
      ...(ownerStorage ? { storageState: ownerStorage } : {}) })
    const page = await context.newPage()
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    const queries = await fixtures(page)
    await login(page, context)
    await page.goto(`${baseURL}/risk?view=matrix`)
    const matrix = page.getByRole('region', { name: '账号矩阵', exact: true })
    await matrix.getByRole('button', { name: /2 个账号.*出口线索/ }).waitFor()
    if (!baseline) {
      await page.screenshot({ path: path.join(output, `${viewport.width}-matrix.png`) })
      assert.ok(await matrix.evaluate(element => element.scrollWidth <= element.clientWidth + 1), 'Matrix region overflowed')
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'Matrix page overflowed')
      await matrix.locator('.am-workspace').scrollIntoViewIfNeeded()
      await page.screenshot({ path: path.join(output, `${viewport.width}-matrix-relations.png`) })
    }
    await matrix.getByRole('button', { name: /用户 #101/ }).first().click()
    await page.getByRole('tab', { name: '登录客户端', exact: true }).waitFor()
    await page.getByRole('tab', { name: '登录客户端', exact: true }).click()
    assert.equal(Number(queries.observations.at(-1)?.start), start)
    assert.equal(Number(queries.observations.at(-1)?.end), end)
    if (!baseline) {
      await verifyNativeClients(page)
      const userDialog = page.getByRole('dialog', { name: /用户详情/ })
      await userDialog.getByRole('button', { name: '查看 8.8.8.8 的登录 IP 分析', exact: true }).first().click()
      const ipDialog = page.getByRole('dialog', { name: 'IP 分析详情', exact: true })
      await ipDialog.getByRole('tab', { name: /事件记录/ }).click()
      await ipDialog.locator('.login-client-summary').first().waitFor()
      assert.equal(Number(queries.ip.at(-1).start), start)
      assert.equal(Number(queries.ip.at(-1).end), end)
      assert.equal(queries.ip.at(-1).source, 'login')
      assert.ok((await ipDialog.innerText()).includes('Chrome 131'), 'IP login event lost native client')
      await closeAfterScroll(page, 'nested-ip-close', { preservesParent: true })
      await page.getByRole('tab', { name: '登录客户端', exact: true }).waitFor()
    }
    await closeAfterScroll(page, 'user-close')
    if (!baseline) {
      await matrix.getByRole('button', { name: '#9', exact: true }).first().click()
      await page.getByRole('dialog', { name: /令牌分析/ }).getByText('令牌测试来源不可用').waitFor()
      assert.equal(Number(queries.token.at(-1).start_time), start)
      assert.equal(Number(queries.token.at(-1).end_time), end - 1)
      await closeAfterScroll(page, 'token-close')
      await matrix.getByRole('button', { name: '复核当前组', exact: true }).click()
      const scan = page.getByRole('dialog', { name: '执行扫描', exact: true })
      await scan.getByText('#101、#102', { exact: true }).waitFor()
      await scan.getByRole('button', { name: '开始扫描', exact: true }).click()
      await scan.getByText('复核范围校验完成，未启动任务', { exact: true }).waitFor()
      assert.deepEqual(queries.scans.at(-1).user_ids, [101, 102])
      assert.equal(queries.scans.at(-1).mode, 'matrix')
      assert.equal(queries.scans.at(-1).window_start, start)
      assert.equal(queries.scans.at(-1).window_end, end)
      if (viewport.width < 640) await page.setViewportSize({ width: viewport.width, height: 380 })
      await closeAfterScroll(page, 'matrix-review-close')
      if (viewport.width < 640) await page.setViewportSize(viewport)
      await matrix.getByRole('button', { name: /3 个账号.*9\.9\.9\.9/ }).click()
      assert.equal(await matrix.getByRole('button', { name: '复核当前组', exact: true }).isEnabled(), false,
        'Truncated membership allowed partial group review')
      await matrix.getByRole('button', { name: /2 个账号.*8\.8\.8\.8/ }).click()
      assert.equal(await matrix.getByRole('button', { name: '复核当前组', exact: true }).isEnabled(), true)
      if (viewport.width < 640) {
        await matrix.getByRole('button', { name: /用户 #101/ }).first().click()
        await page.getByRole('tab', { name: '登录客户端', exact: true }).waitFor()
        await page.setViewportSize({ width: viewport.width, height: 380 })
        await closeAfterScroll(page, 'short-viewport-close')
        await page.setViewportSize(viewport)
      }
    }
    assert.deepEqual(errors, [])
    console.log(`Client/matrix ${viewport.width}x${viewport.height}: native client summaries, nested touch close, fixed user/IP/token windows, complete-group review and incomplete-group protection passed.`)
    await context.close()
  }
} finally {
  await browser.close()
}
