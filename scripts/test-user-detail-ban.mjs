import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir, readFile } from 'node:fs/promises'
import path from 'node:path'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.PLAYWRIGHT_MODULE_PATH || 'playwright')
const baseURL = process.env.SITEADMIN_TEST_URL || 'http://127.0.0.1:5173'
const widths = process.env.SITEADMIN_TEST_WIDTHS ? process.env.SITEADMIN_TEST_WIDTHS.split(',').map(Number) : [1440, 390, 320]
assert.ok(widths.length && widths.every(width => [1440, 390, 320].includes(width)))
const output = path.resolve('.runtime/user-detail-ban')
await mkdir(output, { recursive: true })
let storage
try { storage = JSON.parse(await readFile(path.resolve('.runtime/client-matrix/owner-storage.json'), 'utf8')) } catch (cause) {
  if (cause.code !== 'ENOENT') throw cause
}
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ||
    (process.platform === 'win32' ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : undefined),
})
const end = Math.floor(Date.now() / 1000)
const start = end - 86400
const activity = {
  observed_requests: 1, requests_24h: 1, requests_7d: 1, requests_30d: 1, active_days_7d: 1, active_days_30d: 1,
  successes_30d: 1, failures_30d: 0, activity: 'daily', intensity_7d: 'low', last_attempt_at: end - 100,
}
const loginActivity = { successes_30d: 1, failures_30d: 0, attempted_account_failures: 0, last_success_at: end - 100 }
const json = (route, data, status = 200) => route.fulfill({
  status, contentType: 'application/json', body: JSON.stringify(status >= 400 ? { success: false, error: data } : { success: true, data }),
})

async function login(page, context) {
  if (storage) {
    const response = await page.request.get(`${baseURL}/api/auth/session`)
    if (response.status() !== 200 || !(await response.json()).data?.authenticated) {
      storage = undefined
      await context.clearCookies()
    }
  }
  await page.goto(baseURL)
  if (!storage) {
    await page.getByPlaceholder('输入站长账号').fill('root')
    await page.getByPlaceholder('输入登录密码').fill('123456')
    const response = page.waitForResponse(r => new URL(r.url()).pathname === '/api/auth/login' && r.request().method() === 'POST')
    await page.getByRole('button', { name: '登录工作区', exact: true }).click()
    assert.equal((await response).status(), 200)
    storage = await context.storageState()
  }
  await page.getByRole('button', { name: '退出登录', exact: true }).waitFor()
}

async function fixtures(page) {
  const users = Object.fromEntries([101, 102, 103, 104, 105, 106].map(id => [id, {
    id, username: `detail-${id}`, display_name: id === 101 ? '关联账号' : `详情账号 ${id}`,
    email: '', role: id === 102 ? 10 : 1, status: id === 103 ? 2 : id === 104 ? 0 : 1,
    group: 'default', quota: 1000, used_quota: 0, upstream_request_count: 1, remark: '', remark_supported: true,
    call_activity: activity, login_activity: loginActivity,
  }]))
  const posts = []
  const listPosts = []
  let failNext = true
  let listFailNext = true
  let wrongTarget = false
  await page.route('**/api/risk/account-matrix?*', route => json(route, {
    as_of: end, window_start: start, window_end: end, log_read_start: 0, timezone: 'Asia/Shanghai',
    history_complete: true, sync_state: 'completed', total_groups: 1, all_groups: 1, linked_users: 5,
    limit: 10, offset: 0, has_more: false, warnings: [],
    coverage: { login_events: 5, call_events: 0, native_login_events: 5, browser_events: 0, user_agent_events: 5,
      missing_ip_events: 0, invalid_ip_events: 0, non_public_ip_events: 0, unknown_user_events: 0 },
    login_audit: { state: 'available', complete: true, last_sync: end },
    groups: [{
      id: 'detail-ban-group', strength: 'low', level: 'review', reason: 'Shared public login IP',
      members: Object.values(users).map(user => ({
        user, login_ips: ['8.8.8.8'], call_ips: [], token_ids: [], login_events: 1, call_events: 0,
        first_seen: start + 100, last_seen: end - 100, details_truncated: false,
      })),
      evidence: [{ type: 'shared_login_ip', strength: 'low', key: '8.8.8.8', source: 'login', description: '共享登录出口线索。',
        events: 5, users: 5, first_seen: start + 100, last_seen: end - 100, event_ids: ['native-login'], truncated: false }],
      total_users: 5, total_events: 5, login_events: 5, call_events: 0, first_seen: start + 100,
      last_seen: end - 100, truncated: false, evidence_truncated: false,
    }],
  }))
  await page.route(/\/api\/users\/\d+(?:\?.*)?$/, route => {
    const id = Number(new URL(route.request().url()).pathname.split('/').at(-1))
    return json(route, { user: users[id], as_of: end, history_complete: true, active_days_timezone: 'Asia/Shanghai', mode: 'demo' })
  })
  await page.route(/\/api\/users\?/, route => json(route, {
    items: Object.values(users), total: 6, page: 1, page_size: 20, as_of: end, mode: 'demo',
    history_complete: true, activity_window_complete: true, active_days_timezone: 'Asia/Shanghai',
    stats: { total: 5, enabled: 3, disabled: 1, active_24h: 5, active_7d: 5, active_30d: 5,
      requests_7d: 5, requests_30d: 5, activity: { daily: 5 } },
  }))
  await page.route('**/api/users/soft-deleted/count', route => json(route, { count: 0 }))
  await page.route('**/api/risk/actions', route => {
    if (route.request().method() !== 'POST') return route.continue()
    const payload = route.request().postDataJSON()
    posts.push({ ...payload, headers: route.request().headers() })
    if (failNext) { failNext = false; return json(route, '本地夹具：上游暂时不可用', 503) }
    const id = wrongTarget ? payload.user_id + 1 : payload.user_id
    if (!wrongTarget) users[id].status = 2
    return json(route, { action: { user_id: id, action: 'ban', state: 'verified', after: { status: 2 } } })
  })
  await page.route(/\/api\/users\/\d+\/ban$/, route => {
    const id = Number(new URL(route.request().url()).pathname.split('/').at(-2))
    listPosts.push({ ...route.request().postDataJSON(), headers: route.request().headers() })
    if (listFailNext) { listFailNext = false; return json(route, '列表夹具：上游暂时不可用', 503) }
    users[id].status = 2
    return json(route, { action: { user_id: id, action: 'ban', state: 'verified', after: { status: 2 } } })
  })
  return {
    posts, listPosts, wrongTarget: value => { wrongTarget = value }, failNext: value => { failNext = value },
    enable: id => { users[id].status = 1 },
  }
}

async function openMatrixUser(page, id) {
  await page.goto(`${baseURL}/risk?view=matrix`)
  const matrix = page.getByRole('region', { name: '账号矩阵', exact: true })
  await matrix.getByRole('button', { name: new RegExp(`用户 #${id}）的详情`) }).first().click()
  const detail = page.getByRole('dialog', { name: /用户详情/ }).last()
  await detail.getByRole('button', { name: '刷新详情', exact: true }).waitFor()
  return detail
}

async function closeDialog(page, dialog) {
  const close = dialog.getByRole('button', { name: '关闭', exact: true }).first()
  await dialog.locator('.admin-dialog-body').evaluate(element => { element.scrollTop = element.scrollHeight })
  const box = await close.boundingBox()
  assert.ok(box && box.width >= 44 && box.height >= 44 && box.y >= 0)
  assert.ok(await close.evaluate(element => {
    const rect = element.getBoundingClientRect()
    return element.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2))
  }), 'Dialog close is covered after scrolling')
  await close.click()
}

async function dataFrom(response) {
  const body = await response.json()
  assert.equal(response.status(), 200, `${new URL(response.url()).pathname}: ${body.error || response.status()}`)
  assert.equal(body.success, true)
  return body.data
}

async function banConfirmation(page) {
  const dialog = page.getByRole('dialog', { name: '确认封禁账号', exact: true })
  await dialog.waitFor()
  assert.equal(await dialog.locator('input, textarea, select').count(), 0, 'Ban confirmation must not contain an approval or reason form')
  await dialog.getByRole('button', { name: '取消', exact: true }).waitFor()
  await dialog.getByRole('button', { name: '确认封禁', exact: true }).waitFor()
  return dialog
}

// Vite exposes this module in the local development workflow only.
async function changeAuthWithoutRendering(page) {
  const revisions = await page.evaluate(async () => {
    const api = await import('/src/api.ts')
    const before = api.getAuthRevision()
    api.setCSRFToken('fixture-rotated-identity')
    return { before, after: api.getAuthRevision() }
  })
  assert.notEqual(revisions.before, revisions.after)
}

async function verifyRealBan() {
  const context = await browser.newContext({ viewport: { width: 390, height: 620 }, hasTouch: true, reducedMotion: 'reduce', storageState: storage })
  const page = await context.newPage()
  page.setDefaultTimeout(10000)
  await login(page, context)
  const status = await dataFrom(await page.request.get(`${baseURL}/api/risk/notifications/status`))
  assert.equal(status.mode, 'demo', 'Real user action verification must use the local demo')
  assert.equal(status.external_delivery, false)
  const users = await dataFrom(await page.request.get(`${baseURL}/api/users?page=1&page_size=100`))
  const user = users.items.find(user => user.status === 1 && user.role < 10)
  assert.ok(user, 'The local demo must contain an active ordinary user')
  const session = await dataFrom(await page.request.get(`${baseURL}/api/auth/session`))
  const headers = { 'X-CSRF-Token': session.csrf_token }
  let action
  let actionCount = 0
  page.on('request', request => {
    if (new URL(request.url()).pathname === '/api/risk/actions' && request.method() === 'POST') actionCount++
  })
  try {
    await page.goto(`${baseURL}/users?user_id=${user.id}`)
    await page.getByRole('button', { name: `查看 ${user.username} 的详情`, exact: true }).click()
    const detail = page.getByRole('dialog', { name: /用户详情/ })
    await detail.getByRole('button', { name: '封禁用户', exact: true }).click()
    let confirmation = await banConfirmation(page)
    assert.equal(actionCount, 0, 'Opening a confirmation must not ban a user')
    await confirmation.getByRole('button', { name: '取消', exact: true }).click()
    assert.equal(actionCount, 0, 'Cancel must not ban a user')
    await detail.getByRole('button', { name: '封禁用户', exact: true }).click()
    confirmation = await banConfirmation(page)
    const posted = page.waitForResponse(response => new URL(response.url()).pathname === '/api/risk/actions' && response.request().method() === 'POST')
    await confirmation.getByRole('button', { name: '确认封禁', exact: true }).evaluate(button => {
      button.click()
      button.click()
    })
    const response = await posted
    const result = await dataFrom(response)
    action = result.action
    assert.equal(action.user_id, user.id)
    assert.equal(action.state, 'verified')
    assert.equal(action.after.status, 2)
    assert.equal(action.reason, '后台人工封禁')
    assert.equal(actionCount, 1, 'Two immediate confirmations must issue one actual ban')
    assert.ok(response.request().headers()['idempotency-key'])
    assert.ok(response.request().headers()['x-csrf-token'])
    await detail.getByRole('button', { name: '已封禁', exact: true }).waitFor()
    const updated = await dataFrom(await page.request.get(`${baseURL}/api/users/${user.id}`))
    assert.equal(updated.user.status, 2)
    assert.equal(updated.user.remark || '', user.remark || '', 'An omitted note must preserve the upstream remark')
    const history = await dataFrom(await page.request.get(`${baseURL}/api/risk/actions?limit=100&offset=0`))
    const saved = history.items.find(record => record.id === action.id)
    assert.ok(saved && saved.state === 'verified' && saved.reason === '后台人工封禁')
    const audit = await dataFrom(await page.request.get(`${baseURL}/api/risk/audit?limit=100&offset=0`))
    assert.ok(audit.items.some(record => record.action_id === action.id && record.event === 'action_verified'),
      'The actual detail ban must persist an audit event')
    await closeDialog(page, detail)
    console.log(`Real detail ban passed: user #${user.id}, cancel issues no POST, confirmation issues one POST, verified upstream status, persistent action and audit; no approval form.`)
  } finally {
    if (action?.id) {
      const released = await dataFrom(await page.request.post(`${baseURL}/api/risk/actions/${encodeURIComponent(action.id)}/release`, {
        headers: { ...headers, 'Idempotency-Key': `detail-ban-release-${action.id}` }, data: { reason: '本地用户详情回归完成，恢复原启用状态' },
      }))
      assert.equal(released.action.after.status, 1)
      const restored = await dataFrom(await page.request.get(`${baseURL}/api/users/${user.id}`))
      assert.equal(restored.user.status, user.status)
      assert.equal(restored.user.remark || '', user.remark || '')
      console.log(`Restored demo user #${user.id} through the existing release workflow; action and audit retained.`)
    }
    await context.close()
  }
}

try {
  for (const viewport of widths.map(width => ({ width, height: width >= 640 ? 900 : 620 }))) {
    const context = await browser.newContext({ viewport, reducedMotion: 'reduce', hasTouch: viewport.width < 640, storageState: storage })
    const page = await context.newPage()
    page.setDefaultTimeout(10000)
    const errors = []
    page.on('pageerror', cause => errors.push(cause.message))
    const state = await fixtures(page)
    await login(page, context)
    let detail = await openMatrixUser(page, 101)
    const banButton = detail.getByRole('button', { name: '封禁用户', exact: true })
    if (viewport.width < 640) await page.setViewportSize({ width: viewport.width, height: 380 })
    await banButton.click()
    let confirmation = await banConfirmation(page)
    assert.equal(state.posts.length, 0, 'Details must open confirmation without sending an action')
    await confirmation.getByRole('button', { name: '取消', exact: true }).click()
    assert.equal(state.posts.length, 0, 'Cancel must not send an action')
    await banButton.click()
    confirmation = await banConfirmation(page)
    await confirmation.getByRole('button', { name: '确认封禁', exact: true }).evaluate(button => { button.click(); button.click() })
    await confirmation.getByText('本地夹具：上游暂时不可用', { exact: true }).waitFor()
    assert.equal(state.posts.length, 1)
    await page.setViewportSize(viewport)
    await confirmation.getByRole('button', { name: '确认封禁', exact: true }).click()
    await detail.getByRole('button', { name: '已封禁', exact: true }).waitFor()
    assert.equal(state.posts.length, 2)
    assert.equal(state.posts[0].headers['idempotency-key'], state.posts[1].headers['idempotency-key'])
    assert.ok(state.posts[0].headers['x-csrf-token'])
    assert.deepEqual(Object.fromEntries(Object.entries(state.posts[1]).filter(([key]) => key !== 'headers')), {
      user_id: 101, action: 'ban', reason: '后台人工封禁',
    })
    assert.ok(await detail.getByRole('button', { name: '已封禁', exact: true }).isDisabled())
    await page.screenshot({ path: path.join(output, `${viewport.width}-detail-banned.jpg`), type: 'jpeg', quality: 75 })
    const firstSuccessKey = state.posts.at(-1).headers['idempotency-key']
    state.enable(101)
    await detail.getByRole('button', { name: '刷新详情', exact: true }).click()
    await detail.getByRole('button', { name: '封禁用户', exact: true }).click()
    confirmation = await banConfirmation(page)
    await confirmation.getByRole('button', { name: '确认封禁', exact: true }).click()
    await detail.getByRole('button', { name: '已封禁', exact: true }).waitFor()
    assert.notEqual(state.posts.at(-1).headers['idempotency-key'], firstSuccessKey,
      'A later ban after reenabling the account needs a new idempotency key')
    await closeDialog(page, detail)
    detail = await openMatrixUser(page, 102)
    assert.ok(await detail.getByRole('button', { name: '管理员受保护', exact: true }).isDisabled())
    await closeDialog(page, detail)
    detail = await openMatrixUser(page, 103)
    assert.ok(await detail.getByRole('button', { name: '已封禁', exact: true }).isDisabled())
    await closeDialog(page, detail)
    detail = await openMatrixUser(page, 104)
    assert.ok(await detail.getByRole('button', { name: '封禁用户', exact: true }).isDisabled())
    await closeDialog(page, detail)
    await page.goto(`${baseURL}/users`)
    await page.getByRole('button', { name: '查看 detail-105 的详情', exact: true }).click()
    detail = page.getByRole('dialog', { name: /用户详情/ })
    state.wrongTarget(true)
    await detail.getByRole('button', { name: '封禁用户', exact: true }).click()
    confirmation = await banConfirmation(page)
    await confirmation.getByRole('button', { name: '确认封禁', exact: true }).click()
    await confirmation.getByText('服务器尚未确认该账号已封禁，请刷新详情并在处置历史核对。', { exact: true }).waitFor()
    const wrongKey = state.posts.at(-1).headers['idempotency-key']
    state.wrongTarget(false)
    await confirmation.getByRole('button', { name: '确认封禁', exact: true }).click()
    await detail.getByRole('button', { name: '已封禁', exact: true }).waitFor()
    assert.equal(state.posts.at(-1).headers['idempotency-key'], wrongKey)
    assert.equal(state.posts.at(-1).user_id, 105)
    assert.ok(await detail.getByRole('button', { name: '已封禁', exact: true }).isDisabled())
    assert.ok(await detail.evaluate(element => element.scrollWidth <= element.clientWidth + 1), 'User detail overflowed')
    await closeDialog(page, detail)
    const listEntry = page.getByRole('row').filter({ hasText: 'detail-106' })
    await listEntry.getByRole('button', { name: '封禁', exact: true }).click()
    confirmation = await banConfirmation(page)
    assert.equal(state.listPosts.length, 0)
    await confirmation.getByRole('button', { name: '取消', exact: true }).click()
    assert.equal(state.listPosts.length, 0)
    await listEntry.getByRole('button', { name: '封禁', exact: true }).click()
    confirmation = await banConfirmation(page)
    await confirmation.getByRole('button', { name: '确认封禁', exact: true }).evaluate(button => { button.click(); button.click() })
    await confirmation.getByText('列表夹具：上游暂时不可用', { exact: true }).waitFor()
    assert.equal(state.listPosts.length, 1)
    await confirmation.getByRole('button', { name: '确认封禁', exact: true }).click()
    await listEntry.getByRole('button', { name: '解封', exact: true }).waitFor()
    assert.equal(state.listPosts.length, 2, 'The list should send one failed attempt and one explicit retry')
    assert.equal(state.listPosts[0].reason, '后台人工封禁')
    assert.equal(state.listPosts[0].headers['idempotency-key'], state.listPosts[1].headers['idempotency-key'])
    assert.ok(state.listPosts[0].headers['x-csrf-token'])
    if (process.env.SITEADMIN_TEST_AUTH_SCOPE === '1') {
      state.enable(101)
      detail = await openMatrixUser(page, 101)
      await detail.getByRole('button', { name: '封禁用户', exact: true }).click()
      confirmation = await banConfirmation(page)
      const beforeDetail = state.posts.length
      await changeAuthWithoutRendering(page)
      await confirmation.getByRole('button', { name: '确认封禁', exact: true }).click()
      await confirmation.waitFor({ state: 'hidden' })
      assert.equal(state.posts.length, beforeDetail, 'A stale identity must not submit a detail ban')

      state.enable(106)
      await page.goto(`${baseURL}/users`)
      const entry = page.getByRole('row').filter({ hasText: 'detail-106' })
      await entry.getByRole('button', { name: '封禁', exact: true }).click()
      confirmation = await banConfirmation(page)
      const beforeList = state.listPosts.length
      await changeAuthWithoutRendering(page)
      await confirmation.getByRole('button', { name: '确认封禁', exact: true }).click()
      await confirmation.waitFor({ state: 'hidden' })
      assert.equal(state.listPosts.length, beforeList, 'A stale identity must not submit a list ban')
      console.log(`Ban identity ${viewport.width}px passed: rotated authentication without a render closes both stale confirmations and sends no POST.`)
    }
    assert.deepEqual(errors, [], 'User detail ban raised a browser error')
    console.log(`User detail ban ${viewport.width}px passed: detail/list confirmation, cancel without POST, double-click protection, CSRF, same-key retry, target validation and refreshed status.`)
    await context.close()
  }
  if (process.env.SITEADMIN_REAL_DETAIL_BAN === '1') await verifyRealBan()
} finally {
  await browser.close()
}
