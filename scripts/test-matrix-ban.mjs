import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir, readFile } from 'node:fs/promises'
import path from 'node:path'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.PLAYWRIGHT_MODULE_PATH || 'playwright')
const baseURL = process.env.SITEADMIN_TEST_URL || 'http://127.0.0.1:5173'
const widths = process.env.SITEADMIN_TEST_WIDTHS ? process.env.SITEADMIN_TEST_WIDTHS.split(',').map(Number) : [1440, 390, 320]
assert.ok(widths.length && widths.every(width => [1440, 390, 320].includes(width)))
const output = path.resolve('.runtime/matrix-ban')
await mkdir(output, { recursive: true })
let storage
try { storage = JSON.parse(await readFile(path.resolve('.runtime/client-matrix/owner-storage.json'), 'utf8')) } catch (cause) {
  if (cause.code !== 'ENOENT') throw cause
}

const end = Math.floor(Date.now() / 1000) - 5
const start = end - 86400
const json = (route, data, status = 200) => route.fulfill({
  status, contentType: 'application/json',
  body: JSON.stringify(status >= 400 ? { success: false, error: data } : { success: true, data }),
})
const isAction = request => new URL(request.url()).pathname === '/api/risk/actions' && request.method() === 'POST'
const confirmation = page => page.getByRole('dialog', { name: '确认封禁账号', exact: true })

function fixtures(page) {
  const users = Object.fromEntries([501, 502, 503, 504, 505, 506].map(id => [id, {
    id, username: `risk-user-${id}`, display_name: `关联账号 ${id}`, group: 'default',
    ...(id === 505 ? {} : { role: id === 502 ? 10 : 1, status: id === 503 ? 2 : id === 504 ? 0 : 1 }),
    remark: '已有用户备注', remark_supported: true,
  }]))
  const member = user => ({
    user, login_ips: ['8.8.8.8'], call_ips: [], token_ids: ['9'],
    login_events: 2, call_events: 0, first_seen: start + 100, last_seen: end - 100, details_truncated: false,
    ai_review: { status: 'reviewed', verdict: 'suspected', assessed_at: end - 50, reason: '同一公网 IP，24 小时内使用相同客户端登录。' },
  })
  const evidence = {
    type: 'shared_login_ip', strength: 'low', key: '8.8.8.8', source: 'login',
    description: '同一公网 IP 的原生登录记录。', events: 12, users: 6,
    first_seen: start + 100, last_seen: end - 100, event_ids: ['native-a', 'native-b'], truncated: false,
  }
  const matrix = () => ({
    as_of: end - 1, window_start: start, window_end: end, log_read_start: start, timezone: 'Asia/Shanghai',
    history_complete: false, warnings: [], total_groups: 1, all_groups: 1,
    linked_users: 6, limit: 10, offset: 0, has_more: false, sync_state: 'completed',
    coverage: { login_events: 12, call_events: 0, native_login_events: 12, browser_events: 0, user_agent_events: 12,
      missing_ip_events: 0, invalid_ip_events: 0, non_public_ip_events: 0, unknown_user_events: 0 },
    login_audit: { state: 'available', complete: true, last_sync: end - 1, message: '原生来源可读' },
    groups: [{
      id: 'matrix-ban-group', strength: 'low', level: 'review', reason: '直接观测关系',
      members: Object.values(users).map(member), evidence: [evidence], total_users: 6, total_events: 12,
      login_events: 12, call_events: 0, first_seen: start + 100, last_seen: end - 100,
      truncated: false, evidence_truncated: false,
      ai_review: { total: 6, reviewed: 6, pending: 0, failed: 0, excluded: 0, suspected: 6, insufficient: 0, not_suspected: 0, cached: 0 },
    }],
  })
  const assessment = {
    id: 'risk-user-assessment-506', user_id: 506, username: users[506].username,
    user_role: 1, user_status: 1, role: 1, status: 1, user: users[506],
    window_start: start, window_end: end, created_at: end - 50, rule_version: 1,
    score: 0, level: 'low', disposition: 'review', categories: ['multi_account'],
    proposed_action: 'review', auto_eligible: false, whitelisted: false, dry_run: true,
    features: { calls: 0, login_failures: 0, call_ips: [], login_ips: ['8.8.8.8'] }, findings: [],
    data_notes: [], history_complete: false,
    ai: { status: 'assessed', risk_level: 'low', confidence: .88, recommendation: 'review',
      multi_account: { verdict: 'suspected', confidence: .88, evidence_ids: [], reason: '同一公网 IP，24 小时内使用相同客户端登录。' } },
  }
  const posts = []
  const requests = []
  let matrixReads = 0
  const pending = []
  const installed = Promise.all([
    page.route('**/api/risk/account-matrix?*', route => { matrixReads++; return json(route, matrix()) }),
    page.route('**/api/risk/candidates?*', route => {
      const items = users[506].status === 1 ? [assessment] : []
      return json(route, { items, total: items.length, limit: 20, offset: 0, has_more: false })
    }),
    page.route('**/api/risk/actions', async route => {
      if (!isAction(route.request())) return route.continue()
      const payload = route.request().postDataJSON()
      posts.push({ payload, headers: route.request().headers() })
      await new Promise(resolve => {
        pending.push(async (outcome = 'success') => {
          try {
            if (outcome === 'failure') return await json(route, '本地夹具：上游暂时不可用', 503)
            users[payload.user_id].status = 2
            if (payload.note) users[payload.user_id].remark += `\n${payload.note}`
            await json(route, { action: { user_id: payload.user_id, action: 'ban', state: 'verified',
              after: { status: 2 }, remark_sync: payload.note ? { state: 'synced' } : undefined } })
          } finally { resolve() }
        })
      })
    }),
  ])
  page.on('request', request => requests.push(new URL(request.url()).pathname))
  return { installed, posts, pending, users, requests, matrixReads: () => matrixReads }
}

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
    const response = page.waitForResponse(response => new URL(response.url()).pathname === '/api/auth/login' && response.request().method() === 'POST')
    await page.getByRole('button', { name: '登录工作区', exact: true }).click()
    assert.equal((await response).status(), 200)
    storage = await context.storageState()
  }
  await page.getByRole('button', { name: '退出登录', exact: true }).waitFor()
}

function memberRow(matrix, width, id) {
  return width >= 768
    ? matrix.locator('.am-members-desktop').getByRole('row').filter({ hasText: `risk-user-${id}` })
    : matrix.locator('.am-members-mobile').getByRole('listitem').filter({ hasText: `risk-user-${id}` })
}

async function assertSimpleConfirmation(page, posts, before) {
  const dialog = confirmation(page)
  await dialog.waitFor()
  assert.equal(posts.length, before, 'Opening ban confirmation must not send an action request')
  assert.equal(await dialog.locator('textarea,input,select').count(), 0, 'Ban confirmation must not contain a review, reason or approval form')
  await dialog.getByRole('button', { name: '取消', exact: true }).waitFor()
  await dialog.getByRole('button', { name: '确认封禁', exact: true }).waitFor()
  return dialog
}

async function doubleConfirm(page, expectedPosts, state) {
  const dialog = confirmation(page)
  const started = page.waitForRequest(isAction)
  await dialog.getByRole('button', { name: '确认封禁', exact: true }).evaluate(button => {
    button.click()
    button.click()
  })
  await started
  await dialog.getByRole('button', { name: /正在封禁|确认封禁/ }).waitFor({ state: 'visible' })
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))))
  assert.equal(state.posts.length, expectedPosts, 'Two immediate confirmations must produce one action request')
  assert.equal(state.pending.length, 1)
  assert.ok(await dialog.getByRole('button', { name: /正在封禁|确认封禁/ }).isDisabled(), 'Confirmation must stay disabled while the action is pending')
  return dialog
}

const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.CHROMIUM_EXECUTABLE || process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ||
    (process.platform === 'win32' ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : undefined),
})

try {
  for (const width of widths) {
    const context = await browser.newContext({
      viewport: { width, height: width < 768 ? 740 : 960 }, reducedMotion: 'reduce',
      ...(storage ? { storageState: storage } : {}),
    })
    const page = await context.newPage()
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    const state = fixtures(page)
    await state.installed
    try {
      await login(page, context)
      await page.goto(`${baseURL}/risk?view=matrix`)
      const matrix = page.getByRole('region', { name: '账号矩阵', exact: true })
      await memberRow(matrix, width, 501).waitFor()
      for (const [id, reason] of [[502, 'administrator'], [503, 'already banned'], [504, 'unavailable status'], [505, 'missing role/status']]) {
        const button = memberRow(matrix, width, id).getByRole('button').last()
        assert.ok(await button.isDisabled(), `${reason} must not offer a ban action at ${width}px`)
      }

      await memberRow(matrix, width, 501).getByRole('button', { name: '封禁', exact: true }).click()
      let dialog = await assertSimpleConfirmation(page, state.posts, 0)
      await page.screenshot({ path: path.join(output, `${width}-ban-confirmation.jpg`), type: 'jpeg', quality: 75 })
      await dialog.getByRole('button', { name: '取消', exact: true }).click()
      await dialog.waitFor({ state: 'hidden' })
      assert.equal(state.posts.length, 0, 'Cancel must not send an action request')

      await memberRow(matrix, width, 501).getByRole('button', { name: '封禁', exact: true }).click()
      await assertSimpleConfirmation(page, state.posts, 0)
      dialog = await doubleConfirm(page, 1, state)
      const failure = page.waitForResponse(response => isAction(response.request()))
      await state.pending.shift()('failure')
      assert.equal((await failure).status(), 503)
      await dialog.getByText('本地夹具：上游暂时不可用', { exact: true }).waitFor()
      assert.ok(await dialog.isVisible(), 'Failed action must retain the confirmation for a direct retry')
      const initial = state.posts[0]
      assert.ok(initial.headers['idempotency-key'])
      assert.ok(initial.headers['x-csrf-token'], 'The confirmed ban must keep the owner CSRF guard')
      assert.equal(initial.payload.user_id, 501)
      assert.equal(initial.payload.action, 'ban')
      assert.equal(initial.payload.reason, '后台人工封禁')
      assert.match(initial.payload.note, /检测时间：/)
      assert.match(initial.payload.note, /判定：疑似一人多号/)
      assert.match(initial.payload.note, /同一公网 IP/)
      assert.match(initial.payload.note, /封禁理由：/)
      assert.equal('assessment_id' in initial.payload, false, 'Ban execution must not require an assessment approval')

      dialog = await doubleConfirm(page, 2, state)
      const success = page.waitForResponse(response => isAction(response.request()))
      await state.pending.shift()()
      assert.equal((await success).status(), 200)
      await dialog.waitFor({ state: 'hidden' })
      const banned = memberRow(matrix, width, 501).getByRole('button', { name: '已封禁', exact: true })
      await banned.waitFor()
      assert.ok(await banned.isDisabled(), 'Verified bans must refresh and disable the original matrix action')
      assert.equal(state.posts[1].headers['idempotency-key'], initial.headers['idempotency-key'])
      assert.deepEqual(state.posts[1].payload, initial.payload, 'Retry must keep the exact confirmed payload')
      assert.ok(state.matrixReads() >= 2, 'A verified ban must refresh the matrix')
      assert.match(state.users[501].remark, /^已有用户备注\n/, 'A ban note must preserve the existing NewAPI remark')
      assert.equal(await page.getByRole('button', { name: '保存复核', exact: true }).count(), 0)

      await page.goto(`${baseURL}/risk?view=ai`)
      await page.getByRole('button', { name: /规则与 AI 配置/ }).waitFor()
      assert.equal(await page.getByRole('button', { name: '封禁账号 506', exact: true }).count(), 0,
        'AI settings must not keep the separate risk user action list')
      await page.goto(`${baseURL}/risk?view=suspects`)
      const suspectBan = page.getByRole('button', { name: '封禁账号 506', exact: true })
      await suspectBan.waitFor()
      await suspectBan.click()
      dialog = await assertSimpleConfirmation(page, state.posts, 2)
      await dialog.getByRole('button', { name: '取消', exact: true }).click()
      await dialog.waitFor({ state: 'hidden' })
      assert.equal(state.posts.length, 2, 'Risk-list cancel must not perform a ban')
      await suspectBan.click()
      await assertSimpleConfirmation(page, state.posts, 2)
      dialog = await doubleConfirm(page, 3, state)
      const suspectSuccess = page.waitForResponse(response => isAction(response.request()))
      await state.pending.shift()()
      assert.equal((await suspectSuccess).status(), 200)
      await dialog.waitFor({ state: 'hidden' })
      await suspectBan.waitFor({ state: 'hidden' })
      assert.notEqual(state.posts[2].headers['idempotency-key'], initial.headers['idempotency-key'],
        'A different ban must receive a new idempotency key')
      assert.equal(state.posts[2].payload.user_id, 506)
      assert.equal(state.requests.some(url => /\/api\/risk\/users\/\d+\/review$/.test(url)), false,
        'A ban must never call the removed manual-review endpoint')
      assert.equal(await page.locator('.rc-manual-review').count(), 0)
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
        `Matrix/risk-list ban page overflow at ${width}px`)
      assert.deepEqual(errors, [], 'Ban workflow raised a browser error')
      await page.screenshot({ path: path.join(output, `${width}-risk-list-after-ban.jpg`), type: 'jpeg', quality: 75 })
      await page.route('**/api/risk/config', route => json(route, '检测配置暂不可用', 503))
      state.users[501].status = 1
      await page.goto(`${baseURL}/risk?view=matrix`)
      const manualBan = memberRow(matrix, width, 501).getByRole('button', { name: '封禁', exact: true })
      await manualBan.waitFor()
      assert.equal(await manualBan.isDisabled(), false, 'Detection configuration failure must not block a manual ban')
      await manualBan.click()
      dialog = await assertSimpleConfirmation(page, state.posts, 3)
      await dialog.getByRole('button', { name: '取消', exact: true }).click()
      await dialog.waitFor({ state: 'hidden' })
      assert.equal(state.posts.length, 3)
      console.log(`Matrix/risk-list ban ${width}px passed: cancel=0 POST, confirm double-click=1 POST, exact retry, current status guards, refreshed bans and no approval workflow.`)
    } catch (cause) {
      console.error(`Matrix/risk-list ban ${width}px stopped at ${page.url()}: ${String(cause.message).split('\n')[0]}`)
      console.error((await page.locator('body').innerText()).slice(0, 2500))
      throw cause
    } finally {
      for (const release of state.pending.splice(0)) await release('failure')
      await context.close()
    }
  }
} finally {
  await browser.close()
}
