import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir } from 'node:fs/promises'
import path from 'node:path'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.PLAYWRIGHT_MODULE_PATH || 'playwright')
const baseURL = process.env.SITEADMIN_TEST_URL || 'http://127.0.0.1:5173'
const output = path.resolve('.runtime/matrix-ban')
await mkdir(output, { recursive: true })

const end = Math.floor(Date.now() / 1000) - 5
const start = end - 86400
const json = (route, data, status = 200) => route.fulfill({
  status, contentType: 'application/json',
  body: JSON.stringify(status >= 400 ? { success: false, error: data } : { success: true, data }),
})

const member = {
  user: { id: 501, username: 'matrix-ban-user', display_name: '多号关联账号', group: 'default', role: 1, status: 1 },
  login_ips: ['8.8.8.8'], call_ips: [], token_ids: ['9'],
  login_events: 2, call_events: 0, first_seen: start + 100, last_seen: end - 100, details_truncated: false,
  ai_review: { status: 'reviewed', verdict: 'suspected', assessed_at: end - 50, reason: '同一公网 IP，24 小时内使用相同客户端登录。' },
}
const evidence = {
  type: 'shared_login_ip', strength: 'low', key: '8.8.8.8', source: 'login',
  description: '共享公网登录出口仅供人工复核。', events: 4, users: 2,
  first_seen: start + 100, last_seen: end - 100, event_ids: ['native-a', 'native-b'], truncated: false,
}
const group = {
  id: 'matrix-ban-group', strength: 'high', level: 'review', reason: '直接观测关系',
  members: [member], evidence: [evidence], total_users: 2, total_events: 4,
  login_events: 4, call_events: 0, first_seen: start + 100, last_seen: end - 100,
  truncated: false, evidence_truncated: false,
  ai_review: { total: 1, reviewed: 1, pending: 0, failed: 0, excluded: 0, suspected: 1, insufficient: 0, not_suspected: 0, cached: 0 },
}
const fixture = {
  as_of: end - 1, window_start: start, window_end: end, log_read_start: start, timezone: 'Asia/Shanghai',
  history_complete: false, groups: [group], warnings: [], total_groups: 1, all_groups: 1,
  linked_users: 2, limit: 10, offset: 0, has_more: false, sync_state: 'completed',
  coverage: { login_events: 4, call_events: 0, native_login_events: 4, browser_events: 0, user_agent_events: 4,
    missing_ip_events: 0, invalid_ip_events: 0, non_public_ip_events: 0, unknown_user_events: 0 },
  login_audit: { state: 'available', complete: true, last_sync: end - 1, message: '原生来源可读' },
}

async function login(page, context) {
  await page.goto(baseURL)
  await page.getByPlaceholder('输入站长账号').fill('root')
  await page.getByPlaceholder('输入登录密码').fill('123456')
  const response = page.waitForResponse(r => new URL(r.url()).pathname === '/api/auth/login' && r.request().method() === 'POST')
  await page.getByRole('button', { name: '登录工作区', exact: true }).click()
  assert.equal((await response).status(), 200)
  await page.getByRole('button', { name: '退出登录', exact: true }).waitFor()
}

const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE || 'C:/Program Files/Google/Chrome/Application/chrome.exe',
})

try {
  for (const width of [1440, 390]) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, reducedMotion: 'reduce' })
    const page = await context.newPage()
    const errors = []
    const actionPosts = []
    page.on('pageerror', error => errors.push(error.message))
    await page.route('**/api/risk/account-matrix?*', route => json(route, fixture))
    await page.route('**/api/risk/actions', route => {
      if (route.request().method() !== 'POST') return route.continue()
      const payload = route.request().postDataJSON()
      actionPosts.push(payload)
      return json(route, { action: { user_id: payload.user_id, action: 'ban', state: 'verified', after: { status: 2 }, remark_sync: { state: 'synced' } } })
    })
    await login(page, context)
    await page.goto(`${baseURL}/risk?view=matrix`)
    const matrix = page.getByRole('region', { name: '账号矩阵', exact: true })
    const banButton = matrix.getByRole('button', { name: '封禁', exact: true })
    await banButton.waitFor()
    if (width === 1440) {
      await banButton.click()
      const confirmDialog = page.getByRole('dialog', { name: '确认封禁账号', exact: true })
      await confirmDialog.getByText('确认立即封禁账号', { exact: false }).waitFor()
      assert.equal(actionPosts.length, 0, 'Ban confirmation must open before any action POST')
      await confirmDialog.getByRole('button', { name: '确认封禁', exact: true }).click()
      await page.waitForTimeout(250)
      assert.equal(actionPosts.length, 1, 'One matrix ban click must issue one action POST')
      const posted = actionPosts[0]
      assert.equal(posted.user_id, 501)
      assert.equal(posted.action, 'ban')
      assert.equal(posted.reason, '后台人工封禁')
      assert.match(posted.note, /检测时间：/)
      assert.match(posted.note, /判定：疑似一人多号/)
      assert.match(posted.note, /依据：同一公网 IP，24 小时内使用相同客户端登录。/)
      assert.match(posted.note, /封禁理由：后台人工风控封禁/)
    }
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `Matrix ban page overflow at ${width}`)
    assert.deepEqual(errors, [])
    console.log(`Matrix ban ${width}px passed: direct ban button with AI detection context and no page overflow.`)
    await context.close()
  }
} finally {
  await browser.close()
}
