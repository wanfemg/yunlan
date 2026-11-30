import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir, readFile } from 'node:fs/promises'
import path from 'node:path'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.PLAYWRIGHT_MODULE_PATH || 'playwright')
const baseURL = process.env.SITEADMIN_TEST_URL || 'http://127.0.0.1:5173'
const widths = process.env.SITEADMIN_TEST_WIDTHS ? process.env.SITEADMIN_TEST_WIDTHS.split(',').map(Number) : [1440, 390, 320]
assert.ok(widths.length && widths.every(width => [1440, 390, 320].includes(width)))
const output = path.resolve('.runtime/multi-account-scan')
await mkdir(output, { recursive: true })
const storagePath = process.env.SITEADMIN_TEST_STORAGE_STATE || path.resolve('.runtime/client-matrix/owner-storage.json')
let ownerStorage
try { ownerStorage = JSON.parse(await readFile(storagePath, 'utf8')) } catch (cause) {
  if (cause.code !== 'ENOENT') throw cause
}

const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.CHROMIUM_EXECUTABLE || process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ||
    (process.platform === 'win32' ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : undefined),
})
const end = Math.floor(Date.now() / 1000) - 5
const start = end - 604800
const ruleStart = end - 3600
const relation = {
  type: 'shared_login_ip', source: 'login', strength: 'low', key: '8.8.4.4',
  user_ids: [501, 502], total_users: 2, truncated: false, events: 6,
  first_seen: start + 100, last_seen: end - 100, description: '共享公网登录出口，单独不足以证明同一人。',
}
const tokenRelation = { ...relation, type: 'shared_token', source: 'api_call', strength: 'high', key: '9', description: '调用日志观测到多个账号使用同一令牌。' }
const opaqueIPRelation = { ...relation, key: 'b82c45e941b2097f',
  login_patterns: [{
    peer_user_id: 502, client_key: '1b499392ebdb2e11',
    client_user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    close_pairs: 4, distinct_days: 2, min_gap_seconds: 40, max_gap_seconds: 85,
    first_seen: end - 2 * 86400, last_seen: end - 100,
    samples: [{ account_at: end - 200, peer_at: end - 160, gap_seconds: 40 }],
  }], login_patterns_truncated: false,
}
const opaqueTokenRelation = { ...tokenRelation, key: '08f0c706aaad9e24' }
const opaqueNumericTokenRelation = { ...tokenRelation, key: '1234567890123456' }
const features = {
  calls: 0, previous_calls: 0, current_quota: 0, previous_quota: 0, burst_ratio: 0,
  baseline_available: false, successful_calls: 0, failed_calls: 0, peak_rpm: 0,
  max_token_minute_ips: 0, login_successes: 0, login_failures: 0, attempted_account_failures: 0,
  pending_logins: 0, new_browser_logins: 0, call_ips: [], login_ips: [],
}
const assessment = {
  id: 'multi-account-assessment-501', user_id: 501, username: 'multi-501',
  window_start: ruleStart, window_end: end, created_at: end, rule_version: 8, detection_revision: 9,
  features, findings: [], score: 0, level: 'low', proposed_action: 'review', disposition: 'review', categories: ['multi_account'],
  auto_eligible: false, whitelisted: false, dry_run: true,
  ai: { status: 'assessed', risk_level: 'medium', confidence: .88, reason: '多号关联需要复核。', recommendation: 'review',
    multi_account: { verdict: 'suspected', confidence: .88, evidence_ids: ['shared_token:9'], reason: '账号之间存在直接令牌关联，需人工核实同一人多号。' } },
  data_notes: [], history_complete: false,
  multi_account_window_start: start, multi_account_window_end: end,
  multi_account_evidence: [relation, tokenRelation, opaqueIPRelation, opaqueTokenRelation, opaqueNumericTokenRelation], multi_account_evidence_truncated: false,
}
const candidates = [
  assessment,
  { ...assessment, id: 'insufficient-503', user_id: 503, username: 'multi-503', score: 45, level: 'medium',
    findings: [{ id: 'repeated_login_failures', source: 'login', score: 45, description: '连续登录失败。' }],
    multi_account_evidence: [relation],
    ai_from_cache: true,
    ai: { ...assessment.ai, status: 'assessed', multi_account: { verdict: 'insufficient', confidence: .3, evidence_ids: [], reason: '仅有共享登录 IP，当前证据不足。' } } },
  { ...assessment, id: 'ordinary-rule-504', user_id: 504, username: 'rule-504', score: 65, level: 'high',
    findings: [{ id: 'token_fanout_with_burst', source: 'api_call', score: 65, description: '高频调用组合规则。' }],
    multi_account_evidence: [], ai: { status: 'skipped', reason: '等待规则复核。' } },
]

function member(id, ai_review) {
  return {
    user: { id, username: `matrix-${id}`, display_name: `关联账号 ${id}`, group: 'default', role: 1, status: 1 },
    browser_ids: [], login_ips: ['8.8.4.4'], call_ips: ['1.1.1.1'], token_ids: ['9'],
    login_events: 2, call_events: 3, first_seen: start + 100, last_seen: end - 100,
    details_truncated: false, ai_review,
  }
}
const matrixGroup = {
  id: 'reviewed-group', strength: 'high', level: 'review', reason: '直接关联',
  members: [
    member(501, { status: 'reviewed', verdict: 'suspected', assessed_at: end, reason: '直接令牌关联待核实。' }),
    member(502, { status: 'reviewed', verdict: 'insufficient', cached: true, assessed_at: end, reason: '共享 IP 不足以认定同一人。' }),
    member(503, { status: 'reviewed', verdict: 'not_suspected', assessed_at: end, reason: '当前证据未支持多号判断。' }),
    member(504, { status: 'pending', reason: '关系变化，等待重新复核。' }),
    member(505, { status: 'failed', reason: '上次 AI 请求未完成。' }),
    member(506, { status: 'excluded', reason: '账号在白名单中。' }),
    member(507, { status: 'disabled', reason: '未启用 AI。' }),
  ],
  evidence: [
    { ...tokenRelation, events: 6, users: 7, event_ids: ['call-1', 'call-2'] },
    { ...relation, events: 6, users: 7, event_ids: ['native-1', 'native-2'] },
  ],
  total_users: 7, total_events: 12, login_events: 6, call_events: 6,
  first_seen: start + 100, last_seen: end - 100, truncated: false, evidence_truncated: false,
  ai_review: { total: 7, reviewed: 3, pending: 1, failed: 1, excluded: 1, suspected: 1, insufficient: 1, not_suspected: 1, cached: 1 },
}
const weakGroup = {
  ...matrixGroup, id: 'weak-ip-group', strength: 'low',
  members: [member(401, { status: 'pending' }), member(402, { status: 'pending' })],
  evidence: [{ ...relation, users: 2, event_ids: ['native-3', 'native-4'] }],
  total_users: 2, total_events: 6, call_events: 0,
  ai_review: { total: 2, reviewed: 0, pending: 2, failed: 0, excluded: 0, suspected: 0, insufficient: 0, not_suspected: 0, cached: 0 },
}
const incompleteGroup = { ...weakGroup, id: 'incomplete-group', truncated: true, total_users: 5 }
const matrix = {
  as_of: end - 1, window_start: start, window_end: end, log_read_start: start, timezone: 'Asia/Shanghai',
  history_complete: false, groups: [matrixGroup, weakGroup, incompleteGroup], warnings: [],
  total_groups: 3, all_groups: 3, linked_users: 9, limit: 10, offset: 0, has_more: false, sync_state: 'completed',
  coverage: { login_events: 12, call_events: 6, native_login_events: 12, browser_events: 0, user_agent_events: 12,
    missing_ip_events: 0, invalid_ip_events: 0, non_public_ip_events: 0, unknown_user_events: 0 },
  login_audit: { state: 'available', complete: true, last_sync: end - 1, message: '原生来源可读' },
}

async function dataFrom(response) {
  const body = await response.json()
  assert.equal(response.status(), 200, `${new URL(response.url()).pathname}: ${body.error || response.status()}`)
  assert.equal(body.success, true)
  return body.data
}

async function login(page, context) {
  if (ownerStorage) {
    const response = await page.request.get(`${baseURL}/api/auth/session`)
    const session = await response.json().catch(() => null)
    if (response.status() !== 200 || !session?.data?.authenticated) {
      ownerStorage = undefined
      await context.clearCookies()
    }
  }
  await page.goto(baseURL)
  if (!ownerStorage) {
    await page.getByPlaceholder('输入站长账号').fill('root')
    await page.getByPlaceholder('输入登录密码').fill('123456')
    const response = page.waitForResponse(response => new URL(response.url()).pathname === '/api/auth/login' && response.request().method() === 'POST')
    await page.getByRole('button', { name: '登录工作区', exact: true }).click()
    await dataFrom(await response)
    ownerStorage = await context.storageState()
  }
  await page.getByRole('button', { name: '退出登录', exact: true }).waitFor()
}

async function closeVisibleDialog(page, dialog) {
  const close = dialog.getByRole('button', { name: '关闭', exact: true })
  const box = await close.boundingBox()
  const viewport = page.viewportSize()
  assert.ok(box && box.x >= 0 && box.y >= 0 && box.x + box.width <= viewport.width && box.y + box.height <= viewport.height, 'Close button must remain inside viewport')
  await close.click()
  await dialog.waitFor({ state: 'hidden' })
}

try {
  for (const width of widths) {
    const context = await browser.newContext({
      viewport: { width, height: width < 768 ? 620 : 900 }, deviceScaleFactor: width > 1280 ? .8 : 1,
      reducedMotion: 'reduce', ...(ownerStorage ? { storageState: ownerStorage } : {}),
    })
    const page = await context.newPage()
    const errors = []
    const mutations = []
    page.on('pageerror', error => errors.push(error.message))
    page.on('request', request => {
      if (request.method() !== 'GET' && /\/api\/risk\/(?:actions|users\/\d+\/review)(?:\/|$)/.test(new URL(request.url()).pathname)) {
        mutations.push(new URL(request.url()).pathname)
      }
    })
    await login(page, context)
    const original = await dataFrom(await page.request.get(`${baseURL}/api/risk/config`))
    const config = { ...original, version: 8, enabled: false, dry_run: true, auto_execute: false, window_seconds: 3600,
      ai: { ...original.ai, enabled: true, base_url: 'http://127.0.0.1:19999', model: 'multi-account-ui-fixture', api_key_configured: true } }
    delete config.multi_account_enabled
    delete config.multi_account_window_seconds
    const saves = []
    const scans = []
    const ipQueries = []
    const matrixQueries = []
    const jobs = []
    await page.route('**/api/risk/config', async route => {
      if (route.request().method() === 'PUT') {
        saves.push(route.request().postDataJSON())
        Object.assign(config, saves.at(-1), { version: config.version + 1 })
      }
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: config }) })
    })
    await page.route('**/api/risk/candidates?*', route => route.fulfill({ status: 200, contentType: 'application/json',
      body: JSON.stringify({ success: true, data: { items: candidates, total: candidates.length, has_more: false } }) }))
    await page.route('**/api/risk/assessments?*', route => route.fulfill({ status: 200, contentType: 'application/json',
      body: JSON.stringify({ success: true, data: { items: [], total: 0, has_more: false } }) }))
    await page.route('**/api/risk/assess', route => route.fulfill({ status: 200, contentType: 'application/json',
      body: JSON.stringify({ success: true, data: { ...assessment, ai: { ...assessment.ai, risk_level: 'low', recommendation: 'observe' } } }) }))
    await page.route('**/api/risk/jobs?*', route => route.fulfill({ status: 200, contentType: 'application/json',
      body: JSON.stringify({ success: true, data: { items: jobs, total: jobs.length, has_more: false } }) }))
    await page.route('**/api/risk/scan', async route => {
      const payload = route.request().postDataJSON()
      scans.push(payload)
      const job = {
        id: `multi-account-ui-job-${scans.length}`, state: 'complete', mode: payload.mode, phase: 'complete',
        config: { ...config, multi_account_enabled: true, multi_account_window_seconds: 604800 },
        user_ids: payload.user_ids.length ? payload.user_ids : [501, 502, 401, 402],
        cursor: 4, scanned: 4, assessed: 4, banned: 0, errors: [], created_at: end, updated_at: end, window_end: end,
        rules_checked: 4, rule_hits: 0, accounts_excluded: 0, ai_queued: 0, ai_running: 0, ai_completed: 3,
        ai_failed: 0, ai_cached: 1, ai_skipped: 0, ai_requests: 1, ai_accounts: 4,
        multi_account_accounts: 4, ai_multi_account_suspected: 1, ai_multi_account_insufficient: 3,
        elapsed_ms: 15, eta_seconds: null, input_tokens: null, output_tokens: null,
      }
      jobs.unshift(job)
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: job }) })
    })
    await page.route('**/api/risk/account-matrix?*', async route => {
      matrixQueries.push(Object.fromEntries(new URL(route.request().url()).searchParams))
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: matrix }) })
    })
    await page.route('**/api/ip/details/8.8.4.4?*', async route => {
      ipQueries.push(Object.fromEntries(new URL(route.request().url()).searchParams))
      await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ success: false, error: 'UI drilldown range inspected' }) })
    })

    await page.goto(`${baseURL}/risk?view=suspects`)
    const candidatesRegion = page.getByRole('region', { name: '风险用户列表', exact: true })
    const rows = width >= 768 ? candidatesRegion.locator('.rc-risk-users-desktop').getByRole('row')
      : candidatesRegion.locator('.rc-risk-users-mobile').getByRole('listitem')
    const suspicious = rows.filter({ hasText: 'multi-501' })
    await suspicious.getByText('AI 疑似一人多号', { exact: true }).waitFor()
    await suspicious.getByRole('button', { name: '封禁账号 501', exact: true }).waitFor()
    assert.equal(await suspicious.getByText('/ 100', { exact: false }).count(), 0, 'Risk users must be presented by findings rather than score grades')
    const insufficient = rows.filter({ hasText: 'multi-503' })
    await insufficient.getByText('多号证据不足', { exact: true }).waitFor()
    if (width >= 768) await insufficient.getByText('缓存复用', { exact: true }).waitFor()
    const ordinary = rows.filter({ hasText: 'rule-504' })
    await ordinary.getByText('暂无多号结论', { exact: true }).waitFor()
    assert.equal(await ordinary.getByText('AI 疑似一人多号', { exact: true }).count(), 0)
    await suspicious.getByRole('button', { name: '查看账号 501 的检测证据', exact: true }).click()
    const detail = page.getByRole('dialog', { name: '账号审核证据', exact: true })
    assert.equal(await detail.locator('.rc-manual-review').count(), 0, 'Risk evidence must not contain a manual approval stage')
    assert.equal(await detail.getByRole('button', { name: '保存复核', exact: true }).count(), 0)
    const multi = detail.getByRole('region', { name: '一人多号复核', exact: true })
    await multi.getByText('共享登录 IP', { exact: true }).first().waitFor()
    await multi.getByText('共享调用令牌', { exact: true }).first().waitFor()
    await multi.getByText(`关联出口 #${opaqueIPRelation.key}`, { exact: true }).waitFor()
    await multi.getByText(`关联令牌 #${opaqueTokenRelation.key}`, { exact: true }).waitFor()
    await multi.getByText(`关联令牌 #${opaqueNumericTokenRelation.key}`, { exact: true }).waitFor()
    const loginPattern = multi.getByRole('group', { name: '登录时间与客户端组合', exact: true })
    await loginPattern.getByText('同登录 IP、相同客户端描述、24 小时内切换账号', { exact: true }).waitFor()
    await loginPattern.getByText('4 次相近登录 · 覆盖 2 天', { exact: true }).waitFor()
    await loginPattern.getByText('最短间隔 40 秒', { exact: true }).waitFor()
    await loginPattern.getByText('Chrome 131', { exact: true }).waitFor()
    assert.match(await loginPattern.innerText(), /相隔 40 秒/)
    await loginPattern.scrollIntoViewIfNeeded()
    await page.screenshot({ path: path.join(output, `${width}-login-combination.jpg`), type: 'jpeg', quality: 75 })
    assert.equal(await multi.getByRole('button', { name: new RegExp(`${opaqueIPRelation.key}|${opaqueTokenRelation.key}|${opaqueNumericTokenRelation.key}`) }).count(), 0,
      'Opaque evidence keys must never be sent to IP/token drilldown endpoints')
    assert.match(await multi.innerText(), /7 天/)
    const ipResponse = page.waitForResponse(response => new URL(response.url()).pathname === '/api/ip/details/8.8.4.4')
    await multi.getByRole('button', { name: '8.8.4.4', exact: true }).click()
    const ipDialog = page.getByRole('dialog', { name: 'IP 分析详情', exact: true })
    await ipResponse
    assert.equal(Number(ipQueries.at(-1)?.start), start, 'IP drilldown must preserve 7-day relationship start')
    assert.equal(Number(ipQueries.at(-1)?.end), end, 'IP drilldown must not fall back to the 1-hour rule window')
    assert.equal(ipQueries.at(-1)?.source, 'login')
    await closeVisibleDialog(page, ipDialog)
    await detail.locator('.admin-dialog-body').evaluate(element => { element.scrollTop = element.scrollHeight })
    await closeVisibleDialog(page, detail)
    await page.goto(`${baseURL}/risk?view=ai`)
    await page.getByRole('button', { name: '查看风险用户', exact: true }).waitFor()
    assert.equal(await page.getByRole('region', { name: '风险用户列表', exact: true }).count(), 0,
      'AI settings and risk-user actions must remain separate views')
    await page.getByPlaceholder('输入账号 ID', { exact: true }).fill('501')
    await page.getByRole('button', { name: '发起 AI 审核', exact: true }).click()
    const resultCard = page.getByText('AI 评估结果', { exact: true }).locator('xpath=../../..')
    const conclusion = resultCard.getByText('AI 多号复核结论', { exact: true }).locator('..')
    await conclusion.getByText('疑似一人多号', { exact: true }).waitFor()
    assert.equal(await conclusion.getByText('低风险', { exact: true }).count(), 0,
      'A generic low rule result must not override the multi-account suspicion')
    await resultCard.getByText('风险提示', { exact: true }).first().waitFor()
    await resultCard.getByRole('button', { name: '关闭', exact: true }).click()

    await page.getByRole('button', { name: /规则与 AI 配置/ }).click()
    assert.equal(await page.getByRole('checkbox', { name: /自动复核多号关联/ }).isChecked(), true)
    const lookback = page.getByRole('combobox', { name: '多号关联回溯', exact: true })
    assert.match(await lookback.innerText(), /7 天/)
    await page.getByRole('spinbutton', { name: 'AI 并发数', exact: true }).fill('4')
    await page.getByRole('button', { name: '保存配置', exact: true }).click()
    await page.getByText(/规则配置已保存，当前版本/).waitFor()
    assert.equal(saves[0].multi_account_enabled, true)
    assert.equal(saves[0].multi_account_window_seconds, 604800)
    assert.equal(saves[0].auto_execute, false, 'Saving AI settings must never enable automatic bans')
    assert.equal(saves[0].dry_run, true, 'Detection-only policy must be explicit in saved settings')
    assert.equal(await page.getByRole('checkbox', { name: /允许规则自动封禁|试运行模式/ }).count(), 0,
      'AI settings must not expose automatic account changes')
    await page.getByRole('button', { name: '增量巡检', exact: true }).click()
    const scanDialog = page.getByRole('dialog', { name: '执行扫描', exact: true })
    assert.match(await scanDialog.innerText(), /矩阵成员/)
    assert.match(await scanDialog.innerText(), /规则窗口\s*1 小时/)
    assert.match(await scanDialog.innerText(), /多号关联回溯\s*7 天/)
    assert.equal(await scanDialog.getByRole('checkbox', { name: /试运行模式/ }).count(), 0)
    assert.match(await scanDialog.innerText(), /风险用户与通知/)
    await scanDialog.getByRole('button', { name: '开始扫描', exact: true }).click()
    assert.deepEqual(scans[0], { mode: 'incremental', user_ids: [], dry_run: true })
    const tracked = page.getByRole('region', { name: '扫描任务进度', exact: true })
    await tracked.getByText('多号关联入选账号', { exact: true }).waitFor()
    assert.equal(await tracked.getByText('AI 疑似一人多号', { exact: true }).locator('..').locator('dd').innerText(), '1')
    assert.equal(await tracked.getByText('多号证据不足', { exact: true }).locator('..').locator('dd').innerText(), '3')
    await tracked.scrollIntoViewIfNeeded()
    await page.screenshot({ path: path.join(output, `${width}-multi-account-progress.jpg`), type: 'jpeg', quality: 78 })

    await page.goto(`${baseURL}/risk?view=matrix`)
    const matrixRegion = page.getByRole('region', { name: '账号矩阵', exact: true })
    const groupDetail = matrixRegion.getByRole('region', { name: '当前关联组详情', exact: true })
    const activeMembers = width >= 768 ? groupDetail.locator('.am-members-desktop') : groupDetail.locator('.am-members-mobile')
    await activeMembers.getByText('AI 疑似一人多号', { exact: true }).waitFor()
    for (const label of ['多号证据不足', '本次未支持多号判断', '待 AI 多号复核', 'AI 复核失败', '保护策略已排除', '自动多号复核未启用', '缓存复用']) {
      await activeMembers.getByText(label, { exact: true }).waitFor()
    }
    await groupDetail.locator('.am-detail-heading').scrollIntoViewIfNeeded()
    await page.screenshot({ path: path.join(output, `${width}-matrix-review.jpg`), type: 'jpeg', quality: 78 })
    await matrixRegion.getByRole('button', { name: /2 个账号.*出口线索/ }).click()
    await groupDetail.getByText('AI 已复核 0/2', { exact: true }).waitFor()
    assert.equal(await groupDetail.getByText('待 AI 多号复核', { exact: true }).count(), 4,
      'Desktop and mobile render each pending member without claiming reviewed')
    assert.match(await groupDetail.innerText(), /不能据此认定同一设备、同一人或违规/)
    await matrixRegion.getByRole('textbox', { name: '账号、IP、令牌或分组', exact: true }).fill('8.8.4.4')
    const matrixResponse = page.waitForResponse(response => new URL(response.url()).pathname === '/api/risk/account-matrix')
    await matrixRegion.getByRole('button', { name: '查询', exact: true }).click()
    await matrixResponse
    assert.equal(Number(matrixQueries.at(-1)?.start), start)
    assert.equal(Number(matrixQueries.at(-1)?.end), end)
    await matrixRegion.getByRole('button', { name: /5 个账号.*出口线索/ }).click()
    assert.equal(await groupDetail.getByRole('button', { name: '复核当前组', exact: true }).isDisabled(), true,
      'An incomplete group must never submit a partial-member scan')
    await matrixRegion.getByRole('button', { name: /2 个账号.*出口线索/ }).click()
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `Page overflow at ${width}`)
    assert.ok(await matrixRegion.evaluate(element => element.scrollWidth <= element.clientWidth + 1), `Matrix overflow at ${width}`)
    await groupDetail.locator('.am-detail-heading').scrollIntoViewIfNeeded()
    await page.screenshot({ path: path.join(output, `${width}-matrix-pending.jpg`), type: 'jpeg', quality: 78 })
    await groupDetail.getByRole('button', { name: '复核当前组', exact: true }).click()
    await scanDialog.waitFor()
    assert.match(await scanDialog.innerText(), /矩阵固定窗口\s*7 天（固定）/)
    await scanDialog.getByRole('button', { name: '开始扫描', exact: true }).click()
    assert.deepEqual(scans[1], { mode: 'matrix', user_ids: [401, 402], dry_run: true, window_start: start, window_end: end, group_id: 'weak-ip-group' })
    assert.deepEqual(mutations, [], 'AI detection must not submit bans or manual approvals')
    assert.deepEqual(errors, [])
    console.log(`Multi-account UI ${width}px passed: separate AI/rule results, 7-day evidence drilldown, defaults, automatic scope, matrix review states, fixed-window guards, clickable mobile close.`)
    await context.close()
  }
} finally {
  await browser.close()
}
