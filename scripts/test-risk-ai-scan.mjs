import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir, readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import path from 'node:path'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.PLAYWRIGHT_MODULE_PATH || 'playwright')
const baseURL = process.env.SITEADMIN_TEST_URL || 'http://127.0.0.1:5173'
const widths = process.env.SITEADMIN_TEST_WIDTHS ? process.env.SITEADMIN_TEST_WIDTHS.split(',').map(Number) : [1440, 390, 320]
assert.ok(widths.length && widths.every(width => [1440, 390, 320].includes(width)))
const output = path.resolve('.runtime/risk-ai-scan')
await mkdir(output, { recursive: true })
const ownerStoragePath = process.env.SITEADMIN_TEST_STORAGE_STATE || path.join(output, 'owner-storage.json')
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.CHROMIUM_EXECUTABLE || process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ||
    (process.platform === 'win32' ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : undefined),
})
let ownerStorage
try { ownerStorage = JSON.parse(await readFile(ownerStoragePath, 'utf8')) } catch (cause) {
  if (cause.code !== 'ENOENT') throw cause
}

async function dataFrom(response) {
  const body = await response.json()
  assert.ok([200, 202].includes(response.status()), `${new URL(response.url()).pathname} failed (${response.status()}): ${body.error || 'No error detail'}`)
  assert.equal(body.success, true)
  return body.data
}

async function loginOnce(page, context) {
  if (ownerStorage) {
    const response = await page.request.get(`${baseURL}/api/auth/session`)
    const session = await response.json().catch(() => null)
    if (response.status() !== 200 || session?.data?.authenticated !== true) {
      ownerStorage = undefined
      await context.clearCookies()
    }
  }
  await page.goto(baseURL)
  if (!ownerStorage) {
    await page.getByPlaceholder('输入站长账号').fill('root')
    await page.getByPlaceholder('输入登录密码').fill('123456')
    const loggedIn = page.waitForResponse(response => new URL(response.url()).pathname === '/api/auth/login' && response.request().method() === 'POST')
    await page.getByRole('button', { name: '登录工作区', exact: true }).click()
    await dataFrom(await loggedIn)
    ownerStorage = await context.storageState({ path: ownerStoragePath })
  }
  await page.getByRole('button', { name: '退出登录', exact: true }).waitFor()
}

async function choose(page, locator, label) {
  await locator.click()
  await page.getByRole('option', { name: label, exact: true }).click()
}

async function screenshot(page, name) {
  await page.screenshot({ path: path.join(output, `${page.viewportSize().width}-${name}.png`), fullPage: false })
}

async function controlsFit(region, label) {
  const clipped = await region.locator('button, input, textarea, [role="combobox"]').evaluateAll(elements => elements
    .filter(element => element.getBoundingClientRect().width > 0)
    .filter(element => element.scrollWidth > element.clientWidth + 1)
    .map(element => element.getAttribute('aria-label') || element.textContent?.trim()))
  assert.deepEqual(clipped, [], `${label} has clipped control text`)
}

async function verifyRuleEntrance(page) {
  const originalConfig = await dataFrom(await page.request.get(`${baseURL}/api/risk/config`))
  const config = {
    ...originalConfig, enabled: false, dry_run: false, auto_execute: true,
    ai: { ...originalConfig.ai, enabled: true, base_url: 'http://127.0.0.1:19999', model: 'local-ui-fixture', api_key: '', api_key_configured: true },
  }
  const scans = []
  const cancellations = []
  const retries = []
  const saves = []
  const jobs = []
  const accountMutations = []
  page.on('request', request => {
    if (request.method() !== 'GET' && /\/api\/risk\/(?:actions|users\/\d+\/review)(?:\/|$)/.test(new URL(request.url()).pathname)) {
      accountMutations.push(new URL(request.url()).pathname)
    }
  })
  for (const key of ['concurrency', 'requests_per_minute', 'cache_ttl_seconds', 'batch_size', 'max_input_bytes', 'max_output_tokens', 'retry_limit']) delete config.ai[key]
  await page.route('**/api/risk/config', async route => {
    if (route.request().method() === 'PUT') {
      const payload = route.request().postDataJSON()
      saves.push(payload)
      Object.assign(config, payload, { version: config.version + 1 })
    }
    await route.fulfill({
      status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: config }),
    })
  })
  await page.route('**/api/risk/scan', async route => {
    const request = route.request()
    scans.push(request.postDataJSON())
    const selectedIDs = scans.at(-1).user_ids.length ? scans.at(-1).user_ids
      : scans.at(-1).mode === 'rules' ? [102, 103] : [102, 103, 104, 105, 106, 107, 108, 109, 110, 111]
    const job = {
      id: `ui-job-${scans.length}`, state: scans.at(-1).mode === 'rules' ? 'complete' : 'running',
      mode: scans.at(-1).mode, phase: scans.at(-1).mode === 'rules' ? 'complete' : 'ai',
      config, user_ids: selectedIDs, cursor: selectedIDs.length, scanned: selectedIDs.length, assessed: selectedIDs.length, banned: 0,
      rules_checked: selectedIDs.length, rule_hits: 1, accounts_excluded: 0, ai_queued: 0, ai_running: 0, ai_completed: 0,
      ai_failed: 0, ai_cached: 0, ai_skipped: 2, ai_requests: 0, ai_accounts: 0,
      elapsed_ms: 12, eta_seconds: null, input_tokens: null, output_tokens: null,
      errors: [], created_at: 1796000000, updated_at: 1796000000, window_end: 1796000000,
    }
    jobs.unshift(job)
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: job }) })
  })
  await page.route('**/api/risk/jobs?*', route => route.fulfill({
    status: 200, contentType: 'application/json',
    body: JSON.stringify({ success: true, data: { items: jobs, total: jobs.length, has_more: false } }),
  }))
  await page.route('**/api/risk/jobs/*/cancel', async route => {
    cancellations.push(route.request().url())
    if (cancellations.length === 1) return route.fulfill({
      status: 503, contentType: 'application/json', body: JSON.stringify({ success: false, error: '取消请求未确认，后台可能仍在运行。' }),
    })
    const job = jobs[0]
    if (['complete', 'failed', 'cancelled', 'stale'].includes(job.state)) return route.fulfill({
      status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: job }),
    })
    const cancelling = { ...job, state: 'cancelling' }
    job.state = 'cancelled'; job.phase = 'cancelled'
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: cancelling }) })
  })
  await page.route('**/api/risk/jobs/*/retry', async route => {
    retries.push(route.request().url())
    if (retries.length === 1) return route.fulfill({
      status: 503, contentType: 'application/json', body: JSON.stringify({ success: false, error: '失败项重试未确认。' }),
    })
    Object.assign(jobs[0], { state: 'running', ai_failed: 0, ai_queued: 2, errors: [] })
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: jobs[0] }) })
  })
  await page.goto(`${baseURL}/risk?view=ai`)
  await page.getByRole('button', { name: '增量巡检', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: '执行扫描', exact: true })
  await choose(page, dialog.getByRole('combobox', { name: '扫描模式', exact: true }), '全范围规则检查')
  assert.equal(await dialog.getByRole('checkbox', { name: /试运行模式/ }).count(), 0,
    'Detection must not expose an account-changing mode')
  assert.match(await dialog.innerText(), /风险用户与通知/)
  await dialog.getByRole('button', { name: '开始扫描', exact: true }).click()
  await page.getByText('扫描任务已创建，正在等待后台执行。', { exact: true }).waitFor()
  assert.deepEqual(scans, [{ mode: 'rules', user_ids: [], dry_run: true }])
  const tracked = page.getByRole('region', { name: '扫描任务进度', exact: true })
  await tracked.getByText('未进入 AI 复核', { exact: true }).waitFor()
  assert.equal(await tracked.getByText('2', { exact: true }).count() > 0, true)
  assert.ok(!(await tracked.innerText()).includes('AI 已认证安全'))
  await tracked.scrollIntoViewIfNeeded()
  await screenshot(page, 'rules-progress')
  console.log('Rules entrance passed: full active scope, no AI or actions, skipped accounts not certified safe.')

  await page.getByRole('button', { name: '增量巡检', exact: true }).click()
  await dialog.getByRole('button', { name: '开始扫描', exact: true }).click()
  await tracked.getByRole('button', { name: '暂停页面跟踪，后台继续运行', exact: true }).click()
  assert.deepEqual(scans[1], { mode: 'incremental', user_ids: [], dry_run: true },
    'Default incremental patrol must check the full active range, not just the current candidate list')
  assert.equal(cancellations.length, 0, 'Pausing page polling must not claim to cancel backend work')
  await tracked.getByRole('button', { name: '继续页面跟踪', exact: true }).click()
  await tracked.getByRole('button', { name: '取消后台任务', exact: true }).click()
  await page.getByText('取消请求未确认，后台可能仍在运行。', { exact: true }).waitFor()
  await tracked.getByText('扫描中', { exact: true }).waitFor()
  await tracked.getByRole('button', { name: '取消后台任务', exact: true }).click()
  await tracked.getByText('已取消', { exact: true }).first().waitFor()
  assert.equal(cancellations.length, 2)
  assert.ok(cancellations.every(url => new URL(url).pathname === '/api/risk/jobs/ui-job-2/cancel'))
  console.log('Cancellation passed: independent page tracking, failed cancel stays running, real cancel endpoint persists terminal state.')

  Object.assign(jobs[0], { state: 'failed', phase: 'ai', ai_failed: 2, ai_completed: 3, ai_cached: 1, ai_requests: 7, ai_accounts: 6 })
  await page.goto(`${baseURL}/risk?view=ai&review=jobs`)
  const failed = page.getByRole('row').filter({ hasText: 'ui-job-2' })
  await failed.getByRole('button', { name: '仅重试失败项', exact: true }).click()
  await page.getByText('失败项重试未确认。', { exact: true }).waitFor()
  await failed.getByRole('button', { name: '仅重试失败项', exact: true }).click()
  await tracked.getByText('AI 完成项', { exact: true }).waitFor()
  assert.equal(await tracked.getByText('AI 完成项', { exact: true }).locator('..').locator('dd').innerText(), '3')
  assert.equal(await tracked.getByText('证据未变复用项', { exact: true }).locator('..').locator('dd').innerText(), '1')
  assert.equal(await tracked.getByText('实际请求次数', { exact: true }).locator('..').locator('dd').innerText(), '7')
  assert.equal(await tracked.getByText('AI 已覆盖账号', { exact: true }).locator('..').locator('dd').innerText(), '6')
  assert.equal(await tracked.getByText('预计剩余', { exact: false }).innerText(), '预计剩余 未知')
  assert.equal(await tracked.getByText('费用', { exact: false }).innerText(), '费用 未知')
  assert.equal(scans.length, 2, 'Failed-item retry must not submit the complete scope as a new scan')
  assert.equal(retries.length, 2)
  await tracked.scrollIntoViewIfNeeded()
  await controlsFit(tracked, 'Scan progress')
  await screenshot(page, 'ai-progress')
  console.log('Failed-item retry passed: failed endpoint only, successful/cached work retained, independent request/account counters and unknown usage/pricing.')

  Object.assign(jobs[0], { state: 'failed', ai_failed: 0, errors: ['user 110: assessment unavailable'] })
  await page.goto(`${baseURL}/risk?view=ai&review=jobs`)
  await failed.getByRole('button', { name: '仅重试失败项', exact: true }).click()
  assert.equal(retries.length, 3, 'Rule-read failures must also use the failed-only retry endpoint')

  await page.getByRole('button', { name: /规则与 AI 配置/ }).click()
  const defaults = [
    ['AI 并发数', '3'], ['每分钟请求上限', '60'], ['缓存有效期（秒）', '3600'],
    ['每请求最多审核项', '5'], ['输入预算（字节）', '24000'], ['输出 Token 上限', '2000'], ['失败重试上限', '1'],
  ]
  for (const [label, expected] of defaults) assert.equal(await page.getByRole('spinbutton', { name: label, exact: true }).inputValue(), expected)
  await page.getByRole('spinbutton', { name: 'AI 并发数', exact: true }).fill('4')
  await page.getByRole('spinbutton', { name: '失败重试上限', exact: true }).fill('0')
  await page.getByRole('button', { name: '保存配置', exact: true }).click()
  await page.getByText(/规则配置已保存，当前版本/).waitFor()
  assert.equal(saves.length, 1)
  assert.equal(saves[0].ai.concurrency, 4)
  assert.equal(saves[0].ai.requests_per_minute, 60)
  assert.equal(saves[0].ai.cache_ttl_seconds, 3600)
  assert.equal(saves[0].ai.batch_size, 5)
  assert.equal(saves[0].ai.max_input_bytes, 24000)
  assert.equal(saves[0].ai.max_output_tokens, 2000)
  assert.equal(saves[0].ai.retry_limit, 0)
  assert.equal(saves[0].api_key, undefined)
  assert.equal(saves[0].auto_execute, false, 'Saving legacy auto_execute=true must force notification-only operation')
  assert.equal(saves[0].dry_run, true, 'Saving legacy dry_run=false must force notification-only operation')
  assert.equal(await page.getByRole('checkbox', { name: /允许规则自动封禁|试运行模式/ }).count(), 0,
    'AI settings must remove automatic bans and the old dry-run toggle')
  await page.getByRole('heading', { name: 'AI 执行限制', exact: true }).scrollIntoViewIfNeeded()
  await screenshot(page, 'execution-limits')
  console.log('Execution config passed: omitted fields load documented defaults, all limits stay inside ai, explicit zero retry is preserved.')

  await page.getByRole('button', { name: '指定账号深度复核', exact: true }).click()
  await dialog.getByRole('textbox', { name: '账号 ID', exact: true }).fill('103,102,103')
  await dialog.getByRole('button', { name: '开始扫描', exact: true }).click()
  await tracked.getByText('指定账号深度复核', { exact: true }).waitFor()
  assert.deepEqual(scans[2], { mode: 'deep', user_ids: [103, 102], dry_run: true })

  const observed = await dataFrom(await page.request.get(`${baseURL}/api/risk/account-matrix?period=7d&limit=10&offset=0`))
  const group = observed.groups.find(item => !item.truncated && item.members.length === item.total_users)
  assert.ok(group, 'The demo must have a complete directly observed group')
  const fixed = { ...observed, groups: [group], total_groups: 1, all_groups: 1, has_more: false }
  let truncateGroup = false
  await page.route('**/api/risk/account-matrix?*', route => route.fulfill({
    status: 200, contentType: 'application/json', body: JSON.stringify({
      success: true, data: truncateGroup ? { ...fixed, groups: [{ ...group, truncated: true }] } : fixed,
    }),
  }))
  await page.goto(`${baseURL}/risk?view=matrix`)
  const matrix = page.getByRole('region', { name: '账号矩阵', exact: true })
  await matrix.getByRole('button', { name: '复核当前组', exact: true }).click()
  await dialog.getByRole('combobox', { name: '扫描模式', exact: true }).waitFor()
  assert.equal(await dialog.getByRole('combobox', { name: '扫描模式', exact: true }).isDisabled(), true)
  await controlsFit(dialog, 'Matrix review dialog')
  await screenshot(page, 'matrix-review-dialog')
  await dialog.getByRole('button', { name: '开始扫描', exact: true }).click()
  await tracked.getByText('矩阵选组复核', { exact: true }).waitFor()
  assert.deepEqual(scans[3], {
    mode: 'matrix', user_ids: group.members.map(member => member.user.id), dry_run: true,
    window_start: fixed.window_start, window_end: fixed.window_end, group_id: group.id,
  })
  truncateGroup = true
  await page.goto(`${baseURL}/risk?view=matrix`)
  const groupReview = matrix.getByRole('button', { name: '复核当前组', exact: true })
  await groupReview.waitFor()
  assert.equal(await groupReview.isDisabled(), true, 'A truncated group must not silently submit only visible members')
  assert.equal(scans.length, 4)
  await groupReview.scrollIntoViewIfNeeded()
  await screenshot(page, 'matrix-truncated')
  console.log('Scope passed: explicit deep accounts, matrix exact members/fixed window, no IP-component expansion, truncated groups blocked.')

  await page.goto(`${baseURL}/risk?view=ai`)
  await page.getByRole('button', { name: '增量巡检', exact: true }).click()
  await dialog.getByRole('button', { name: '开始扫描', exact: true }).click()
  await tracked.getByText('扫描中', { exact: true }).waitFor()
  Object.assign(jobs[0], { state: 'complete', phase: 'complete' })
  await tracked.getByRole('button', { name: '取消后台任务', exact: true }).click()
  await page.getByText('任务已结束，无需继续取消。', { exact: true }).waitFor()
  await tracked.getByText('已完成', { exact: true }).first().waitFor()
  assert.ok(scans.every(scan => scan.dry_run === true), 'Every scan mode must remain detection-only')
  assert.deepEqual(accountMutations, [], 'Rules and AI must not submit bans or manual review records')
  console.log('Cancellation race passed: an already finished backend job is not reported as newly cancelled.')
}

async function waitForJob(page, id, accept, timeout = 120000) {
  const deadline = Date.now() + timeout
  let latest
  while (Date.now() < deadline) {
    const history = await dataFrom(await page.request.get(`${baseURL}/api/risk/jobs?limit=1000&offset=0`))
    latest = history.items.find(job => job.id === id)
    if (latest && accept(latest)) return latest
    await new Promise(resolve => setTimeout(resolve, 150))
  }
  assert.fail(`Job ${id} did not reach the expected state: ${latest?.state}/${latest?.phase}`)
}

async function verifyRealScan(page) {
  const status = await dataFrom(await page.request.get(`${baseURL}/api/risk/notifications/status`))
  assert.equal(status.mode, 'demo', 'Real scan verification is restricted to the local demo')
  assert.equal(status.external_delivery, false)
  const original = await dataFrom(await page.request.get(`${baseURL}/api/risk/config`))
  assert.equal(original.ai.enabled, false, 'Do not replace an active AI provider')
  assert.equal(original.ai.api_key_configured, false, 'Do not replace a saved AI credential')
  assert.ok(Object.hasOwn(original.ai, 'concurrency'), 'Restart the backend with the new scan implementation before real verification')
  const session = await dataFrom(await page.request.get(`${baseURL}/api/auth/session`))
  const headers = { 'X-CSRF-Token': session.csrf_token }
  const writableConfig = value => {
    const { api_key_configured, ...ai } = value.ai
    return { ...value, ai }
  }
  const requests = []
  const pending = new Set()
  let hold = false
  let fail = false
  let aborted = 0
  const provider = createServer(async (request, response) => {
    try {
      assert.equal(request.url, '/v1/chat/completions')
      assert.equal(request.method, 'POST')
      assert.equal(request.headers.authorization, 'Bearer local-ai-scan-only')
      let raw = ''
      for await (const chunk of request) raw += chunk
      const body = JSON.parse(raw)
      const input = JSON.parse(body.messages[1].content)
      assert.ok(!/"(?:username|email|api_key|token_secret|ip)"\s*:/.test(body.messages[1].content),
        'Provider input must not contain private identity fields')
      requests.push({ input, max_tokens: body.max_tokens })
      response.on('close', () => {
        pending.delete(response)
        if (!response.writableEnded) aborted++
      })
      if (hold) { pending.add(response); return }
      if (fail) {
        response.writeHead(503, { 'Content-Type': 'application/json' })
        response.end(JSON.stringify({ error: { message: 'local temporary failure' } }))
        return
      }
      const result = account => {
        const relations = account.multi_account_evidence || []
        const evidenceIDs = [...new Set(relations.map(evidence => evidence.evidence_id))]
        assert.ok(evidenceIDs.every(id => typeof id === 'string' && id.length > 0),
          'Multi-account evidence must carry opaque provider reference IDs')
        return {
          risk_level: 'medium', confidence: .8, evidence_ids: (account.findings || []).map(finding => finding.id),
          reason: 'Structured local review', recommendation: 'review',
          ...(relations.length ? { multi_account: {
            verdict: 'insufficient', confidence: .3, evidence_ids: evidenceIDs,
            reason: 'Observed account relationships require further evidence before attributing them to one person.',
          } } : {}),
        }
      }
      const content = input.items ? {
        items: input.items.map(item => ({
          item_ref: item.item_ref,
          results: item.accounts.map(account => ({ account_ref: account.account_ref, ...result(account) })),
        })),
      } : result(input)
      response.writeHead(200, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(content) } }] }))
    } catch (cause) {
      requests.push({ error: cause.message })
      response.writeHead(500, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: { message: 'Local fixture rejected provider request' } }))
    }
  })
  const bindAddress = process.env.SITEADMIN_TEST_AI_BIND_ADDRESS || '127.0.0.1'
  const providerHost = process.env.SITEADMIN_TEST_AI_HOST || '127.0.0.1'
  await new Promise(resolve => provider.listen(0, bindAddress, resolve))
  const port = provider.address().port
  let config = {
    ...original, enabled: false, auto_execute: false, dry_run: true,
    multi_account_enabled: true, multi_account_window_seconds: 604800,
    ai: {
      ...original.ai, enabled: true, base_url: `http://${providerHost}:${port}`, api_key: 'local-ai-scan-only',
      model: `local-ui-${page.viewportSize().width}`, timeout_seconds: 10, concurrency: 3,
      requests_per_minute: 600, cache_ttl_seconds: 3600, batch_size: 5,
      max_input_bytes: 24000, max_output_tokens: 2000, retry_limit: 0,
    },
  }
  const save = async next => {
    const saved = await dataFrom(await page.request.put(`${baseURL}/api/risk/config`, { headers, data: writableConfig(next) }))
    config = { ...saved, ai: { ...saved.ai, api_key: '' } }
    return saved
  }
  const terminal = job => ['complete', 'failed', 'cancelled', 'stale'].includes(job.state)
  const start = async (entrance, ids) => {
    await page.getByRole('button', { name: entrance, exact: true }).click()
    const dialog = page.getByRole('dialog', { name: '执行扫描', exact: true })
    if (ids) await dialog.getByRole('textbox', { name: '账号 ID', exact: true }).fill(ids.join(','))
    const posted = page.waitForResponse(response => new URL(response.url()).pathname === '/api/risk/scan' && response.request().method() === 'POST')
    await dialog.getByRole('button', { name: '开始扫描', exact: true }).click()
    const response = await posted
    assert.ok(response.request().headers()['x-csrf-token'])
    return { job: await dataFrom(response), payload: response.request().postDataJSON() }
  }
  try {
    await save(config)
    await page.goto(`${baseURL}/risk?view=ai&review=jobs`)
    const tracked = page.getByRole('region', { name: '扫描任务进度', exact: true })
    const rules = await start('全范围规则检查')
    const checked = await waitForJob(page, rules.job.id, terminal)
    assert.equal(checked.state, 'complete', JSON.stringify(checked.errors))
    assert.equal(checked.mode, 'rules')
    assert.equal(checked.rules_checked, checked.user_ids.length)
    assert.equal(checked.ai_requests, 0)
    assert.equal(checked.banned, 0)
    assert.equal(requests.length, 0)
    await tracked.getByText('已完成', { exact: true }).first().waitFor()
    assert.equal(await tracked.getByText('来源账号不可用', { exact: true }).locator('..').locator('dd').innerText(), String(checked.accounts_excluded))
    await tracked.scrollIntoViewIfNeeded()
    await screenshot(page, 'real-rules-progress')
    console.log(`Real rules: selected=${checked.user_ids.length}, checked=${checked.rules_checked}, excluded=${checked.accounts_excluded}, AI requests=0.`)

    const patrolStart = requests.length
    const patrol = await start('增量巡检')
    assert.deepEqual(patrol.payload, { mode: 'incremental', user_ids: [], dry_run: true })
    const patrolled = await waitForJob(page, patrol.job.id, terminal)
    assert.equal(patrolled.state, 'complete', JSON.stringify(patrolled.errors))
    assert.equal(patrolled.rules_checked, patrolled.user_ids.length)
    assert.equal(patrolled.ai_requests, requests.length - patrolStart)
    assert.equal(patrolled.banned, 0)
    const patrolAccounts = requests.slice(patrolStart).flatMap(request => request.input.items
      ? request.input.items.flatMap(item => item.accounts) : [request.input])
    assert.ok(patrolAccounts.length > 0, 'The demo patrol must reach the local AI provider')
    assert.ok(patrolAccounts.every(account => account.findings?.length || account.multi_account_evidence?.length),
      'Incremental patrol must send only accounts with rule findings or multi-account evidence')
    assert.ok(patrolAccounts.some(account => account.multi_account_evidence?.length),
      'Matrix relationships must automatically reach AI even without high rule scores')
    assert.ok(patrolled.multi_account_accounts > 0, 'The patrol must include matrix members in its real account scope')
    assert.ok(patrolled.ai_multi_account_insufficient > 0, 'Structured insufficient verdicts must persist in real scan results')
    console.log(`Real incremental: checked=${patrolled.rules_checked}, hits=${patrolled.rule_hits}, related accounts=${patrolled.multi_account_accounts}, insufficient verdicts=${patrolled.ai_multi_account_insufficient}, skipped=${patrolled.ai_skipped}, completed items=${patrolled.ai_completed}, cached items=${patrolled.ai_cached}, actual requests=${patrolled.ai_requests}, covered accounts=${patrolled.ai_accounts}.`)

    const deep = await start('指定账号深度复核', [102, 103])
    const reviewed = await waitForJob(page, deep.job.id, terminal)
    assert.equal(reviewed.state, 'complete', JSON.stringify(reviewed.errors))
    assert.deepEqual(reviewed.user_ids, [102, 103])
    assert.equal(reviewed.rules_checked, 2)
    assert.equal(reviewed.banned, 0)

    const matrixRead = page.waitForResponse(response => new URL(response.url()).pathname === '/api/risk/account-matrix' && response.request().method() === 'GET')
    await page.goto(`${baseURL}/risk?view=matrix`)
    const matrixData = await dataFrom(await matrixRead)
    const index = matrixData.groups.findIndex(group => !group.truncated && group.members.length === group.total_users)
    assert.ok(index >= 0)
    const selected = matrixData.groups[index]
    const matrix = page.getByRole('region', { name: '账号矩阵', exact: true })
    await matrix.getByRole('navigation', { name: '账号关联组', exact: true }).getByRole('button').nth(index).click()
    const grouped = await start('复核当前组')
    assert.deepEqual([...grouped.payload.user_ids].sort((a, b) => a - b), selected.members.map(member => member.user.id).sort((a, b) => a - b))
    assert.equal(grouped.payload.window_start, matrixData.window_start)
    assert.equal(grouped.payload.window_end, matrixData.window_end)
    const matrixJob = await waitForJob(page, grouped.job.id, terminal)
    assert.equal(matrixJob.state, 'complete', JSON.stringify(matrixJob.errors))
    assert.equal(matrixJob.window_start, matrixData.window_start)
    assert.equal(matrixJob.window_end, matrixData.window_end)
    assert.equal(matrixJob.banned, 0)
    console.log(`Real matrix: selected=${matrixJob.user_ids.length}, actual requests=${matrixJob.ai_requests}, covered accounts=${matrixJob.ai_accounts}.`)
    const requestCount = requests.length
    const cachedStart = await dataFrom(await page.request.post(`${baseURL}/api/risk/scan`, { headers, data: grouped.payload }))
    const cached = await waitForJob(page, cachedStart.id, terminal)
    assert.equal(cached.state, 'complete', JSON.stringify(cached.errors))
    assert.equal(cached.ai_requests, 0, 'Identical matrix evidence must not cause repeat provider requests')
    assert.equal(requests.length, requestCount)
    assert.ok(cached.ai_cached > 0, 'The second real job must reuse usable AI review items')
    console.log(`Real identical-window reuse: cached items=${cached.ai_cached}, actual requests=0.`)

    await save({ ...config, ai: { ...config.ai, model: `${config.ai.model}-cancel` } })
    hold = true
    await page.goto(`${baseURL}/risk?view=ai&review=jobs`)
    const cancel = await start('指定账号深度复核', [102, 103])
    await waitForJob(page, cancel.job.id, job => job.ai_requests > 0)
    const arrivalDeadline = Date.now() + 5000
    while (!pending.size && Date.now() < arrivalDeadline) await new Promise(resolve => setTimeout(resolve, 30))
    assert.ok(pending.size > 0, 'A real local provider request must be in flight before cancelling')
    await tracked.getByRole('button', { name: '取消后台任务', exact: true }).click()
    const cancelled = await waitForJob(page, cancel.job.id, job => job.state === 'cancelled')
    assert.equal(cancelled.banned, 0)
    const abortDeadline = Date.now() + 3000
    while (!aborted && Date.now() < abortDeadline) await new Promise(resolve => setTimeout(resolve, 30))
    assert.ok(aborted > 0, 'Cancelling the backend job must abort its in-flight HTTP request')
    hold = false

    await save({ ...config, ai: { ...config.ai, model: `${config.ai.model}-retry` } })
    fail = true
    await page.goto(`${baseURL}/risk?view=ai&review=jobs`)
    const retry = await start('指定账号深度复核', [102])
    const failed = await waitForJob(page, retry.job.id, terminal)
    assert.equal(failed.state, 'failed')
    assert.ok(failed.ai_failed > 0)
    fail = false
    await tracked.getByRole('button', { name: '仅重试失败项', exact: true }).click()
    const retried = await waitForJob(page, retry.job.id, job => job.state === 'complete')
    assert.equal(retried.ai_failed, 0)
    assert.equal(retried.rules_checked, failed.rules_checked)
    assert.ok(retried.ai_requests > failed.ai_requests)
    assert.equal(retried.banned, 0)
    await tracked.getByText('已完成', { exact: true }).first().waitFor()
    await tracked.scrollIntoViewIfNeeded()
    await controlsFit(tracked, 'Real scan progress')
    await screenshot(page, 'real-progress')
    assert.equal(retried.input_tokens, null)
    assert.equal(retried.output_tokens, null)
    assert.equal(await tracked.getByText('费用', { exact: false }).innerText(), '费用 未知')
    assert.ok(requests.length > 0)
    assert.ok(requests.every(request => !request.error))
    assert.ok(requests.every(request => request.max_tokens === 2000))
    console.log(`Real Go scan ${page.viewportSize().width}px passed: four modes, full rules/selective AI, exact matrix window, cross-job cache, in-flight cancellation and failed-only retry; local provider requests=${requests.length}.`)
  } finally {
    hold = false
    for (const response of pending) response.destroy()
    provider.closeAllConnections()
    await new Promise(resolve => provider.close(resolve))
    const current = await dataFrom(await page.request.get(`${baseURL}/api/risk/config`))
    const cleared = await dataFrom(await page.request.put(`${baseURL}/api/risk/config`, {
      headers, data: writableConfig({ ...original, version: current.version, ai: { ...original.ai, enabled: false, base_url: '', api_key: '' } }),
    }))
    const restored = original.ai.base_url ? await dataFrom(await page.request.put(`${baseURL}/api/risk/config`, {
      headers, data: writableConfig({ ...original, version: cleared.version, ai: { ...original.ai, api_key: '' } }),
    })) : cleared
    assert.equal(restored.ai.enabled, original.ai.enabled)
    assert.equal(restored.ai.base_url, original.ai.base_url)
    assert.equal(restored.ai.api_key_configured, false)
  }
}

try {
  for (const width of widths) {
    const context = await browser.newContext({ viewport: { width, height: 1000 }, reducedMotion: 'reduce', storageState: ownerStorage })
    const page = await context.newPage()
    page.setDefaultTimeout(10000)
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    await loginOnce(page, context)
    if (process.env.SITEADMIN_REAL_AI_SCAN === '1') await verifyRealScan(page)
    else await verifyRuleEntrance(page)
    assert.deepEqual(errors, [])
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `Page overflow at ${width}px`)
    console.log(`AI scan UI ${width}px passed.`)
    await context.close()
  }
} finally {
  await browser.close()
}
