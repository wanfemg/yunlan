import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir } from 'node:fs/promises'
import path from 'node:path'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.PLAYWRIGHT_MODULE_PATH || 'playwright')
const baseURL = process.env.SITEADMIN_TEST_URL || 'http://127.0.0.1:5173'
const widths = process.env.SITEADMIN_TEST_WIDTHS ? process.env.SITEADMIN_TEST_WIDTHS.split(',').map(Number) : [1440, 390, 320]
assert.ok(widths.length && widths.every(width => [1440, 390, 320].includes(width)), 'Choose supported desktop/mobile test widths')
const output = path.resolve('.runtime/risk-linkage')
await mkdir(output, { recursive: true })
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ||
    (process.platform === 'win32' ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : undefined),
})

function responseFor(page, pathname) {
  return page.waitForResponse(response => new URL(response.url()).pathname === pathname && response.request().method() === 'GET')
}
async function dataFrom(response) {
  assert.equal(response.status(), 200, `Real API failed: ${new URL(response.url()).pathname}`)
  const body = await response.json()
  assert.equal(body.success, true)
  return body.data
}
async function choose(page, locator, label) {
  await locator.click()
  await page.getByRole('option', { name: label, exact: true }).click()
}
function sameWindow(query, data, label) {
  assert.equal(Number(query.get('start')), data.window_start, `${label} lost the start of the source window`)
  assert.equal(Number(query.get('end')), data.window_end, `${label} lost the exclusive end of the source window`)
}

async function verifyLateAnalysisResponse(page) {
  const account = page.getByPlaceholder('输入账号 ID', { exact: true })
  const oldPath = '/api/risk/users/102/analysis'
  const pattern = '**/api/risk/users/102/analysis'
  let releaseOld
  let fetched
  let fetchFailed
  let settled
  let started = false
  let transportError
  const held = new Promise((resolve, reject) => { fetched = resolve; fetchFailed = reject })
  const release = new Promise(resolve => { releaseOld = resolve })
  const finished = new Promise(resolve => { settled = resolve })
  const handler = async route => {
    started = true
    try {
      const response = await route.fetch({ timeout: 10000 })
      assert.equal((await dataFrom(response)).user_id, 102)
      fetched()
      await release
      try { await route.fulfill({ response }) } catch (cause) {
        if (!/ERR_ABORTED|cancel/i.test(route.request().failure()?.errorText || '')) transportError = cause
      }
    } catch (cause) {
      transportError = cause
      fetchFailed(cause)
    } finally { settled() }
  }
  await page.route(pattern, handler)
  try {
    await account.fill('102')
    await page.getByRole('button', { name: '查看分析', exact: true }).click()
    await held
    const canceled = page.waitForEvent('requestfailed', {
      predicate: request => new URL(request.url()).pathname === oldPath,
    })
    await account.fill('103')
    const replacement = responseFor(page, '/api/risk/users/103/analysis')
    await page.getByRole('button', { name: '查看分析', exact: true }).click()
    assert.equal((await dataFrom(await replacement)).user_id, 103)
    assert.match((await canceled).failure()?.errorText || '', /ERR_ABORTED|cancel/i)
    await page.getByText('账号分析结果', { exact: true }).waitFor()
    const result = page.getByText('账号分析结果', { exact: true }).locator('xpath=../../..')
    const currentAccount = result.getByRole('group', { name: '当前评估账号', exact: true })
    assert.equal(await currentAccount.getByRole('button', { name: /用户 #103）的详情/ }).count(), 1)
    assert.equal(await currentAccount.getByRole('button', { name: /用户 #102）的详情/ }).count(), 0)
    const currentResultText = await result.innerText()
    releaseOld()
    await finished
    assert.equal(transportError, undefined)
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))))
    assert.equal(await account.inputValue(), '103')
    assert.equal(await currentAccount.getByRole('button', { name: /用户 #103）的详情/ }).count(), 1)
    assert.equal(await currentAccount.getByRole('button', { name: /用户 #102）的详情/ }).count(), 0,
      'Releasing the real delayed account 102 response must not replace account 103')
    assert.equal(await result.innerText(), currentResultText,
      'Releasing the real delayed response must preserve account 103 metrics and related evidence')
    console.log('Real delayed analysis passed: held actual 102 response, canceled old request, completed 103 and released old response without overwriting the current account.')
  } finally {
    releaseOld()
    if (started) await finished
    await page.unroute(pattern, handler)
  }
}

async function verifyGeneratedNotificationLink(page, assessmentWrites) {
  const status = await dataFrom(await page.request.get(`${baseURL}/api/risk/notifications/status`))
  assert.equal(status.mode, 'demo')
  assert.equal(status.external_delivery, false)
  const riskConfig = await dataFrom(await page.request.get(`${baseURL}/api/risk/config`))
  assert.equal(riskConfig.ai.enabled, false, 'Generated notification verification must not call an external AI model')
  const original = await dataFrom(await page.request.get(`${baseURL}/api/risk/notifications/config`))
  assert.equal(original.webhook_configured, false, 'Do not replace an existing saved notification destination')
  assert.equal(original.secret_configured, false, 'Do not replace an existing saved notification secret')
  const session = await dataFrom(await page.request.get(`${baseURL}/api/auth/session`))
  const headers = { 'X-CSRF-Token': session.csrf_token }
  try {
    const saved = await dataFrom(await page.request.put(`${baseURL}/api/risk/notifications/config`, {
      headers, data: { ...original.config, enabled: true, site_name: '本地规则通知联动验证', console_url: baseURL,
        webhook: 'https://oapi.dingtalk.com/robot/send?access_token=demo-linkage-never-sent',
        risk_alerts: true, minimum_level: 'medium' },
    }))
    await page.getByPlaceholder('输入账号 ID', { exact: true }).fill('157')
    const assessmentResponse = page.waitForResponse(response => new URL(response.url()).pathname === '/api/risk/assess' && response.request().method() === 'POST')
    await page.getByRole('button', { name: '发起规则审核', exact: true }).click()
    const response = await assessmentResponse
    assert.ok(response.request().headers()['x-csrf-token'])
    const assessment = await dataFrom(response)
    assert.equal(assessment.user_id, 157)
    assert.ok(['medium', 'high'].includes(assessment.level), 'Demo historical browser relationship must produce a reviewable account')
    const history = await dataFrom(await page.request.get(`${baseURL}/api/risk/notifications/history?limit=100&offset=0`))
    const record = history.items.find(item => item.kind === 'assessment' && item.revision === saved.revision && item.text.includes('#157'))
    assert.ok(record, 'The persisted rule assessment must produce a real local notification')
    assert.equal(record.state, 'preview')
    const links = [...record.text.matchAll(/\]\((https?:\/\/[^\s)]+)\)/g)].map(match => new URL(match[1]))
    const accountLink = links.find(url => url.searchParams.get('view') === 'suspects' && url.searchParams.get('user_id') === '157')
    assert.ok(accountLink, 'The real notification must link to the notified account, not a generic risk page')
    assert.equal(accountLink.origin, new URL(baseURL).origin)
    await page.goto(`${baseURL}/risk?view=notifications`)
    const row = page.getByRole('row').filter({ hasText: record.id })
    await row.getByText('消息与结果', { exact: true }).click()
    const writesBeforeLink = assessmentWrites.length
    await row.locator('a[href*="user_id=157"]').first().click()
    await page.waitForURL(url => url.pathname === '/risk' && url.searchParams.get('user_id') === '157' && url.searchParams.get('view') === 'suspects')
    const riskUsers = page.getByRole('region', { name: '风险用户列表', exact: true })
    await riskUsers.waitFor()
    await riskUsers.getByRole('button', { name: '封禁账号 157', exact: true }).waitFor()
    assert.equal(assessmentWrites.length, writesBeforeLink, 'Following a generated notification link must not create another assessment')
    const after = await dataFrom(await page.request.get(`${baseURL}/api/risk/notifications/status`))
    assert.equal(after.sent, 0)
    assert.equal(after.delivery_verified, false)
    console.log('Real generated account notification passed: persisted preview, separate risk-user page, no automatic assessment, ban or external delivery.')
  } finally {
    const restored = await dataFrom(await page.request.put(`${baseURL}/api/risk/notifications/config`, {
      headers, data: { ...original.config, clear_webhook: true, clear_secret: true },
    }))
    const { revision: previousRevision, ...before } = original.config
    const { revision: restoredRevision, ...after } = restored.config
    assert.ok(restoredRevision >= previousRevision)
    assert.deepEqual(after, before, 'Generated notification verification must restore all original demo settings')
    assert.equal(restored.webhook_configured, false)
    assert.equal(restored.secret_configured, false)
  }
}

let ownerStorage
try {
  for (const width of widths) {
    const context = await browser.newContext({ viewport: { width, height: 1000 }, reducedMotion: 'reduce', storageState: ownerStorage })
    const page = await context.newPage()
    page.setDefaultTimeout(10000)
    const errors = []
    const assessmentWrites = []
    page.on('pageerror', error => errors.push(error.message))
    page.on('request', request => {
      if (new URL(request.url()).pathname === '/api/risk/assess' && request.method() === 'POST') assessmentWrites.push(request)
    })
    await page.goto(baseURL)
    if (!ownerStorage) {
      await page.getByPlaceholder('输入站长账号').fill('root')
      await page.getByPlaceholder('输入登录密码').fill('123456')
      const loginResponse = page.waitForResponse(response => new URL(response.url()).pathname === '/api/auth/login' && response.request().method() === 'POST')
      await page.getByRole('button', { name: '登录工作区', exact: true }).click()
      const login = await loginResponse
      assert.equal(login.status(), 200, `Demo owner login failed (${login.status()}), Retry-After: ${login.headers()['retry-after'] || 'none'}`)
      ownerStorage = await context.storageState()
    }
    await page.getByRole('button', { name: '退出登录', exact: true }).waitFor()
    const notificationStatus = await dataFrom(await page.request.get(`${baseURL}/api/risk/notifications/status`))
    assert.equal(notificationStatus.mode, 'demo', 'Linkage verification must only run on the local demo')
    assert.equal(notificationStatus.external_delivery, false)
    if (width === 1440) {
      const anonymous = await browser.newContext()
      assert.equal((await anonymous.request.get(`${baseURL}/api/risk/notifications/config`)).status(), 401)
      await anonymous.close()
      const config = await dataFrom(await page.request.get(`${baseURL}/api/risk/notifications/config`))
      const withoutCSRF = await page.request.put(`${baseURL}/api/risk/notifications/config`, { data: config.config })
      assert.equal(withoutCSRF.status(), 403, 'Owner cookie alone must not authorize notification mutations')
    }

    await page.goto(`${baseURL}/risk?view=ai&user_id=102`)
    const account = page.getByPlaceholder('输入账号 ID', { exact: true })
    assert.equal(await account.inputValue(), '102')
    await page.getByText('账号分析结果', { exact: true }).waitFor({ timeout: 3000 })
    assert.equal(assessmentWrites.length, 0, 'Notification account links must only load read-only analysis, never create or pay for an assessment')
    await account.fill('103')
    assert.equal(await page.getByText('账号分析结果', { exact: true }).count(), 0,
      'Switching the queried account must discard the previous account analysis')
    const analysisResponse = responseFor(page, '/api/risk/users/103/analysis')
    await page.getByRole('button', { name: '查看分析', exact: true }).click()
    const analysis = await dataFrom(await analysisResponse)
    assert.equal(analysis.user_id, 103)
    await page.getByText('账号分析结果', { exact: true }).waitFor()
    const analysisIP = analysis.features.login_ips[0]
    assert.ok(analysisIP, 'Demo account must contain a real login exit for analysis drilldown')
    const analysisIPResponse = responseFor(page, `/api/ip/details/${encodeURIComponent(analysisIP)}`)
    await page.getByRole('button', { name: analysisIP, exact: true }).first().click()
    const drilled = await analysisIPResponse
    const analysisQuery = new URL(drilled.url()).searchParams
    assert.equal(analysisQuery.get('source'), 'login')
    assert.equal(analysisQuery.get('user_id'), '103')
    sameWindow(analysisQuery, analysis, 'Account analysis to IP')
    await dataFrom(drilled)
    await page.getByRole('dialog', { name: 'IP 分析详情', exact: true }).waitFor()
    await page.keyboard.press('Escape')
    if (width === 1440) await verifyLateAnalysisResponse(page)
    if (width === 1440 && process.env.SITEADMIN_GENERATED_NOTIFICATION_LINKS === '1') {
      await verifyGeneratedNotificationLink(page, assessmentWrites)
    }

    await page.goto(`${baseURL}/risk?view=ai&review=jobs`)
    assert.equal(await page.getByRole('button', { name: '扫描批次', exact: true }).getAttribute('aria-pressed'), 'true')
    const jobDetail = page.getByRole('button', { name: '详情', exact: true }).first()
    await jobDetail.click()
    await page.getByRole('dialog', { name: '扫描批次详情', exact: true }).waitFor()
    await page.keyboard.press('Escape')
    await page.goto(`${baseURL}/risk?view=actions&ban_view=history&user_id=102`)
    await page.getByRole('button', { name: '处置历史', exact: true }).waitFor()
    await page.getByRole('button', { name: '详情', exact: true }).first().click()
    await page.getByRole('dialog', { name: '处置详情', exact: true }).waitFor()
    await page.keyboard.press('Escape')

    const matrixResponse = responseFor(page, '/api/risk/account-matrix')
    await page.goto(`${baseURL}/risk?view=matrix`)
    const initialMatrix = await dataFrom(await matrixResponse)
    const matrix = page.getByRole('region', { name: '账号矩阵', exact: true })
    await matrix.getByRole('navigation', { name: '账号关联组', exact: true }).waitFor()
    const filteredResponse = responseFor(page, '/api/risk/account-matrix')
    await choose(page, matrix.getByRole('combobox', { name: '证据强度', exact: true }), '直接关联证据')
    const filteredResult = await filteredResponse
    const filtered = await dataFrom(filteredResult)
    sameWindow(new URL(filteredResult.url()).searchParams, initialMatrix, 'Matrix filters')
    assert.ok(filtered.groups.length, 'Demo matrix must expose a directly observed account relationship')
    const changedRangeResponse = responseFor(page, '/api/risk/account-matrix')
    await choose(page, matrix.getByRole('combobox', { name: '时间窗口', exact: true }), '最近 24 小时')
    const ranged = await dataFrom(await changedRangeResponse)
    assert.equal(ranged.window_end - ranged.window_start, 86400)
    const member = ranged.groups[0]?.members.find(value => value.login_ips?.length)
    assert.ok(member, 'Demo direct relationship must have an observed login exit')
    const memberButton = matrix.getByRole('button', { name: new RegExp(`用户 #${member.user.id}）的详情`) })
    await memberButton.waitFor()
    const observationsResponse = responseFor(page, `/api/users/${member.user.id}/observations`)
    await memberButton.click()
    const observations = await observationsResponse
    const observationData = await dataFrom(observations)
    sameWindow(new URL(observations.url()).searchParams, ranged, 'Matrix to account observations')
    assert.equal(observationData.user_id, member.user.id)
    const userDialog = page.getByRole('dialog', { name: new RegExp(`用户详情`) })
    assert.equal(await userDialog.getByRole('tab', { name: '登录与设备', exact: true }).getAttribute('aria-selected'), 'true')
    const userAnalysisResponse = responseFor(page, `/api/risk/users/${member.user.id}/analysis`)
    await userDialog.getByRole('tab', { name: '风控分析', exact: true }).click()
    assert.equal((await dataFrom(await userAnalysisResponse)).user_id, member.user.id)
    await userDialog.getByRole('tab', { name: '登录与设备', exact: true }).click()
    const loginIP = observationData.latest_login?.ip || observationData.logins[0]?.ip
    assert.ok(loginIP, 'Demo account must expose a confirmed login IP')
    const loginIPResponse = responseFor(page, `/api/ip/details/${encodeURIComponent(loginIP)}`)
    await userDialog.getByRole('button', { name: `查看 ${loginIP} 的登录 IP 分析`, exact: true }).first().click()
    const loginDetail = await loginIPResponse
    const loginQuery = new URL(loginDetail.url()).searchParams
    assert.equal(loginQuery.get('source'), 'login')
    assert.equal(loginQuery.get('user_id'), String(member.user.id))
    sameWindow(loginQuery, ranged, 'Account observations to login IP')
    await dataFrom(loginDetail)
    const ipDialog = page.getByRole('dialog', { name: 'IP 分析详情', exact: true })
    await ipDialog.waitFor()
    const changedSourceResponse = responseFor(page, `/api/ip/details/${encodeURIComponent(loginIP)}`)
    await ipDialog.getByRole('button', { name: /^调用 IP/ }).click()
    const changedSource = await changedSourceResponse
    assert.equal(new URL(changedSource.url()).searchParams.get('source'), 'api_call')
    sameWindow(new URL(changedSource.url()).searchParams, ranged, 'IP source switch')
    await dataFrom(changedSource)
    const changedPeriodResponse = responseFor(page, `/api/ip/details/${encodeURIComponent(loginIP)}`)
    await choose(page, ipDialog.getByRole('combobox', { name: 'IP 详情时间范围', exact: true }), '近 3 小时')
    const changedPeriod = await changedPeriodResponse
    const changedPeriodQuery = new URL(changedPeriod.url()).searchParams
    assert.equal(changedPeriodQuery.get('period'), '3h')
    assert.equal(changedPeriodQuery.has('start'), false, 'Explicitly changing the period must release the pinned matrix range')
    assert.equal(changedPeriodQuery.get('user_id'), String(member.user.id))
    await dataFrom(changedPeriod)
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `IP drilldown page overflow at ${width}px`)
    await page.screenshot({ path: path.join(output, `${width}-ip-context.png`), fullPage: false })
    const dialogBox = await ipDialog.boundingBox()
    assert.ok(dialogBox)
    const sources = ipDialog.locator('.ip-detail-source-grid')
    const sourceButtons = sources.getByRole('button')
    assert.equal(await sourceButtons.count(), 2, 'IP details must separate the two real event sources')
    const sourceGrid = await sources.boundingBox()
    const firstSource = await sourceButtons.first().boundingBox()
    const lastSource = await sourceButtons.last().boundingBox()
    assert.ok(sourceGrid && firstSource && lastSource &&
      Math.abs(firstSource.width - lastSource.width) <= 1 &&
      Math.abs(lastSource.x + lastSource.width - sourceGrid.x - sourceGrid.width) <= 1,
      `IP source controls must fill both columns without an empty third column at ${width}px`)
    for (const control of [
      ipDialog.getByRole('combobox', { name: 'IP 详情时间范围', exact: true }),
      ipDialog.getByRole('button', { name: '刷新 IP 详情', exact: true }),
      ipDialog.getByRole('link', { name: '展开分析', exact: true }),
    ]) {
      const box = await control.boundingBox()
      const contained = box && box.x >= dialogBox.x - 1 && box.x + box.width <= dialogBox.x + dialogBox.width + 1
      if (!contained) console.log('IP toolbar overflow layout:', JSON.stringify(await ipDialog.evaluate(element => {
        const describe = target => {
          if (!target) return null
          const style = getComputedStyle(target)
          const bounds = target.getBoundingClientRect()
          return { tag: target.tagName, className: target.className, display: style.display,
            width: style.width, minWidth: style.minWidth, maxWidth: style.maxWidth,
            gridTemplateColumns: style.gridTemplateColumns, gap: style.gap,
            x: bounds.x, right: bounds.right, clientWidth: target.clientWidth, scrollWidth: target.scrollWidth }
        }
        const tools = element.querySelector('.ip-detail-tools')
        return { dialog: describe(element), workspace: describe(element.querySelector('.ip-detail-workspace')),
          identity: describe(element.querySelector('.ip-detail-identity')), tools: describe(tools),
          controls: [...tools.children].map(describe) }
      })))
      assert.ok(contained,
        `IP detail toolbar control is clipped at ${width}px: ${await control.getAttribute('aria-label') || await control.textContent()}; control=${JSON.stringify(box)}; dialog=${JSON.stringify(dialogBox)}`)
    }
    await page.keyboard.press('Escape')
    await page.keyboard.press('Escape')
    await matrix.waitFor()
    assert.ok(await matrix.evaluate(element => element.scrollWidth <= element.clientWidth + 1), `Matrix region overflow at ${width}px`)
    await page.evaluate(() => scrollTo(0, 0))
    await page.screenshot({ path: path.join(output, `${width}-matrix-context.png`), fullPage: false })
    assert.deepEqual(errors, [])
    console.log(`Real demo linkage ${width}px passed: owner/CSRF, account switch, analysis/IP range, scan/action deep links, matrix filters, account login/risk, IP source and explicit period.`)
    await context.close()
  }
} finally {
  await browser.close()
}
