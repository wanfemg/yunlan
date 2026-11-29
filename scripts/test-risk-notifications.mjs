import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir } from 'node:fs/promises'
import path from 'node:path'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.PLAYWRIGHT_MODULE_PATH || 'playwright')
const baseURL = process.env.SITEADMIN_TEST_URL || 'http://127.0.0.1:5173'
const output = path.resolve('.runtime/risk-notifications')
await mkdir(output, { recursive: true })
const realNotifications = process.env.SITEADMIN_REAL_NOTIFICATIONS === '1'
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ||
    (process.platform === 'win32' ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : undefined),
})
let ownerStorage
async function openOwnerWorkspace(page, context) {
  await page.goto(baseURL)
  if (!ownerStorage) {
    await page.getByPlaceholder('输入站长账号').fill('root')
    await page.getByPlaceholder('输入登录密码').fill('123456')
    const loginResponse = page.waitForResponse(response => new URL(response.url()).pathname === '/api/auth/login' && response.request().method() === 'POST')
    await page.getByRole('button', { name: '登录工作区' }).click()
    const login = await loginResponse
    assert.equal(login.status(), 200, `Demo owner login failed (${login.status()}), Retry-After: ${login.headers()['retry-after'] || 'none'}`)
    ownerStorage = await context.storageState()
  }
  await page.getByRole('button', { name: '退出登录' }).waitFor()
}

try {
  for (const width of [1440, 390, 320]) {
    const context = await browser.newContext({ viewport: { width, height: 1000 }, reducedMotion: 'reduce', storageState: ownerStorage })
    const page = await context.newPage()
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    if (realNotifications) {
      await openOwnerWorkspace(page, context)
      const beforeResponse = await page.request.get(`${baseURL}/api/risk/notifications/status`)
      assert.equal(beforeResponse.status(), 200)
      const before = (await beforeResponse.json()).data
      assert.equal(before.mode, 'demo', 'Real notification verification must only run on the local demo')
      assert.equal(before.external_delivery, false)
      const configResponse = await page.request.get(`${baseURL}/api/risk/notifications/config`)
      assert.equal(configResponse.status(), 200)
      const originalConfig = (await configResponse.json()).data.config
      assert.equal(originalConfig.webhook, '')
      assert.equal(originalConfig.secret, '')
      const session = (await (await page.request.get(`${baseURL}/api/auth/session`)).json()).data
      try {
        await page.goto(`${baseURL}/risk?view=notifications`)
        const panel = page.getByRole('region', { name: '钉钉风险通知', exact: true })
        await panel.getByRole('heading', { name: '机器人与站点', exact: true }).waitFor()
        await panel.getByRole('checkbox', { name: '启用风险通知', exact: true }).uncheck()
        await panel.getByRole('textbox', { name: '站点名称', exact: true }).fill(`本地通知验证-${width}`)
        await panel.getByRole('textbox', { name: '后台访问地址', exact: true }).fill(baseURL)
        await panel.getByRole('button', { name: '保存通知配置', exact: true }).click()
        await page.getByText('通知配置已保存。', { exact: true }).last().waitFor()
        const testResponse = page.waitForResponse(response => response.url().endsWith('/api/risk/notifications/test') && response.request().method() === 'POST')
        await panel.getByRole('button', { name: '生成测试预览', exact: true }).click()
        const test = await testResponse
        assert.equal(test.status(), 200)
        const result = (await test.json()).data
        assert.equal(result.preview, true)
        assert.equal(result.queued, false)
        assert.ok(result.title.includes('[通知测试]'))
        const generated = panel.getByRole('article', { name: '已生成的测试消息', exact: true })
        await generated.waitFor()
        const deepLink = generated.getByRole('link', { name: '打开风险后台', exact: true })
        await deepLink.waitFor({ timeout: 2000 })
        assert.equal(await deepLink.getAttribute('href'), `${baseURL}/risk?view=notifications`)
        const after = (await (await page.request.get(`${baseURL}/api/risk/notifications/status`)).json()).data
        assert.equal(after.external_delivery, false)
        assert.equal(after.sent, 0)
        assert.equal(after.delivery_verified, false)
        const history = (await (await page.request.get(`${baseURL}/api/risk/notifications/history?limit=20&offset=0`)).json()).data
        assert.ok(history.items.some(item => item.state === 'preview' && item.title === result.title))
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `Real page overflow at ${width}px`)
        assert.deepEqual(errors, [])
        while (await page.getByRole('button', { name: '关闭提示', exact: true }).count()) await page.getByRole('button', { name: '关闭提示', exact: true }).first().click()
        await generated.scrollIntoViewIfNeeded()
        await page.screenshot({ path: path.join(output, `${width}-real-demo.png`), fullPage: false })
      } finally {
        const restored = await page.request.put(`${baseURL}/api/risk/notifications/config`, {
          headers: { 'X-CSRF-Token': session.csrf_token },
          data: { ...originalConfig, clear_webhook: false, clear_secret: false },
        })
        assert.equal(restored.status(), 200, 'Demo notification configuration must be restored even after a failed assertion')
        const { revision: originalRevision, ...originalSettings } = originalConfig
        const { revision: restoredRevision, ...restoredSettings } = (await restored.json()).data.config
        assert.ok(restoredRevision >= originalRevision)
        assert.deepEqual(restoredSettings, originalSettings)
      }
      console.log(`Real demo risk notifications ${width}px passed: unmocked settings, save, local preview, history and no delivery receipt.`)
      await context.close()
      if (width !== 320) await new Promise(resolve => setTimeout(resolve, 31000))
      continue
    }
    const mode = width === 1440 ? 'live' : 'demo'
    const current = {
      enabled: false, site_name: '云岚通知验证站点', console_url: 'https://admin.example.com',
      webhook: '', secret: '', keyword: '风险提醒', at_mobiles: [],
      risk_alerts: true, action_results: true, scan_summaries: false, system_alerts: true,
      ip_alerts: false, minimum_level: 'medium', cooldown_minutes: 60,
    }
    const status = {
      enabled: false, configured: true, mode, external_delivery: mode === 'live', delivery_verified: false,
      last_success: 0, last_error_at: 0, last_error: '', pending: 0, failed: 1, sent: 0,
      worker_ready: true, revision: 1,
    }
    const history = [{
      id: 'notification-fixture', state: 'failed', title: '[高风险待复核] 通知验证站点 · 3个账号',
      text: '结论：3 个高风险账号等待人工复核\n账号：#102、#118、#126\n处置：尚未封禁\n[查看账号](https://admin.example.com/risk?user_id=102&view=ai)\n[不可执行](javascript:alert%281%29)\n[含凭据地址](https://sample:sample@admin.example.com/risk)',
      kind: 'risk', created_at: 1796000000, updated_at: 1796000010, attempts: 2,
      next_attempt_at: 0, last_error: '机器人暂不可达，消息未确认投递。', event_count: 3, revision: 1,
    }]
    const saves = []
    const tests = []
    const retries = []
    let configReads = 0
    let failInitialRead = width === 1440
    let failRetry = width === 1440
    let webhookConfigured = true
    let secretConfigured = true
    await page.route('**/api/risk/notifications/**', async route => {
      const request = route.request()
      const url = new URL(request.url())
      let data
      if (url.pathname.endsWith('/config')) {
        if (request.method() === 'GET') {
          configReads++
          if (failInitialRead) {
            return route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ success: false, error: '通知配置暂时不可读。' }) })
          }
        }
        else {
          const body = request.postDataJSON()
          if (body.webhook === 'invalid-webhook') return route.fulfill({
            status: 400, contentType: 'application/json', body: JSON.stringify({ success: false, error: '钉钉机器人地址格式无效。' }),
          })
          saves.push(body)
          const { clear_webhook, clear_secret, ...settings } = body
          Object.assign(current, settings, { webhook: '', secret: '' })
          if (clear_webhook) webhookConfigured = false
          else if (body.webhook) webhookConfigured = true
          if (clear_secret) secretConfigured = false
          else if (body.secret) secretConfigured = true
          status.enabled = body.enabled
          status.configured = webhookConfigured
          status.delivery_verified = false
          status.last_success = 0
          status.pending = 0; status.failed = 0; status.sent = 0
          status.revision++
        }
        data = { config: current, webhook_configured: webhookConfigured, secret_configured: secretConfigured, revision: status.revision }
      } else if (url.pathname.endsWith('/status')) data = status
      else if (url.pathname.endsWith('/history')) data = { items: history, total: history.length, limit: 10, offset: 0 }
      else if (url.pathname.endsWith('/test')) {
        tests.push(request.postDataJSON())
        data = { preview: mode === 'demo', queued: mode === 'live', title: '[测试通知] 通知验证站点', text: '这是一条已生成的通知测试。\n演示模式未外发。', id: mode === 'live' ? 'test-fixture' : undefined }
        if (mode === 'live') {
          status.pending++
          history.unshift({ ...history[0], id: 'test-fixture', title: data.title, text: data.text,
            state: 'pending', revision: status.revision, attempts: 0, last_error: '', event_count: 1 })
        }
      } else if (url.pathname.endsWith('/retry')) {
        if (failRetry) {
          failRetry = false
          return route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ success: false, error: '重试队列暂不可用，未确认投递。' }) })
        }
        retries.push(request.postDataJSON())
        const record = history.find(item => item.id === request.postDataJSON().id)
        assert.ok(record)
        record.state = 'pending'
        status.pending++; status.failed--
        data = record
      } else return route.abort()
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data }) })
    })
    await openOwnerWorkspace(page, context)
    await page.goto(`${baseURL}/risk?view=notifications`)
    const panel = page.getByRole('region', { name: '钉钉风险通知', exact: true })
    await panel.getByRole('heading', { name: '机器人与站点', exact: true }).waitFor()
    if (width === 1440) {
      await panel.getByText('通知配置暂时不可读。', { exact: true }).waitFor()
      failInitialRead = false
      await panel.getByRole('button', { name: '刷新通知状态', exact: true }).click()
    }
    await panel.getByRole('checkbox', { name: '启用风险通知', exact: true }).waitFor({ state: 'visible' })
    await panel.getByRole('checkbox', { name: '启用风险通知', exact: true }).check()
    assert.ok(configReads > 0)
    assert.equal(await panel.getByLabel('钉钉 Webhook', { exact: true }).inputValue(), '')
    assert.equal(await panel.getByLabel('钉钉加签密钥', { exact: true }).inputValue(), '')
    await panel.getByRole('textbox', { name: '站点名称', exact: true }).fill('自定义风险通知站点')
    await panel.getByRole('checkbox', { name: /扫描完成摘要/ }).check()
    if (width === 1440) {
      await panel.getByLabel('钉钉 Webhook', { exact: true }).fill('invalid-webhook')
      await panel.getByRole('button', { name: '保存通知配置', exact: true }).click()
      await panel.getByText('钉钉机器人地址格式无效。', { exact: true }).waitFor()
      assert.equal(saves.length, 0, 'Failed saves must not mutate persisted config')
      assert.equal(await panel.getByLabel('钉钉 Webhook', { exact: true }).inputValue(), 'invalid-webhook')
      await panel.getByLabel('钉钉 Webhook', { exact: true }).fill('')
    }
    assert.equal(await panel.getByRole('button', { name: mode === 'demo' ? '生成测试预览' : '发送测试通知', exact: true }).isDisabled(), true, 'Unsaved configuration must not be tested')
    await panel.getByRole('button', { name: '保存通知配置', exact: true }).click()
    await page.getByText('通知配置已保存。', { exact: true }).last().waitFor()
    assert.equal(saves.length, 1)
    assert.equal(saves[0].webhook, '')
    assert.equal(saves[0].secret, '')
    assert.equal(saves[0].clear_webhook, false)
    assert.equal(saves[0].clear_secret, false)
    assert.equal(saves[0].scan_summaries, true)
    assert.equal(await panel.getByRole('button', { name: '重试此消息', exact: true }).isDisabled(), true, 'Changing configuration must not reroute old failed messages')
    await panel.getByText('消息与结果', { exact: true }).first().click()
    assert.equal(await panel.getByRole('link', { name: '查看账号', exact: true }).getAttribute('href'), 'https://admin.example.com/risk?user_id=102&view=ai')
    assert.equal(await panel.getByRole('link', { name: '不可执行', exact: true }).count(), 0)
    assert.equal(await panel.getByRole('link', { name: '含凭据地址', exact: true }).count(), 0)
    await panel.getByRole('button', { name: mode === 'demo' ? '生成测试预览' : '发送测试通知', exact: true }).click()
    await page.getByText(mode === 'demo' ? '演示预览已生成，未发送外部消息。' : '测试通知已进入发送队列，投递结果以记录为准。', { exact: true }).waitFor()
    assert.equal(tests.length, 1)
    if (mode === 'demo') {
      await panel.getByRole('article', { name: '已生成的测试消息', exact: true }).waitFor()
      assert.equal(await panel.getByRole('button', { name: '重试此消息', exact: true }).isDisabled(), true)
    } else {
      await panel.getByText('尚未验证投递', { exact: true }).waitFor()
      const oldRecord = panel.getByRole('row').filter({ hasText: '[高风险待复核] 通知验证站点' })
      assert.equal(await oldRecord.getByRole('button', { name: '重试此消息', exact: true }).isDisabled(), true)
      history[0].state = 'failed'; status.pending--; status.failed++
      await panel.getByRole('button', { name: '刷新通知状态', exact: true }).click()
      const currentRecord = panel.getByRole('row').filter({ hasText: '[测试通知] 通知验证站点' })
      const currentRetry = currentRecord.getByRole('button', { name: '重试此消息', exact: true })
      await currentRetry.click()
      await panel.getByText('重试队列暂不可用，未确认投递。', { exact: true }).waitFor()
      assert.equal(retries.length, 0)
      await currentRetry.click()
      await page.getByText('已提交重试，尚未确认投递。', { exact: true }).waitFor()
      assert.deepEqual(retries, [{ id: 'test-fixture' }])
      await panel.getByText('尚未验证投递', { exact: true }).waitFor()
      history[0].state = 'sent'; status.pending--; status.sent++
      status.delivery_verified = true; status.last_success = 1796000100
      await panel.getByRole('button', { name: '刷新通知状态', exact: true }).click()
      await panel.getByText('当前配置有成功回执', { exact: true }).waitFor()
      await currentRecord.getByText('投递已确认', { exact: true }).waitFor()
    }
    await panel.getByRole('combobox', { name: '消息预览类型', exact: true }).click()
    await page.getByRole('option', { name: '处置已验证', exact: true }).click()
    await panel.getByRole('heading', { name: '[封禁已验证] 自定义风险通知站点 · 账号 #102', exact: true }).waitFor()
    const clearSecretControl = panel.getByRole('checkbox', { name: '清除已保存的加签密钥', exact: true })
    await clearSecretControl.check()
    await panel.getByRole('button', { name: '保存通知配置', exact: true }).click()
    await clearSecretControl.waitFor({ state: 'hidden' })
    assert.equal(saves.at(-1).clear_secret, true, 'Saved secret removal must be explicit')
    assert.equal(saves.at(-1).clear_webhook, false, 'Clearing a secret must preserve the saved webhook')
    assert.equal(secretConfigured, false)
    assert.equal(webhookConfigured, true)
    assert.equal(await clearSecretControl.count(), 0)
    const clearWebhookControl = panel.getByRole('checkbox', { name: '清除已保存的 Webhook', exact: true })
    await clearWebhookControl.check()
    await panel.getByRole('checkbox', { name: '启用风险通知', exact: true }).uncheck()
    await panel.getByRole('button', { name: '保存通知配置', exact: true }).click()
    await clearWebhookControl.waitFor({ state: 'hidden' })
    assert.equal(saves.at(-1).clear_webhook, true)
    assert.equal(saves.at(-1).clear_secret, false)
    assert.equal(webhookConfigured, false)
    assert.equal(await clearWebhookControl.count(), 0)
    if (mode === 'live') {
      await panel.getByText('尚未验证投递', { exact: true }).waitFor()
      assert.equal(await panel.getByRole('button', { name: '发送测试通知', exact: true }).isDisabled(), true)
    }
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `Page overflow at ${width}px`)
    assert.ok(await panel.evaluate(element => element.scrollWidth <= element.clientWidth + 1), `Panel overflow at ${width}px`)
    assert.deepEqual(errors, [])
    while (await page.getByRole('button', { name: '关闭提示', exact: true }).count()) await page.getByRole('button', { name: '关闭提示', exact: true }).first().click()
    await page.evaluate(() => scrollTo(0, 0))
    await page.screenshot({ path: path.join(output, `${width}-settings.png`), fullPage: false })
    const template = panel.getByRole('article', { name: '通知模板示例', exact: true })
    await template.scrollIntoViewIfNeeded()
    await template.screenshot({ path: path.join(output, `${width}-preview.png`) })
    console.log(`Risk notifications ${width}px passed: masked config, save, saved test, demo safety, status/history, retry, preview and layout.`)
    await context.close()
  }
} finally {
  await browser.close()
}
