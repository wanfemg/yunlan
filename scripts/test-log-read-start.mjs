import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'

const modulePath = process.env.PLAYWRIGHT_MODULE_PATH
const { chromium } = modulePath
  ? await import(pathToFileURL(modulePath).href)
  : await import('playwright')
const baseURL = process.env.SITEADMIN_TEST_URL || 'http://127.0.0.1:5173'
const output = new URL('../.runtime/ui-verification/', import.meta.url)
await fs.mkdir(output, { recursive: true })
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.CHROME_EXECUTABLE || 'C:/Program Files/Google/Chrome/Application/chrome.exe',
})
try {
  for (const [width, mode] of [[1440, 'now'], [1440, 'custom'], [390, 'custom'], [320, 'custom']]) {
    const context = await browser.newContext({ viewport: { width, height: 1000 } })
    const page = await context.newPage()
    const now = Math.floor(Date.now() / 1000)
    const view = {
      values: { APP_MODE: 'demo', NETWORK_HISTORY_COMPLETE: 'false' }, secrets: {}, saved_at: 0,
      restart_required: false, active_mode: 'demo', checks: [], preview_isolated: true,
      integrations: { login_audit_configured: true, finance_configured: true, newapi_configured: false },
      log_read_start: { configured: false, start_time: 0, locked: false, timezone: 'Asia/Shanghai', server_now: now },
    }
    const saves = []
    await page.route('**/api/system/connections', async route => {
      if (route.request().method() === 'PUT') {
        const body = route.request().postDataJSON()
        saves.push(body)
        if (body.log_read_start) {
          view.log_read_start = {
            ...view.log_read_start, configured: true, locked: true,
            start_time: body.log_read_start.mode === 'now' ? now : body.log_read_start.start_time,
          }
        }
      }
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data: view }) })
    })
    await page.goto(baseURL)
    await page.getByPlaceholder('输入站长账号').fill('root')
    await page.getByPlaceholder('输入登录密码').fill('123456')
    await page.getByRole('button', { name: '登录工作区', exact: true }).click()
    await page.waitForURL(url => !url.pathname.includes('login'))
    await page.goto(`${baseURL}/system`)
    await page.getByRole('heading', { name: '系统连接', exact: true }).waitFor()
    let expected
    if (mode === 'custom') {
      await page.getByRole('combobox', { name: '日志开始时间方式' }).click()
      await page.getByRole('option', { name: '自定义时间', exact: true }).click()
      await page.getByLabel('自定义日志开始时间').fill('2026-01-02T03:04')
      expected = await page.getByLabel('自定义日志开始时间').evaluate(element => Math.floor(new Date(element.value).getTime() / 1000))
    }
    await page.getByRole('button', { name: '设定并锁定', exact: true }).click()
    await page.getByRole('dialog').waitFor()
    assert.equal(saves.length, 0, 'Opening confirmation must not save the irreversible setting')
    await page.getByRole('button', { name: '返回修改', exact: true }).click()
    assert.equal(saves.length, 0)
    await page.getByRole('button', { name: '设定并锁定', exact: true }).click()
    await page.getByRole('button', { name: '确认并永久锁定', exact: true }).click()
    await page.getByText('全局日志读取起点已锁定并生效，无法修改。', { exact: true }).waitFor()
    assert.equal(saves.length, 1)
    assert.equal(saves[0].log_read_start.mode, mode)
    assert.equal(saves[0].log_read_start.start_time, expected)
    assert.deepEqual(saves[0].values, {}, 'Locking the start must not overwrite unsaved connection fields')
    assert.equal(await page.getByLabel('自定义日志开始时间').count(), 0)
    assert.equal(await page.getByRole('button', { name: '设定并锁定', exact: true }).count(), 0)
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1)
    assert.equal(overflow, false, `System connections overflows at ${width}px`)
    await page.getByText('已锁定', { exact: true }).scrollIntoViewIfNeeded()
    await page.screenshot({ path: fileURLToPath(new URL(`log-read-start-${width}-${mode}.png`, output)), fullPage: false })
    await page.reload()
    await page.getByText('已锁定', { exact: true }).waitFor()
    assert.equal(await page.getByLabel('日志开始时间方式').count(), 0)
    await context.close()
  }
  console.log('Log read start UI passed: confirmation, cancellation, immutable state, reload, isolated save and desktop/mobile layout.')
} finally {
  await browser.close()
}
