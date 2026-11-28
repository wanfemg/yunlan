import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir } from 'node:fs/promises'
import path from 'node:path'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.PLAYWRIGHT_MODULE_PATH || 'playwright')
const baseURL = process.env.MODEL_USAGE_BASE_URL || 'http://127.0.0.1:5173'
const screenshots = path.resolve(process.env.MODEL_USAGE_SCREENSHOTS || '.runtime/model-usage')
const unit = 500000
const models = [
  { model: 'gemini-3.1-pro-preview', requests: 1512, quota: unit * 10, tokens: 100 },
  { model: 'claude-opus-4-5', requests: 1500, quota: unit * 20, tokens: 100 },
  { model: 'gemini-3-pro-image-preview-argon', requests: 797, quota: unit * 30, tokens: 100 },
  { model: 'gemini-3-flash-preview-argon', requests: 246, quota: unit * 40, tokens: 100 },
  { model: 'claude-sonnet-4-5-thinking', requests: 169, quota: unit * 50, tokens: 100 },
  { model: `vendor/${'long-model-segment-'.repeat(9)}preview`, requests: 100, quota: unit * 60, tokens: 100 },
  { model: 'qwen-3.5-plus', requests: 90, quota: unit * 70, tokens: 100 },
  { model: 'deepseek-v3.2', requests: 80, quota: unit * 80, tokens: 100 },
  { model: 'request-rare-expensive-model', requests: 1, quota: unit * 1000, tokens: 100 },
  { model: 'request-rare-second-expensive-model', requests: 2, quota: unit * 900, tokens: 100 },
]
const generated = '2026-11-29T00:00:00Z'
const fixture = {
  mode: 'demo', period: '7d', timezone: 'Asia/Shanghai', generated_at: generated,
  range: { start: '2026-11-22T00:00:00Z', end: generated }, quota_per_unit: unit,
  inventory: { total_users: 10, total_tokens: 20, active_tokens: 15, total_channels: 3, active_channels: 3, total_models: 10 },
  usage: { requests: 4497, successful_requests: 4400, failed_requests: 97, success_rate: 97.8, quota: unit * 2360, prompt_tokens: 800, completion_tokens: 200, active_users: 8, avg_duration_seconds: 1.2 },
  previous_usage: { requests: 4000, successful_requests: 3900, failed_requests: 100, success_rate: 97.5, quota: unit * 1000, prompt_tokens: 800, completion_tokens: 200, active_users: 8, avg_duration_seconds: 1 },
  trend: [], models, sources: [], warnings: [],
}
const expected = metric => [...models].sort((left, right) =>
  right[metric] - left[metric] || left.model.localeCompare(right.model),
).slice(0, 8)

await mkdir(screenshots, { recursive: true })
const browser = await chromium.launch({
  headless: true,
  ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE } : {}),
})
try {
  for (const width of [1440, 390, 320]) {
    const context = await browser.newContext({ viewport: { width, height: 1000 }, reducedMotion: 'reduce' })
    const page = await context.newPage()
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    await page.route('**/api/dashboard?*', route => {
      const period = new URL(route.request().url()).searchParams.get('period') || '7d'
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...fixture, period }) })
    })
    await page.goto(baseURL)
    await page.getByPlaceholder('输入站长账号').fill('root')
    await page.getByPlaceholder('输入登录密码').fill('123456')
    await page.getByRole('button', { name: '登录工作区' }).click()
    const card = page.locator('[aria-label="模型使用分布"]')
    await card.getByRole('button', { name: '按请求', exact: true }).waitFor()

    async function verify(metric) {
      const rows = card.locator('li[data-model-name]')
      await card.locator(`ol[data-model-metric="${metric}"]`).waitFor()
      assert.deepEqual(await rows.evaluateAll(items => items.map(item => item.dataset.modelName)), expected(metric).map(item => item.model))
      assert.deepEqual(await rows.evaluateAll(items => items.map(item => Number(item.dataset.modelValue))), expected(metric).map(item => item[metric]))
      assert.equal(await card.getByRole('button', { name: metric === 'requests' ? '按请求' : '按消耗', exact: true }).getAttribute('aria-pressed'), 'true')
      for (const [index, row] of expected(metric).entries()) {
        const item = rows.nth(index)
        assert.match(await item.getAttribute('title'), /请求数量：[^\n]+次\n消耗额度：/)
        assert.ok((await item.getAttribute('title')).startsWith(row.model + '\n'))
        const name = item.getByText(row.model, { exact: true })
        assert.equal(await name.textContent(), row.model)
        assert.ok(await name.evaluate(element => element.scrollWidth <= element.clientWidth + 1), `model name overflow at ${width}px`)
        const actualRatio = await item.locator('div[aria-hidden="true"] > div').evaluate(element => parseFloat(element.style.width))
        assert.ok(Math.abs(actualRatio - row[metric] / expected(metric)[0][metric] * 100) < 0.01)
      }
      assert.ok(await card.evaluate(element => element.scrollWidth <= element.clientWidth + 1), `chart overflow at ${width}px`)
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `page overflow at ${width}px`)
      const bounds = await card.boundingBox()
      assert.ok(bounds && bounds.x >= 0 && bounds.x + bounds.width <= width + 1)
      await card.screenshot({ path: path.join(screenshots, `${width}-${metric}.png`) })
    }

    await verify('requests')
    assert.match(await card.locator('li').first().innerText(), /1,512 次/)
    await card.getByRole('button', { name: '按消耗', exact: true }).click()
    await verify('quota')
    assert.match(await card.locator('li').first().innerText(), /1,000\.00/)
    await card.getByRole('button', { name: '按请求', exact: true }).click()
    await verify('requests')
    assert.deepEqual(errors, [])
    console.log(`Model usage chart verified at ${width}px: full names, request/spend top 8, values, bars, tooltip metadata and no overflow.`)
    await context.close()
  }
} finally {
  await browser.close()
}
