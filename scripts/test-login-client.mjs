import assert from 'node:assert/strict'
import { describeLoginClient } from '../frontend/src/lib/login-client.ts'

const cases = [
  {
    name: 'Windows Edge',
    ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36 Edg/136.0.0.0',
    browser: 'Edge 136', os: 'Windows 10', device: 'desktop',
  },
  {
    name: 'Windows Chrome',
    ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36',
    browser: 'Chrome 136', os: 'Windows 10', device: 'desktop',
  },
  {
    name: 'iPhone Safari',
    ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1',
    browser: 'Mobile Safari 18', os: 'iOS 18.4', device: 'mobile', model: 'Apple iPhone',
  },
  {
    name: 'Android Chrome',
    ua: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36',
    browser: 'Chrome 136', os: 'Android 14', device: 'mobile', model: 'Google Pixel 8',
  },
  {
    name: 'Android WebView',
    ua: 'Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/UP1A.231005.007; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/136.0.0.0 Mobile Safari/537.36',
    browser: 'Chrome WebView 136', os: 'Android 14', device: 'mobile',
  },
  {
    name: 'iPhone WeChat',
    ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 MicroMessenger/8.0.58 NetType/WIFI Language/zh_CN',
    browser: 'WeChat 8', os: 'iOS 18.4', device: 'mobile',
  },
  {
    name: 'iPad Safari',
    ua: 'Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
    browser: 'Mobile Safari 17', os: 'iOS 17.5', device: 'tablet', model: 'Apple iPad',
  },
]

for (const item of cases) {
  const client = describeLoginClient(item.ua)
  assert.equal(client.browser, item.browser, item.name)
  assert.equal(client.os, item.os, item.name)
  assert.equal(client.deviceType, item.device, item.name)
  assert.equal(client.source, 'audit_user_agent')
  assert.equal(client.recognized, true)
  if (item.model) assert.equal(client.deviceName, item.model, item.name)
}

const nativePreferred = describeLoginClient(cases[2].ua, { browser: 'Chrome', platform: 'Windows' })
assert.equal(nativePreferred.browser, 'Mobile Safari 18', 'Native audit UA must take precedence over historical fields')
assert.equal(nativePreferred.os, 'iOS 18.4')

for (const missing of [undefined, '', ' \n ']) {
  const client = describeLoginClient(missing)
  assert.equal(client.source, 'missing')
  assert.equal(client.recognized, false)
  assert.equal(client.deviceType, 'unknown')
  assert.equal(client.deviceName, '未记录客户端')
}

const historical = describeLoginClient(undefined, { browser: 'Firefox', platform: 'Linux' })
assert.equal(historical.source, 'historical_fields')
assert.equal(historical.browser, 'Firefox')
assert.equal(historical.os, 'Linux')
assert.equal(historical.deviceType, 'unknown', 'Historical browser and platform do not establish a device class')

for (const unknownUA of ['SiteAdmin-OwnerLogin/1.0', 'curl/8.5.0', 'Mozilla/5.0', 'An unknown custom client']) {
  const client = describeLoginClient(unknownUA)
  assert.equal(client.source, 'audit_user_agent')
  assert.equal(client.recognized, false)
  assert.equal(client.deviceType, 'unknown')
  assert.ok(!client.browser.includes('Chrome'))
}

assert.equal(describeLoginClient('Chrome/136.0.0.0').deviceType, 'unknown',
  'A browser token without device or OS evidence must not be shown as a desktop')
const bounded = describeLoginClient('x'.repeat(1024) + ' ' + cases[2].ua)
assert.equal(bounded.recognized, false, 'Oversized audit UA must be parsed only within its bounded input')
assert.ok(Object.values(describeLoginClient(undefined, { browser: 'x'.repeat(500), platform: 'y'.repeat(500) }))
  .every(value => typeof value !== 'string' || value.length <= 100))

console.log('Login client display passed: 7 native browser/device families, historical fallback, unknown/missing UA, precedence and bounded input.')
