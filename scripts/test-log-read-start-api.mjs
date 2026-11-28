import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import net from 'node:net'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const binary = process.env.SITEADMIN_TEST_BINARY
assert.ok(binary, 'SITEADMIN_TEST_BINARY must point to the built backend')
const verificationRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '.runtime')
await mkdir(verificationRoot, { recursive: true })
const directory = await mkdtemp(path.join(verificationRoot, 'siteadmin-cutoff-api-'))
const listener = net.createServer()
await new Promise(resolve => listener.listen(0, '127.0.0.1', resolve))
const port = listener.address().port
await new Promise(resolve => listener.close(resolve))
const baseURL = `http://127.0.0.1:${port}`
const environment = {
  ...process.env, APP_MODE: 'demo', LISTEN_HOST: '127.0.0.1', PORT: String(port),
  DATA_DIR: directory, SITEADMIN_CONFIG_FILE: path.join(directory, 'connections.json'),
  IGNORE_SAVED_CONNECTIONS: 'false', SITEADMIN_COOKIE_SECURE: 'false',
  FINANCE_UPSTREAM: '', FINANCE_PROXY_SECRET: '', ADMIN_TOKEN: 'cutoff-fixture-only',
  MAIN_DB_DSN: '', LOG_DB_DSN: '', MANAGEMENT_DB_DSN: '', NEWAPI_UPSTREAM: '',
}
let child
let cookie = ''
let csrf = ''
async function start() {
  child = spawn(path.resolve(binary), [], { env: environment, windowsHide: true, stdio: 'ignore' })
  for (let attempt = 0; attempt < 100; attempt++) {
    if (child.exitCode != null) throw new Error('Isolated backend exited before readiness')
    try {
      const response = await fetch(`${baseURL}/api/health`)
      if (response.ok) return
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  throw new Error('Isolated backend did not start')
}
async function stop() {
  if (child && child.exitCode == null) {
    const exited = once(child, 'exit')
    child.kill()
    await exited
  }
}
async function request(route, body, method = body ? 'PUT' : 'GET') {
  const response = await fetch(`${baseURL}${route}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}), ...(csrf ? { 'X-CSRF-Token': csrf } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {}),
  })
  return { response, body: await response.json() }
}
async function login() {
  cookie = ''; csrf = ''
  const anonymous = await request('/api/auth/session')
  assert.equal(anonymous.response.status, 200)
  cookie = anonymous.response.headers.getSetCookie().map(value => value.split(';', 1)[0]).join('; ')
  csrf = anonymous.body.data.csrf_token
  const result = await request('/api/auth/login', { username: 'root', password: '123456' }, 'POST')
  assert.equal(result.response.status, 200)
  cookie = result.response.headers.getSetCookie().map(value => value.split(';', 1)[0]).join('; ')
  csrf = result.body.data.csrf_token
  assert.ok(cookie && csrf, 'Owner session must include cookie and CSRF')
}
try {
  await start()
  await login()
  const before = await request('/api/system/connections')
  assert.equal(before.body.data.log_read_start.locked, false)
  const locked = await request('/api/system/connections', { values: {}, log_read_start: { mode: 'now' } })
  assert.equal(locked.response.status, 200, locked.body.error || 'Cutoff lock failed')
  const floor = locked.body.data.log_read_start.start_time
  assert.ok(floor > 0 && locked.body.data.log_read_start.locked)
  const dashboard = await request('/api/dashboard?period=7d')
  assert.equal(dashboard.response.status, 200)
  assert.ok(JSON.stringify(dashboard.body).length > 100)
  const edit = await request('/api/system/connections', { values: {}, log_read_start: { mode: 'custom', start_time: floor - 100 } })
  assert.equal(edit.response.status, 400, 'A different cutoff must be rejected')
  const update = await request('/api/system/connections', { values: { NETWORK_HISTORY_COMPLETE: 'true' } })
  assert.equal(update.response.status, 200)
  assert.equal(update.body.data.log_read_start.start_time, floor)
  const disabledIP = await request('/api/ip/maintenance', { auto_update: false, interval_hours: 24, proxy_url: '', retention_days: 0 })
  assert.equal(disabledIP.response.status, 200)
  assert.equal(disabledIP.body.data.settings.auto_update, true)
  await stop()
  await start()
  await login()
  const restored = await request('/api/system/connections')
  assert.equal(restored.body.data.log_read_start.start_time, floor)
  assert.equal(restored.body.data.log_read_start.locked, true)
  console.log('Real cutoff API passed: owner auth, server-now lock, change rejection, ordinary save, forced IP and process restart.')
} finally {
  await stop()
  assert.equal(path.dirname(path.resolve(directory)), verificationRoot)
  assert.ok(path.basename(directory).startsWith('siteadmin-cutoff-api-'))
  await rm(directory, { recursive: true, force: true })
}
