const endpoint = '/cgi-bin/u60-sms-bark'
const template = document.createElement('template')
template.innerHTML = `
<style>
  :host{display:block;font-family:inherit;color:rgb(var(--text))}
  *{box-sizing:border-box}
  details{background:rgb(var(--surface));border:1px solid rgb(var(--line)/.09);border-radius:16px;box-shadow:0 1px 3px rgb(var(--shadow)/.04)}
  summary{padding:14px 16px;display:flex;align-items:center;gap:8px;cursor:pointer;list-style:none;font-size:14px;font-weight:600}
  summary::-webkit-details-marker{display:none}
  summary::after{content:'';width:7px;height:7px;border-right:1.5px solid currentColor;border-bottom:1.5px solid currentColor;transform:rotate(45deg);margin-left:4px}
  details[open] summary::after{transform:rotate(225deg)}
  .state{margin-left:auto;color:rgb(var(--text-2));font-size:12px;font-weight:500}
  .state.enabled{color:rgb(var(--ok))}
  .body{padding:0 16px 14px} .actions{display:flex;flex-wrap:wrap;gap:8px}
  button,input{font:inherit;font-size:13px;border-radius:9px} button{background:rgb(var(--surface-2));color:rgb(var(--text));border:1px solid rgb(var(--line)/.12);cursor:pointer;padding:8px 12px;min-height:36px}
  button.primary{background:rgb(var(--accent));color:white;border-color:transparent}
  button:disabled{opacity:.45;cursor:default} button:focus-visible,input:focus-visible,summary:focus-visible{outline:2px solid rgb(var(--accent));outline-offset:2px}
  form,.confirm{margin-top:12px} label{display:block;margin:9px 0 4px;font-size:13px;font-weight:500} input{display:block;width:100%;max-width:460px;padding:8px 10px;background:rgb(var(--surface));color:rgb(var(--text));border:1px solid rgb(var(--line)/.2)}
  p{font-size:12px;color:rgb(var(--text-2));margin:8px 0;line-height:1.55} p:empty{display:none}
  .confirm{border-left:2px solid rgb(var(--accent));padding:2px 0 2px 10px}
  [hidden]{display:none!important}
</style>
<details>
  <summary>短信转发 · Bark<span class="state" role="status"></span></summary>
  <div class="body">
    <div class="actions">
      <button type="button" data-action="settings" aria-expanded="false" aria-controls="bark-settings">配对设置</button>
      <button type="button" data-action="refresh">刷新状态</button>
    </div>
    <form id="bark-settings" hidden autocomplete="off">
      <label for="bark-address">Bark 设备 Key 或推送地址</label>
      <input id="bark-address" type="text" inputmode="url" dir="ltr" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="512" required>
      <label for="bark-aes">AES256-GCM 加密密钥</label>
      <input id="bark-aes" type="password" autocomplete="new-password" spellcheck="false" minlength="32" maxlength="32">
      <p class="hint"></p>
      <div class="actions">
        <button type="submit" value="save">保存</button>
        <button type="submit" value="start" class="primary">保存并启动</button>
        <button type="button" data-action="test">测试通知</button>
        <button type="button" data-action="stop" hidden>关闭转发</button>
        <button type="button" data-action="close">取消</button>
      </div>
      <div class="confirm" hidden>
        <p></p>
        <div class="actions">
          <button type="button" data-action="confirm" class="primary">确认</button>
          <button type="button" data-action="back">返回设置</button>
        </div>
      </div>
    </form>
    <p class="feedback" role="status" aria-live="polite"></p>
  </div>
</details>`

async function request(payload) {
  const token = sessionStorage.getItem('zte_token')
  if (!token) throw new Error('请先登录 OpenUI')
  const headers = { Authorization: 'Bearer ' + token }
  const opts = { headers, cache:'no-store', credentials:'omit', redirect:'error', signal:AbortSignal.timeout(45000) }
  if (payload) {
    headers['Content-Type']='application/json'
    opts.method='POST'
    opts.body=JSON.stringify(payload)
  }
  const res=await fetch(endpoint, opts)
  let data
  try { data=await res.json() } catch { throw new Error('Bark 管理接口没有响应') }
  if (!res.ok || !data.ok) {
    const error = new Error(data.error || 'Bark 操作失败')
    if (data.data?.paired === true) error.savedState = data.data
    throw error
  }
  return data.data
}

function deviceKey(value) {
  let key=value.trim()
  if(key.includes('://')){
    const url=new URL(key)
    if(url.origin!=='https://api.day.app'||url.username||url.password)throw new Error('请输入 Bark 官方服务的推送地址')
    key=url.pathname.split('/')[1] || ''
  }
  if(!/^[A-Za-z0-9_-]{8,128}$/.test(key)) throw new Error('Bark 设备 Key 格式不正确')
  return key
}

async function pair(device,key,action) {
  await import('./nacl-fast.min.js')
  const nacl=window.nacl
  const peer=await request({action:'prepare'})
  const peerKey=Uint8Array.from(atob(peer.public),c=>c.charCodeAt(0))
  const ours=nacl.box.keyPair(), nonce=nacl.randomBytes(nacl.box.nonceLength)
  const settings = {device_key:device}
  if (key) settings.aes_key = key
  const data=new TextEncoder().encode(JSON.stringify(settings))
  const encrypted=nacl.box(data,nonce,peerKey,ours.secretKey)
  ours.secretKey.fill(0);data.fill(0)
  const b64=x=>btoa(String.fromCharCode(...x))
  return request({action,public:b64(ours.publicKey),nonce:b64(nonce),box:b64(encrypted)})
}

class BarkPanel extends HTMLElement {
  constructor() {
    super()
    const root = this.attachShadow({mode:'open'})
    root.append(template.content.cloneNode(true))
    this.form = root.querySelector('form')
    this.address = root.getElementById('bark-address')
    this.key = root.getElementById('bark-aes')
    this.badge = root.querySelector('.state')
    this.hint = root.querySelector('.hint')
    this.prompt = root.querySelector('.confirm')
    this.feedback = root.querySelector('.feedback')
    this.buttons = Object.fromEntries([...root.querySelectorAll('[data-action]')].map(b => [b.dataset.action, b]))
    this.busy = false
    this.pending = ''
    root.addEventListener('click', event => {
      const action = event.target.closest('button')?.dataset.action
      if (action && !this.busy) this.clickAction(action)
    })
    this.form.addEventListener('submit', event => {
      event.preventDefault()
      if (this.busy || this.pending) return
      try {
        const credentials = this.credentials()
        if (event.submitter?.value === 'start') this.ask('start')
        else this.save(credentials, false)
      } catch (error) {
        this.feedback.textContent = error.message
      }
    })
  }

  connectedCallback() { this.refresh() }
  disconnectedCallback() { this.showSettings(false) }

  credentials() {
    const device = deviceKey(this.address.value)
    const key = this.key.value
    if (!key && !this.state?.paired) throw new Error('首次配对需要填写加密密钥。')
    if (key && !/^[\x20-\x7e]{32}$/.test(key)) throw new Error('加密密钥需要 32 个可打印半角字符。')
    if (!key && this.state?.push_url && device === deviceKey(this.state.push_url)) return null
    return {device, key}
  }

  restoreFields() {
    this.form.reset()
    this.address.value = this.state?.push_url || ''
    this.key.value = ''
  }

  showSettings(open) {
    this.pending = ''
    this.prompt.hidden = true
    this.form.hidden = !open
    this.buttons.settings.setAttribute('aria-expanded', String(open))
    this.restoreFields()
    this.feedback.textContent = ''
    this.render()
  }

  render() {
    const state = this.state
    const active = state?.enabled === true
    this.badge.textContent = state ? (active ? '已启用' : '未启用') : ''
    this.badge.classList.toggle('enabled', active)
    this.badge.setAttribute('aria-busy', String(this.busy))
    for (const button of this.shadowRoot.querySelectorAll('button')) {
      button.disabled = this.busy || (!!this.pending && this.form.contains(button) && !this.prompt.contains(button))
    }
    this.buttons.settings.disabled = this.busy || !state
    this.buttons.test.disabled ||= !state?.paired
    this.buttons.stop.hidden = !active
    for (const field of [this.address, this.key]) {
      field.readOnly = active
      field.disabled = this.busy || !!this.pending
    }
    this.key.required = !state?.paired
    this.key.placeholder = state?.paired ? '********' : ''
    if (active) {
      this.hint.textContent = state.running === false
        ? '服务当前未运行，可点「保存并启动」重试。'
        : '如需更换配对，请先关闭转发。'
    } else {
      this.hint.textContent = state?.paired
        ? '密钥留空会沿用已保存的密钥。'
        : '使用 iPhone Bark「加密设置」中保存的 32 位半角密钥。'
    }
  }

  async perform(operation, restore = false) {
    if (this.busy) return
    this.busy = true
    this.feedback.textContent = ''
    this.render()
    try {
      const wasPristine = this.address.value === (this.state?.push_url || '') && !this.key.value
      this.state = await operation()
      if (restore || wasPristine || this.state.enabled || this.form.hidden) this.restoreFields()
    } catch (error) {
      if (error.savedState) {
        this.state = error.savedState
        this.restoreFields()
      }
      this.feedback.textContent = error.message || '操作未完成。'
    } finally {
      this.busy = false
      this.render()
    }
  }

  refresh() { return this.perform(() => request()) }

  save(credentials, start) {
    return this.perform(async () => {
      let state
      if (credentials) {
        state = await pair(credentials.device, credentials.key, start ? 'pair-start' : 'pair')
      } else if (start) {
        state = await request({action:'enable'})
      } else {
        state = await request()
      }
      this.feedback.textContent = start ? '转发已启用。' : credentials ? '配对已保存。' : '已沿用当前配对。'
      return state
    }, true)
  }

  ask(action) {
    this.pending = action
    this.prompt.querySelector('p').textContent = {
      start:'保存设置并启动转发？此后新收到的短信（含验证码）会发往配对的 iPhone，U60 重启后自动转发。',
      test:'向当前已保存配对的 iPhone 发送一条测试通知？',
      stop:'关闭短信转发及开机启动？'
    }[action]
    this.prompt.hidden = false
    this.feedback.textContent = ''
    this.render()
    this.buttons.confirm.focus()
  }

  clickAction(action) {
    if (action === 'settings' || action === 'close') {
      this.showSettings(action === 'settings' && this.form.hidden)
      if (this.form.hidden) this.buttons.settings.focus()
      return
    }
    if (action === 'refresh') {
      this.pending = ''
      this.prompt.hidden = true
      this.refresh()
      return
    }
    if (action === 'test' || action === 'stop') { this.ask(action); return }
    const pending = this.pending
    this.pending = ''
    this.prompt.hidden = true
    this.render()
    if (action === 'back') {
      const trigger = pending === 'start' ? this.form.querySelector('[value=start]') : this.buttons[pending]
      trigger?.focus()
    } else if (action === 'confirm' && pending === 'start') {
      try { this.save(this.credentials(), true) } catch (error) { this.feedback.textContent = error.message }
    } else if (action === 'confirm' && (pending === 'test' || pending === 'stop')) {
      this.perform(async () => {
        const state = await request({action:pending === 'test' ? 'test' : 'disable'})
        this.feedback.textContent = pending === 'test' ? 'Bark 已接受测试通知，请在 iPhone 查看。' : '已关闭转发。'
        return state
      })
    }
  }
}
if (!customElements.get('u60-bark-panel')) customElements.define('u60-bark-panel', BarkPanel)
