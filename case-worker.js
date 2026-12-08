const vault = {"url":"/case-vault/dc78abb4e379d3e270e2c180.bin","salt":[163,111,229,132,193,192,251,127,17,14,128,208,119,162,203,139],"nonce":[195,251,24,211,221,38,105,42,107,136,248,128],"iterations":600000,"routes":["/bazar","/bazar/subscription","/bazar/school","/bazar/design-system"]}
function isPrivateMedia(pathname) {
  return /^\/images\/(?:bazar-(?:design-system|school|subscription)\/|case-art\/(?:analyst|school|design-system)-|related\/(?:analyst|school|design-system)-)/.test(pathname)
}
// The build prepends the public vault parameters. Only ciphertext is downloaded.
const sessionLength = 8 * 60 * 60 * 1000
const types = { html: 'text/html; charset=utf-8', js: 'text/javascript', css: 'text/css', webp: 'image/webp', png: 'image/png', svg: 'image/svg+xml', woff: 'font/woff', woff2: 'font/woff2' }
let database
let active
let encrypted

function openDatabase() {
  if (!database) database = new Promise((resolve, reject) => {
    const request = indexedDB.open('bazar-access', 1)
    request.onupgradeneeded = () => request.result.createObjectStore('session')
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  }).catch(error => { database = null; throw error })
  return database
}

async function savedSession(value) {
  const db = await openDatabase()
  return new Promise((resolve, reject) => {
    const tx = db.transaction('session', value ? 'readwrite' : 'readonly')
    const store = tx.objectStore('session')
    const request = value ? store.put(value, 'access') : store.get('access')
    tx.oncomplete = () => resolve(request.result)
    tx.onabort = () => reject(tx.error)
    tx.onerror = () => reject(tx.error)
  })
}

async function packet() {
  if (!encrypted) encrypted = fetch(vault.url).then(response => {
    if (!response.ok) throw Error('Case download failed')
    return response.arrayBuffer()
  }).catch(error => { encrypted = null; throw error })
  return encrypted
}

async function decrypt(key) {
  const bytes = await packet()
  const clear = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(vault.nonce) }, key, bytes)
  const stream = new Blob([clear]).stream().pipeThrough(new DecompressionStream('gzip'))
  return new Response(stream).json()
}

async function unlock(password) {
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey'])
  const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: new Uint8Array(vault.salt), iterations: vault.iterations, hash: 'SHA-256' }, material, { name: 'AES-GCM', length: 256 }, false, ['decrypt'])
  let files
  try { files = await decrypt(key) } catch (error) {
    if (error.name === 'OperationError') return { status: 401 }
    throw error
  }
  const session = { key, revision: vault.url, expires: Date.now() + sessionLength }
  await savedSession(session)
  active = { ...session, files: Promise.resolve(files) }
  return { status: 200 }
}

async function session() {
  if (active && active.expires > Date.now()) return active
  active = null
  const saved = await savedSession()
  if (!saved || saved.revision !== vault.url || saved.expires <= Date.now()) return null
  active = { ...saved, files: null }
  return active
}

self.addEventListener('install', event => event.waitUntil(self.skipWaiting()))
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()))
self.addEventListener('message', event => {
  const port = event.ports[0]
  if (!port || event.source?.url && new URL(event.source.url).origin !== self.location.origin) return
  event.waitUntil((async () => {
    if (event.data?.type === 'unlock') return unlock(event.data.password)
    if (event.data?.type === 'status') return { authenticated: Boolean(await session()) }
    return { status: 400 }
  })().then(answer => port.postMessage(answer), () => port.postMessage({ status: 503 })))
})

async function serve(request, pathname, navigation) {
  const auth = await session()
  if (!auth) {
    if (navigation) return Response.redirect(new URL('/access?next=' + encodeURIComponent(pathname), self.location.origin))
    return new Response(null, { status: 401 })
  }
  if (!auth.files) auth.files = decrypt(auth.key).catch(error => { auth.files = null; throw error })
  const file = navigation ? '/index.html' : pathname
  const encoded = (await auth.files)[file]
  if (!encoded) return new Response(null, { status: 404 })
  const bytes = Uint8Array.from(atob(encoded), c => c.charCodeAt(0))
  return new Response(bytes, { headers: { 'Content-Type': types[file.split('.').pop()] || 'application/octet-stream', 'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff' } })
}

self.addEventListener('fetch', event => {
  const url = new URL(event.request.url)
  if (url.origin !== self.location.origin || event.request.method !== 'GET') return
  const pathname = url.pathname.replace(/\/+$/, '')
  const navigation = event.request.mode === 'navigate' && vault.routes.includes(pathname)
  if (!navigation && !pathname.startsWith('/nda-assets/') && !isPrivateMedia(pathname)) return
  event.respondWith(serve(event.request, pathname, navigation).catch(() => new Response(null, { status: 503 })))
})
