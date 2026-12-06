/* Atom phone remote, listener (Personal - pedalboard-3, Claude Opus 5.5, 2026-12-06). NEED: Claude edits Ralph's G3 Atom through GigRig's
   own editor running on his iPhone. Safety: OFF at each load until he taps "Remote ON"; only messages signed with the pairing key kept on
   his phone (HMAC-SHA256; the phone makes the key itself and sends it to Claude sealed to Claude's public key, below, and Claude
   accepts it only when Ralph reads him the code his phone shows) run; a message older than 2 minutes or seen before is refused; only the named editor calls below run, each
   argument checked for type and range (no code is ever taken from a message); one command at a time; turning Remote OFF stops
   anything still queued; every result goes back signed. The channel names come from the key, so they
   are never in this file. Relay: ntfy.sh. */
(() => {
  const RELAY = 'https://ntfy.sh/';
  const MAX_AGE_MS = 120000;
  const EDITS = true;    // edits on (Codex r3); set false to make the page read-only again
  const b64u = {
    dec: s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0)),
    enc: b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
  };
  const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
  const te = new TextEncoder();
  const sleep = ms => new Promise(r => setTimeout(r, ms));

  // ---- the panel (fixed, top right; his on/off switch and a log of what ran)
  const box = document.createElement('div');
  box.style.cssText = 'position:fixed;right:8px;bottom:8px;z-index:2147483647;width:360px;max-height:40vh;overflow:auto;background:#111;color:#eee;font:13px ui-monospace,monospace;border:2px solid #555;border-radius:8px;padding:8px';
  const btn = document.createElement('button');
  btn.style.cssText = 'font:600 15px system-ui;padding:6px 12px;border-radius:6px;margin-bottom:6px';
  const logEl = document.createElement('div');
  const forget = document.createElement('a'); forget.textContent = 'forget pairing'; forget.href = '#';
  forget.style.cssText = 'color:#888;margin-left:10px;font-size:12px';
  forget.onclick = e => { e.preventDefault(); if (confirm('Forget the pairing with Claude on this phone?')) { localStorage.removeItem('pbremote.key'); localStorage.removeItem('pbremote.seen'); location.reload(); } };
  box.append(btn, forget, logEl); document.body.append(box);
  const log = t => { const d = document.createElement('div'); d.textContent = new Date().toLocaleTimeString() + ' ' + t; logEl.prepend(d); while (logEl.childNodes.length > 60) logEl.lastChild.remove(); };

  // Pairing: Claude's public key (P-256). Only Claude's machine holds the private half.
  const CLAUDE_PUB = 'BB9laeQoZwsFYze7OL_w_aEJD4d-jLFbxOe1ertJBc6SDvkZ78KN5sSgiROz_RkQ6HG53OXjAgWquE7DjgvNubU';
  async function pairTopic() { return 'pbpair' + hex(await crypto.subtle.digest('SHA-256', b64u.dec(CLAUDE_PUB))).slice(0, 40); }
  async function fingerprint(k) { const h = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...te.encode('fp:'), ...k])));
    const n = ((h[0] << 24 | h[1] << 16 | h[2] << 8 | h[3]) >>> 0) % 100000000; const t = String(n).padStart(8, '0'); return t.slice(0, 4) + ' ' + t.slice(4); }
  async function pair() {
    const k = crypto.getRandomValues(new Uint8Array(32));
    const eph = await crypto.subtle.generateKey({name: 'ECDH', namedCurve: 'P-256'}, true, ['deriveBits']);
    const pub = await crypto.subtle.importKey('raw', b64u.dec(CLAUDE_PUB), {name: 'ECDH', namedCurve: 'P-256'}, false, []);
    const bits = await crypto.subtle.deriveBits({name: 'ECDH', public: pub}, eph.privateKey, 256);
    const hk = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
    const aes = await crypto.subtle.deriveKey({name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: te.encode('pbremote pair v1')}, hk, {name: 'AES-GCM', length: 256}, false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv}, aes, k);
    const msg = {v: 1, epk: b64u.enc(await crypto.subtle.exportKey('raw', eph.publicKey)), iv: b64u.enc(iv), ct: b64u.enc(ct)};
    const r = await fetch(RELAY + await pairTopic(), {method: 'POST', body: JSON.stringify(msg)});
    if (!r.ok) throw 'relay ' + r.status;
    localStorage.setItem('pbremote.key', b64u.enc(k));
    localStorage.removeItem('pbremote.seen');
    return fingerprint(k);
  }
  const keyText = localStorage.getItem('pbremote.key');
  if (!keyText) {
    btn.textContent = 'Pair with Claude'; btn.style.background = '#0b5cad'; btn.style.color = '#fff';
    btn.onclick = async () => { btn.disabled = true; try { const fp = await pair(); btn.textContent = 'Paired: reload the page';
      log('Tell Claude this code: ' + fp + '. Then reload the page.'); } catch (e) { btn.disabled = false; log('pairing failed: ' + e); } };
    log('Not paired yet. Tap the button once.');
    return;
  }

  let key, cmdTopic, resTopic, on = false;
  const seen = new Set(JSON.parse(localStorage.getItem('pbremote.seen') || '[]'));
  const remember = id => { seen.add(id); const a = [...seen].slice(-300); localStorage.setItem('pbremote.seen', JSON.stringify(a)); };

  async function setup() {
    key = await crypto.subtle.importKey('raw', b64u.dec(keyText), {name: 'HMAC', hash: 'SHA-256'}, false, ['sign', 'verify']);
    const name = async label => 'pb' + hex(await crypto.subtle.sign('HMAC', key, te.encode('topic:' + label))).slice(0, 40);
    cmdTopic = await name('cmd'); resTopic = await name('res');
  }
  // Envelope: {b: the message as a JSON string, s: HMAC of exactly that string}. Nothing in b is read before s checks out.
  const seal = async o => { const b = JSON.stringify(o); return JSON.stringify({b, s: b64u.enc(await crypto.subtle.sign('HMAC', key, te.encode(b)))}); };
  const open_ = async raw => { try { const e = JSON.parse(raw); if (typeof e.b !== 'string' || typeof e.s !== 'string') return null;
    return (await crypto.subtle.verify('HMAC', key, b64u.dec(e.s), te.encode(e.b))) ? JSON.parse(e.b) : null; } catch (x) { return null; } };

  // ---- exact argument checks, one per call (Codex r1): every value is checked for type and range before the editor sees it
  const I = (x, lo, hi) => Number.isInteger(x) && x >= lo && x <= hi;
  const BOOL = x => typeof x === 'boolean';
  const ORD = x => I(x, 1, 2 * TWIN);
  const LOOP = x => [1, 3, 5, 7, 9, 11].includes(x);
  const STAGE = x => x === 'pre' || x === 'post';
  const NAME = x => typeof x === 'string' && /^[A-Za-z0-9 +#&'._-]{1,9}$/.test(x);
  const SONG = x => typeof x === 'string' && /^[A-Za-z0-9 +#&'._-]{0,10}$/.test(x);
  const ONEOF = list => x => list.includes(x);
  const PATCHK = {on: BOOL, type: ONEOF(['off', 'pcdn', 'ccdn', 'pcup', 'ccup', 'pcst', 'ccst', 'pcseq', 'ccseq', 'pcrem', 'ccrem', 'pcstn', 'ccstn']), ch: v => I(v, 1, 16), num: v => I(v, 0, 127), val: v => I(v, 0, 127)};
  const PATCH = x => !!x && typeof x === 'object' && !Array.isArray(x) && Object.getPrototypeOf(x) === Object.prototype &&
    Object.keys(x).length >= 1 && Object.keys(x).every(k => Object.hasOwn(PATCHK, k) && PATCHK[k](x[k]));
  const GLOBAL = (k, v) => (k === 'extBank' && BOOL(v)) || ((k === 'bankUp' || k === 'bankDn') && I(v, 0, TWIN)) || (k === 'numBanks' && I(v, Math.max(1, (S.global || {}).bankOffset | 0), 99));
  // name: [checks per argument, call]; the first argument of each is the preset (1-8, its 2nd press 9-16) unless noted
  const WRITE = {
    setLoopOn:     [[ORD, LOOP, BOOL],  (o, id, v) => setLoopOn(o, id, v)],
    setGainOn:     [[ORD, STAGE, BOOL], (o, w, v) => { if (!!S.gain[w].on === v) return 'same'; return setGainOn(o, w, v); }],
    gainLevel:     [[ORD, STAGE, x => I(x, 1, 42)], (o, w, l) => editOn(o, () => setGainReg(w, l))],
    setOutput:     [[ORD, x => I(x, 1, 2), BOOL], (o, n, v) => setOutput(o, n, v)],
    setAux:        [[ORD, BOOL],        (o, v) => { if (!!S.aux === v) return 'same'; return setAux(o, v); }],
    setRemote:     [[ORD, x => I(x, 1, 4), BOOL], (o, k, v) => setRemote(o, k, v)],
    setPresetName: [[ORD, NAME],        (o, n) => setPresetName(o, n)],
    setTuner:      [[ORD, ONEOF(['off', 'on', 'onmute'])], (o, k) => setTuner(o, k)],
    setMidiRow:    [[ORD, x => I(x, 1, 20), PATCH], (o, r, p) => setMidiRow(o, r, p)],
    setGlobal:     [[ONEOF(['extBank', 'bankUp', 'bankDn', 'numBanks']), x => true], (k, v) => { if (!GLOBAL(k, v)) throw 'bad value'; return setGlobal(k, v); }],
  };

  // ---- waiting for the unit (the same checks the Mac sessions used)
  const quiet = async ms => { const t0 = Date.now(); while (Date.now() - t0 < 20000) { if (!(G3ADAPTER.holding && G3ADAPTER.holding()) && !(G3ADAPTER.pending && G3ADAPTER.pending() > 0) && !(typeof bankBusy === 'function' && bankBusy()) && !BC.job) break; await sleep(60); } await sleep(ms); };
  const live = () => { if (DEVICE_ID !== 'atom') throw 'editor is not in Atom mode'; if (G3WIRE.connState() !== 'live') throw 'link ' + G3WIRE.connState(); };
  // what the unit itself last reported for the preset it is on (its own register stream), small enough for one relay message
  const now = () => { const r = Array.from(G3WIRE.pReg() || []);
    return {bank: curBank(), active: activeOrd(), name: String.fromCharCode(...r.slice(19, 28).filter(x => x > 31)).trim(),
            loops: [1, 2, 3, 4, 5, 6].filter(k => (S.byId[2 * k - 1] || {}).on), aux: !!S.aux,
            pre: S.gain.pre.on ? 1 + Math.round(S.gain.pre.level * 41) : 0, post: S.gain.post.on ? 1 + Math.round(S.gain.post.level * 41) : 0,
            tuner: ['off', 'on', '?', 'onmute'][((r[44] | 0) & 48) >> 4], midi: midiFor(activeOrd()).map((m, i) => m.on ? [i + 1, m.type, m.ch, m.num, m.val] : null).filter(Boolean),
            stomp: Object.keys(S.stomp || {}).filter(k => S.stomp[k]).map(Number), hidden: Object.keys(S.hidden || {}).filter(k => S.hidden[k]).map(Number)}; };
  const goTo = async o => { if (activeOrd() !== o) { if (!pressOrdinal(o)) throw 'press refused'; const t = Date.now(); while (Date.now() - t < 8000 && activeOrd() !== o) await sleep(80); await quiet(3000); }
    if (activeOrd() !== o) throw 'not on ' + o + ' (on ' + activeOrd() + ')'; };

  const RUN = {
    ping:  async () => ({conn: G3WIRE.connState(), device: DEVICE_ID, bank: curBank(), active: activeOrd()}),
    state: async () => { live(); return now(); },                                    // the preset the Atom is on
    bank:  async b => { if (!EDITS) throw 'switched off in this version'; live(); const top = songAnyBank() ? 99 : (S.bankCount || 99); if (!I(b, 1, top)) throw 'no bank ' + b + ' (banks 1-' + top + ')';
      if (curBank() !== b) { selectBank(b); const t0 = Date.now(); while (Date.now() - t0 < 20000 && !(curBank() === b && (G3ADAPTER.unitP() | 0) > 0)) await sleep(100); await quiet(4000); }
      if (curBank() !== b || !((G3ADAPTER.unitP() | 0) > 0)) throw 'the Atom did not confirm bank ' + b; return now(); },
    press: async o => { if (!EDITS) throw 'switched off in this version'; live(); if (!ORD(o)) throw 'bad preset'; await goTo(o); return now(); },
    // one edit. 'bank' is the bank Claude expects the Atom to be on; the edit runs only there. The answer is the unit's state after it:
    // Claude compares it with what he asked for ("done" alone proves nothing).
    edit:  async (bank, fn, ...args) => { if (!EDITS) throw 'edits are switched off in this version'; live(); if (curBank() !== bank) throw 'Atom is on bank ' + curBank() + ', not ' + bank;
      const w = Object.hasOwn(WRITE, fn) ? WRITE[fn] : null; if (!w) throw 'not allowed: ' + fn;
      if (args.length !== w[0].length || !w[0].every((chk, i) => chk(args[i]))) throw 'bad arguments for ' + fn;
      if (ORD === w[0][0]) { if (S.stomp[((args[0] - 1) % TWIN) + 1]) throw 'stompbox edits are not on the remote yet'; await goTo(args[0]); }
      if (!on || gen !== myGen) throw 'remote turned off';
      if (curBank() !== bank || (ORD === w[0][0] && activeOrd() !== args[0])) throw 'the Atom moved (bank ' + curBank() + ', preset ' + activeOrd() + ')';
      if (Date.now() - cmdTs > MAX_AGE_MS) throw 'too old by the time it could run';
      if ((G3ADAPTER.holding && G3ADAPTER.holding()) || (G3ADAPTER.pending && G3ADAPTER.pending() > 0)) throw 'the Atom is still answering; nothing sent';
      if ((G3ADAPTER.unitB() | 0) !== bank) throw 'the Atom itself reports bank ' + (G3ADAPTER.unitB() | 0) + ', not ' + bank + '; nothing sent';
      if (ORD === w[0][0] && (G3ADAPTER.unitP() | 0) !== args[0]) throw 'the Atom itself reports preset ' + (G3ADAPTER.unitP() | 0) + ', not ' + args[0] + '; nothing sent';
      const r = w[1](...args); if (r === false) throw 'the editor refused it';
      await quiet(2500);
      if (curBank() !== bank || (ORD === w[0][0] && activeOrd() !== args[0])) throw 'the Atom moved during the edit';
      return {same: r === 'same', sent: r !== 'same', after_unconfirmed: now()}; },
  };

  let busy = Promise.resolve(), gen = 0, myGen = 0, cmdTs = 0;
  function handle(raw, g) {   // one at a time, in arrival order: checks, then the run, all inside the queue; g = the ON period it arrived in
    busy = busy.then(async () => {
      if (typeof raw !== 'string' || raw.length > 3500) return;
      const o = await open_(raw);
      if (!o) { log('refused: not signed by Claude'); return; }
      if (o.v !== 1 || o.dir !== 'cmd' || typeof o.id !== 'string' || !/^[A-Za-z0-9_-]{8,40}$/.test(o.id) || typeof o.ts !== 'number' || !Array.isArray(o.args)) return;
      if (Math.abs(Date.now() - o.ts) > MAX_AGE_MS) { log('refused: too old'); return; }
      if (seen.has(o.id)) { log('refused: seen before'); return; }
      remember(o.id);
      if (!on || g !== gen) { await reply(o, false, 'remote is OFF on the phone'); return; }
      if (!Object.hasOwn(RUN, o.cmd) || o.args.length > 6) { await reply(o, false, 'not allowed'); return; }
      myGen = g; cmdTs = o.ts; log('run ' + o.cmd + ' ' + JSON.stringify(o.args).slice(0, 80));
      try { const out = await RUN[o.cmd](...o.args); log('ok ' + o.cmd); await reply(o, true, out); }
      catch (e) { log('error ' + o.cmd + ': ' + e); await reply(o, false, String(e)); }
    }).catch(e => log('queue: ' + e));
  }
  async function reply(c, ok, out) {
    const r = {v: 1, dir: 'res', id: c.id, ts: Date.now(), cmd: c.cmd, ok, out};
    let body = await seal(r); if (body.length > 3800) { r.ok = false; r.out = 'answer too large'; body = await seal(r); }
    try { const x = await fetch(RELAY + resTopic, {method: 'POST', body}); if (!x.ok) log('reply refused by relay: ' + x.status); }
    catch (e) { log('reply not sent: ' + e); }
  }
  // Listening: a WebSocket to the relay (iPhone browsers keep these well); if it keeps failing, ask every 6 s instead.
  let ws = null, pollT = 0, lastId = 'all', fails = 0, sweepT = 0;
  const got = new Set();   // relay message ids already taken (the WebSocket and the sweep can both bring one)
  const take = (m, g0) => { if (g0 !== gen) return; if (m && m.event === 'message' && typeof m.message === 'string' && !got.has(m.id)) { got.add(m.id); if (got.size > 500) got.delete(got.values().next().value); lastId = m.id || lastId; handle(m.message, g0); } };
  // a sweep every 10 s while ON, and at once when the page comes back: an iPhone can leave a paused page's WebSocket looking open
  const sweep = async () => { if (!on) return; const g0 = gen; try { const r = await fetch(RELAY + cmdTopic + '/json?poll=1&since=' + lastId);
      if (r.ok) for (const line of (await r.text()).split('\n')) { if (line.trim()) { try { take(JSON.parse(line), g0); } catch (e) {} } } } catch (e) {} };
  let since0 = 0;
  function start(fresh) {
    if (fresh || lastId === 'all' || !since0) { since0 = Math.floor(Date.now() / 1000) - 2; lastId = since0; }
    if (fails < 3) {
      try {
        const g0 = gen; ws = new WebSocket(RELAY.replace('https:', 'wss:') + cmdTopic + '/ws?since=' + lastId);
        ws.onopen = () => { fails = 0; log('relay: listening'); };
        ws.onmessage = ev => { try { take(JSON.parse(ev.data), g0); } catch (e) {} };
        ws.onclose = () => { ws = null; if (!on) return; fails++; log('relay: reconnecting (' + fails + ')'); setTimeout(() => { if (on && !ws && !pollT) start(); }, 2000); };
        return;
      } catch (e) { fails = 3; }
    }
    log('relay: checking every 6 s');
    const poll = async () => { if (!on) return; const g0 = gen;
      try { const r = await fetch(RELAY + cmdTopic + '/json?poll=1&since=' + lastId);
        for (const line of (await r.text()).split('\n')) { if (line.trim()) { try { take(JSON.parse(line), g0); } catch (e) {} } } } catch (e) { log('relay: ' + e); }
      if (g0 === gen && on) pollT = setTimeout(poll, 6000); };
    poll();
  }
  // iPhone pauses a page in the background: on return, reconnect at once and fetch what came meanwhile
  const back = () => { if (on) { log('back: catching up'); sweep(); fails = 0; stop(); start(); } };
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') back(); });
  window.addEventListener('pageshow', back); window.addEventListener('focus', back);
  function sweeps(onNow) { if (sweepT) { clearInterval(sweepT); sweepT = 0; } if (onNow) sweepT = setInterval(sweep, 10000); }
  function stop() { if (ws) { const w = ws; ws = null; w.onclose = null; w.onmessage = null; w.close(); } if (pollT) { clearTimeout(pollT); pollT = 0; } }
  function paint() { btn.textContent = on ? 'Remote ON (tap to stop)' : 'Remote OFF (tap to let Claude edit)'; btn.style.background = on ? '#1a7f37' : '#444'; btn.style.color = '#fff'; }
  btn.onclick = () => { on = !on; gen++; paint(); log(on ? 'remote on' : 'remote off'); sweeps(on); if (on) { fails = 0; stop(); start(true); } else stop(); };
  setup().then(() => { paint(); log('paired; remote is off until you tap it' + (EDITS ? '' : ' (this version only reads)')); }).catch(e => { btn.textContent = 'Remote: key error'; btn.disabled = true; log(String(e)); });
})();
