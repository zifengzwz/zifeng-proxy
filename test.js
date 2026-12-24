import test from 'node:test'
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {readFileSync,mkdtempSync,rmSync,writeFileSync,readdirSync,statSync} from 'node:fs'
import {createLogs,logConfig} from './logs.js'
import {execFileSync} from 'node:child_process'
import {resolve} from 'node:path'
import net from 'node:net'
import dgram from 'node:dgram'
import {allowed,udpConfig} from './udp.js'
import tls from 'node:tls'
import https from 'node:https'
import {createApp,initialize,configuration} from './server.js'
import {DatabaseSync} from 'node:sqlite'
import {digest,resolvePublic} from './proxy.js'

function fixture(dir){
  const options={cwd:dir,stdio:'inherit'}
  if(process.platform==='win32'){
    execFileSync('powershell.exe',['-NoProfile','-Command',`$ErrorActionPreference='Stop';
      $key=[System.Security.Cryptography.RSA]::Create(2048);
      $req=[System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=localhost',$key,[System.Security.Cryptography.HashAlgorithmName]::SHA256,[System.Security.Cryptography.RSASignaturePadding]::Pkcs1);
      $cert=$req.CreateSelfSigned([datetimeoffset]::Now.AddMinutes(-1),[datetimeoffset]::Now.AddDays(1));
      [IO.File]::WriteAllBytes('test.pfx',$cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx,'local'))`],options)
    return {pfx:readFileSync(dir+'/test.pfx'),passphrase:'local'}
  }
  execFileSync('openssl',['req','-x509','-nodes','-newkey','rsa:2048','-subj','/CN=localhost','-keyout','key','-out','cert','-days','1'],options)
  return {cert:readFileSync(dir+'/cert'),key:readFileSync(dir+'/key')}
}
async function listen(server){server.listen(0,'127.0.0.1');await once(server,'listening');return server.address().port}
test('legacy migration preserves totals and retires shared credentials',()=>{
  const db=new DatabaseSync(':memory:')
  db.exec(`CREATE TABLE settings(id,hash,link,secret,enabled); INSERT INTO settings VALUES(1,'hash','old','expired',1);
    CREATE TABLE devices(id,ip,up,down,last); INSERT INTO devices VALUES(1,'a',10,2,5),(2,'b',3,7,10)`)
  initialize(db);initialize(db)
  assert.equal(db.prepare('SELECT hash FROM settings').get().hash,'hash')
  const rows=db.prepare('SELECT * FROM devices').all()
  assert.equal(rows.length,1);assert.equal(rows[0].enabled,0);assert.equal(rows[0].up,13);assert.equal(rows[0].down,9)
  assert.notEqual(rows[0].secret,'expired');assert.notEqual(rows[0].link,'old');db.close()
})
test('public destination guard',async()=>{
  for(const ip of ['127.0.0.1','169.254.169.254','192.168.1.1','::1','localhost'])await assert.rejects(resolvePublic(ip))
  assert.equal(await resolvePublic('1.1.1.1'),'1.1.1.1')
})
const username='panel-test',password='local-test-password',prefix='/secret-path_123'
const env={DOMAIN:'panel.example.org',WEB_PORT:'9443',PROXY_PORT:'8389',ADMIN_PATH:prefix.slice(1),ADMIN_USERNAME:username,ADMIN_PASSWORD:password}
test('reject unsafe or incomplete settings',()=>{
  for(const invalid of [{DOMAIN:'bad/url'},{WEB_PORT:'8389'},{PROXY_PORT:'0'},{ADMIN_PATH:''},{ADMIN_PATH:'../panel'},{ADMIN_USERNAME:''},{ADMIN_PASSWORD:'short'}])assert.throws(()=>configuration({...env,...invalid}))
})
test('log retention, byte rotation, filtering, clear scope and disabled mode',async t=>{
  const dir=mkdtempSync(resolve('.test-'))
  t.after(()=>rmSync(dir,{recursive:true,force:true}))
  writeFileSync(dir+'/system-2000-01-01.1.log','expired')
  writeFileSync(dir+'/other.log','keep')
  const options={...logConfig({LOG_DIR:dir,LOG_LEVEL:'warn'}),maxSize:500}
  assert.throws(()=>logConfig({LOG_RETENTION_DAYS:'-1'}))
  const logs=createLogs(options)
  assert.deepEqual(readdirSync(dir),['other.log'])
  logs.write('access','忽略')
  for(let i=0;i<220;i++)logs.write('error','异常'+i,{ip:'127.0.0.1'},'error')
  const result=await logs.query(new URLSearchParams())
  assert.equal(result.entries.length,200);assert.equal(result.entries[0].event,'异常219')
  assert.ok(readdirSync(dir).length>2)
  for(const f of readdirSync(dir)){assert.ok(!f.startsWith('access'));assert.ok(statSync(dir+'/'+f).size<=500)}
  logs.clear('127.0.0.1');logs.close()
  assert.equal(readFileSync(dir+'/other.log','utf8'),'keep')
  const off=createLogs({...options,enabled:false});off.write('error','关闭',{},'error');off.close()
  assert.equal((await off.query(new URLSearchParams())).entries.length,0)
})
test('UDP policy and bounds',()=>{
  const cfg=udpConfig({UDP_ALLOW_DNS:'false',UDP_ALLOW_QUIC:'false'})
  for(const port of [0,53,123,443,1900,11211])assert.equal(allowed(port,cfg),false)
  assert.equal(allowed(443,udpConfig({})),true)
  assert.throws(()=>udpConfig({UDP_MAX_SESSIONS:'-1'}))
  assert.throws(()=>udpConfig({UDP_ENABLED:'yes'}))
})
test('HTTPS, subscriptions, TCP and UDP relay, counters and revocation',{timeout:20000},async t=>{
  const dir=mkdtempSync(resolve('.test-'))
  const certs=fixture(dir),config=configuration({...env,LOG_DIR:dir+'/logs'})
  const echo=net.createServer(s=>s.on('error',()=>{}).pipe(s))
  const dest=await listen(echo)
  const datagrams=dgram.createSocket('udp4')
  datagrams.on('message',(msg,r)=>datagrams.send(msg,r.port,r.address))
  datagrams.bind(0,'127.0.0.1');await once(datagrams,'listening')
  const udpPort=datagrams.address().port
  const {web,proxy,db,logs}=await createApp({certs,file:':memory:',config,resolve:async host=>{assert.equal(host,'example.org');return '127.0.0.1'}})
  const port=await listen(web), relay=await listen(proxy.server)
  t.after(()=>{proxy.disconnect();web.close();proxy.server.close();echo.close();datagrams.close();db.close();logs.close();rmSync(dir,{recursive:true,force:true})})
  let cookie=''
  function raw(path,data,expected=200,ua='Clash'){
    return new Promise((ok,fail)=>{
      const req=https.request({host:'127.0.0.1',port,path,agent:false,rejectUnauthorized:false,method:data?'POST':'GET',headers:{cookie,Origin:config.origin,'User-Agent':ua,'Content-Type':'application/json'}},res=>{
        let text='';res.setEncoding('utf8');res.on('data',v=>text+=v);res.on('end',()=>{
          if(res.statusCode!==expected)return fail(Error(`${res.statusCode}: ${text}`))
          if(res.headers['set-cookie'])cookie=res.headers['set-cookie'][0].split(';')[0]
          if(path.startsWith(prefix+'/api/')&&!text)return fail(Error('Empty response: '+path+' '+expected))
          ok(path.startsWith(prefix+'/api/')?JSON.parse(text):text)
        })
      });req.on('error',fail);req.end(data?JSON.stringify(data):undefined)
    })
  }
  const request=(path,...args)=>raw(path.startsWith('/sub/')?path:prefix+path,...args)
  const me=()=>request('/api/me')
  for(const wrong of ['/','/app.js','/style.css','/api/me',prefix+'other/'])await raw(wrong,null,404)
  await raw('/api/login',{username,password},404)
  const html=await raw(prefix)
  assert.match(html,/子峰代理/);assert.equal(html,await request('/'))
  assert.ok(html.includes(prefix+'/app.js')&&html.includes('name="username"')&&!html.includes(password))
  await request('/app.js');await request('/style.css')
  await request('/api/me',null,401)
  await request('/api/logs',null,401);await request('/api/logs/clear',{confirm:true},401)
  await request('/api/login',{password},401)
  await request('/api/login',{username:'wrong',password},401)
  await request('/api/login',{username,password})
  await request('/api/devices',{name:'   '},400)
  await request('/api/devices',{name:'手机'})
  await request('/api/devices',{name:'手机'},409)
  await request('/api/devices',{name:'电脑'})
  const [pc,phone]=(await me()).devices
  assert.ok(phone.url.startsWith('https://panel.example.org:9443/sub/'));assert.ok(!phone.url.includes(prefix))
  const path=new URL(phone.url).pathname
  const other=new URL(pc.url).pathname
  assert.notEqual(path,other)
  const otherSecret=(await request(other)).match(/password: "([^"]+)"/)[1]
  const yaml=await request(path),secret=yaml.match(/password: "([^"]+)"/)[1]
  assert.ok(yaml.includes('server: panel.example.org')&&yaml.includes('port: 8389'))
  assert.ok(Buffer.from(await request(path,null,200,'Shadowrocket'),'base64').toString().startsWith(`trojan://${secret}@panel.example.org:8389`))
  assert.notEqual(secret,otherSecret)
  async function connect(key=secret){
    const c=tls.connect({host:'127.0.0.1',port:relay,rejectUnauthorized:false})
    await once(c,'secureConnect')
    c.write(digest(key)+'\r\n')
    c.write(Buffer.concat([Buffer.from([1,3,11]),Buffer.from('example.org'),Buffer.from([dest>>8,dest&255,13,10]),Buffer.from('hello')]))
    return c
  }
  const c=await connect()
  assert.equal(String((await once(c,'data'))[0]),'hello')
  const second=await connect(otherSecret)
  assert.equal(String((await once(second,'data'))[0]),'hello')
  const info=await me();assert.equal(info.up,10);assert.equal(info.down,10)
  for(const d of info.devices){assert.equal(d.online,1);assert.equal(d.up,5);assert.equal(d.down,5);assert.equal(d.ip,'127.0.0.1')}
  assert.equal(info.devices[1].client,'Shadowrocket')
  assert.ok(yaml.includes('udp: true'))
  async function tunnel(){
    const s=tls.connect({host:'127.0.0.1',port:relay,rejectUnauthorized:false})
    await once(s,'secureConnect')
    s.write(Buffer.concat([Buffer.from(digest(secret)+'\r\n'),Buffer.from([3,1,0,0,0,0,0,0,13,10])]))
    return s
  }
  const udp=await tunnel()
  const packet=Buffer.concat([Buffer.from([3,11]),Buffer.from('example.org'),Buffer.from([udpPort>>8,udpPort&255,0,4,13,10]),Buffer.from('ping')])
  const reply=Buffer.concat([Buffer.from([1,127,0,0,1,udpPort>>8,udpPort&255,0,4,13,10]),Buffer.from('ping')])
  let output=Buffer.alloc(0)
  const received=new Promise(done=>udp.on('data',chunk=>{output=Buffer.concat([output,chunk]);if(output.length>=2*reply.length)done()}))
  udp.write(packet.subarray(0,8));udp.write(Buffer.concat([packet.subarray(8),packet]))
  await received;assert.deepEqual(output,Buffer.concat([reply,reply]))
  const usage=await me();assert.equal(usage.udpUp,8);assert.equal(usage.udpDown,8);assert.equal(usage.down,18)
  assert.equal(usage.devices[1].udpOnline,1);assert.equal(usage.devices[0].udpUp,0)
  const setUDP=enabled=>request('/api/device',{id:phone.id,action:'udp',enabled})
  const udpClosed=once(udp,'close');await setUDP(false);await udpClosed
  assert.equal((await me()).devices[1].online,1);assert.ok((await request(path)).includes('udp: false'))
  assert.ok((await request(other)).includes('udp: true'))
  await once(await tunnel(),'close');await setUDP(true)
  config.udp.enabled=false;await once(await tunnel(),'close');assert.ok((await request(path)).includes('udp: false'));config.udp.enabled=true
  const malformed=await tunnel();malformed.write(Buffer.from([1,1,1,1,1,0,53,255,255,13,10]));await once(malformed,'close')
  config.udp.timeout=150
  const idle=await tunnel();await once(idle,'close');config.udp.timeout=60000
  const activeUDP=await tunnel();activeUDP.write(packet);await once(activeUDP,'data')
  const revoked=once(activeUDP,'close')
  const action=(action,name)=>request('/api/device',{id:phone.id,action,name})
  await action('rename','我的手机');assert.equal((await me()).devices[1].name,'我的手机')
  const closed=once(c,'close'),toggle=()=>action('toggle')
  await toggle();await closed;await revoked
  await request(path,null,404);await once(await connect(),'close');await toggle()
  const resumed=await connect();await once(resumed,'data');const ended=once(resumed,'close')
  await action('rotate');await ended;await request(path,null,404);await once(await connect(),'close')
  const replacement=new URL((await me()).devices[1].url).pathname
  assert.notEqual(replacement,path);assert.ok(!(await request(replacement)).includes(secret))
  second.write('still here');assert.equal(String((await once(second,'data'))[0]),'still here')
  assert.equal((await me()).devices[0].down,15);second.destroy()
  await request('/api/password',{password,next:'another-test-password'},404)
  const {entries}=await request('/api/logs')
  for(const event of ['登录成功','登录失败','更新订阅','连接断开','代理认证失败','重置订阅'])assert.ok(entries.some(e=>e.event===event),event)
  for(const value of [password,username,secret,otherSecret,path,prefix,'example.org'])assert.ok(!JSON.stringify(entries).includes(value))
  const matches=await request('/api/logs?type=proxy&device='+encodeURIComponent('手机')+'&ip=127.0.0.1')
  assert.ok(matches.entries.length&&matches.entries.every(e=>e.deviceId===phone.id&&e.type==='proxy'))
  assert.equal((await request('/api/logs?to=1')).entries.length,0)
  await request('/api/logs?from=2&to=1',null,400)
  await request('/api/logs/clear',{},400);await request('/api/logs/clear',{confirm:true})
  assert.deepEqual((await request('/api/logs')).entries.map(e=>e.event),['管理员清空日志'])
  assert.equal((await me()).devices.length,2)
  await request('/api/logout',{});await request('/api/me',null,401)
  await request('/api/login',{username,password:'another-test-password'},401);await request('/api/login',{username,password})
})
