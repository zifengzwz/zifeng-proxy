import https from 'node:https'
import {readFileSync, mkdirSync} from 'node:fs'
import {DatabaseSync} from 'node:sqlite'
import {randomBytes,createHash,timingSafeEqual} from 'node:crypto'
import {parseEnv} from 'node:util'
import {pathToFileURL} from 'node:url'
import {makeProxy,digest} from './proxy.js'
import {createLogs,logConfig} from './logs.js'
import {udpConfig} from './udp.js'

const token=()=>randomBytes(32).toString('base64url')
const loginKey=(username,password)=>createHash('sha256').update(JSON.stringify([username,password])).digest()
const assets=new Map(['index.html','style.css','app.js'].map((file,i)=>[
  i?'/'+file:'/',[readFileSync(new URL('./public/'+file,import.meta.url)),['text/html','text/css','text/javascript'][i]]
]))
function check(ok,status=400,message='请求参数错误'){
  if(!ok)throw Object.assign(Error(message),{status})
}
export function configuration(env){
  const host=env.DOMAIN?.toLowerCase(),webPort=Number(env.WEB_PORT),port=Number(env.PROXY_PORT)
  const {ADMIN_PATH:slug,ADMIN_USERNAME:username,ADMIN_PASSWORD:password}=env
  check(host && host.length<=253 && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host),400,'DOMAIN 必须是域名，不含协议、端口或路径')
  check([webPort,port].every(p=>Number.isInteger(p)&&p>=1&&p<=65535)&&webPort!==port,400,'WEB_PORT、PROXY_PORT 必须是不同的有效端口')
  check(slug && /^[A-Za-z0-9_-]{8,128}$/.test(slug),400,'请设置 ADMIN_PATH：8–128 位字母、数字、短横线或下划线')
  check(username && username.trim()===username && /^[^\r\n]{1,64}$/.test(username),400,'请设置 ADMIN_USERNAME（1–64 字符）')
  check(password && /^[^\r\n]{12,128}$/.test(password) && password.trim(),400,'请设置 ADMIN_PASSWORD（12–128 字符）')
  return {host,webPort,port,origin:new URL(`https://${host}:${webPort}`).origin,prefix:'/'+slug,key:loginKey(username,password),logging:logConfig(env),udp:udpConfig(env)}
}
function subscription(format,secret,port,host,udp){
  if(format==='shadowrocket')return Buffer.from(`trojan://${secret}@${host}:${port}?security=tls&sni=${host}&allowInsecure=0&udp=${udp?1:0}#Zifeng`).toString('base64')
  check(format==='clash')
  return `mode: rule
proxies:
  - name: Zifeng
    type: trojan
    server: ${host}
    port: ${port}
    password: "${secret}"
    sni: ${host}
    skip-cert-verify: false
    udp: ${udp}
proxy-groups:
  - name: Proxy
    type: select
    proxies: [Zifeng, DIRECT]
rules:
  - DOMAIN,${host},DIRECT
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - MATCH,Proxy
`
}
function credentials(){
  const secret=token()
  return [token(),secret,digest(secret)]
}
function deviceName(value){
  check(typeof value==='string' && value.trim().length>0 && value.trim().length<=40 && !/[\x00-\x1f]/.test(value),400,'设备名称需要 1 至 40 个字符')
  return value.trim()
}
export function initialize(db){
  db.exec('PRAGMA journal_mode=WAL; BEGIN IMMEDIATE')
  try{
    const legacy=db.prepare('PRAGMA table_info(settings)').all().some(c=>c.name==='link')
    if(legacy)db.exec('ALTER TABLE devices RENAME TO legacy_ips; ALTER TABLE settings RENAME TO legacy_settings')
    db.exec(`CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1),hash TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE COLLATE NOCASE,
      link TEXT UNIQUE NOT NULL,secret TEXT NOT NULL,credential TEXT UNIQUE NOT NULL,
      enabled INTEGER DEFAULT 1,ip TEXT DEFAULT '',client TEXT DEFAULT '',up INTEGER DEFAULT 0,down INTEGER DEFAULT 0,last INTEGER DEFAULT 0);`)
    const columns=db.prepare('PRAGMA table_info(devices)').all().map(c=>c.name)
    for(const name of ['udpEnabled','udpUp','udpDown'])if(!columns.includes(name)){
      db.exec(`ALTER TABLE devices ADD COLUMN ${name} INTEGER NOT NULL DEFAULT ${name==='udpEnabled'?1:0}`)
    }
    if(legacy){
      db.exec('INSERT INTO settings SELECT id,hash FROM legacy_settings; DROP TABLE legacy_settings')
      db.prepare(`INSERT INTO devices(name,link,secret,credential,enabled,up,down,last)
        SELECT '旧版共享流量',?,?,?,0,SUM(up),SUM(down),COALESCE(MAX(last),0) FROM legacy_ips HAVING COUNT(*)>0`).run(...credentials())
    }
    db.exec('COMMIT')
  }catch(error){db.exec('ROLLBACK');throw error}
}
export async function createApp({certs,file,config,resolve}){
  const {host,port,origin,prefix,key:adminKey}=config
  const page=assets.get('/')[0].toString().replaceAll('{{ORIGIN}}',origin).replaceAll('{{PREFIX}}',prefix)
  const db=new DatabaseSync(file)
  initialize(db)
  const logs=createLogs(config.logging)
  const proxy=makeProxy({certs,db,resolve,log:logs.write,udp:config.udp})
  const sessions=new Map(), attempts=new Map()
  const ttl=12*3600
  const cookie=(sid='')=>`__Host-session=${sid}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${sid?ttl:0}`
  function limit(ip){
    const now=Date.now()
    for(const map of [sessions,attempts])for(const [key,item] of map)if(item.until<=now)map.delete(key)
    const item=attempts.get(ip)||{count:0,until:now+300000}
    check(++item.count<=10 && attempts.size<2000,429,'尝试次数过多，请稍后重试')
    attempts.set(ip,item)
  }
  const web=https.createServer({...certs,minVersion:'TLSv1.2',requestTimeout:15000},async(req,res)=>{
    const ip=req.socket.remoteAddress?.replace(/^::ffff:/,'')
    function send(value,type='application/json',code=200){
      res.writeHead(code,{'Content-Type':type+'; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"})
      res.end(typeof value==='object'&&!Buffer.isBuffer(value)?JSON.stringify(value):value)
    }
    try{
      const {pathname,searchParams}=new URL(req.url,origin)
      const get=req.method==='GET'
      if(get && pathname.startsWith('/sub/')){
        const ua=req.headers['user-agent']||''
        const client=/shadowrocket/i.test(ua)?'Shadowrocket':/clash|mihomo/i.test(ua)?'Clash':'未知'
        const format=searchParams.get('format')||(client==='Shadowrocket'?'shadowrocket':'clash')
        const d=db.prepare('SELECT id,name,secret,udpEnabled FROM devices WHERE link=? AND enabled=1').get(pathname.slice(5))
        check(d,404,'不存在')
        const content=subscription(format,d.secret,port,host,config.udp.enabled&&!!d.udpEnabled)
        proxy.flush()
        const usage=db.prepare('UPDATE devices SET client=? WHERE id=? RETURNING up,down').get(client,d.id)
        res.setHeader('Subscription-Userinfo',`upload=${usage.up}; download=${usage.down}`)
        logs.write('access','更新订阅',{ip,device:d.name,deviceId:d.id,detail:format})
        return send(content,'text/plain')
      }
      check(pathname===prefix||pathname.startsWith(prefix+'/'),404,'不存在')
      const path=pathname.slice(prefix.length)||'/'
      if(get && path==='/'){logs.write('access','访问管理页',{ip});return send(page,'text/html')}
      if(get && assets.has(path))return send(...assets.get(path))
      check(path.startsWith('/api/'),404,'不存在')
      let body={}
      if(!get){
        check(req.method==='POST'&&/^application\/json(?:;|$)/i.test(req.headers['content-type']||''),415)
        check(!req.headers.origin||req.headers.origin===origin,403)
        const chunks=[];let size=0
        for await(const chunk of req){size+=chunk.length;check(size<=4096,413);chunks.push(chunk)}
        try{body=JSON.parse(Buffer.concat(chunks).toString())}catch{check(false)}
        check(body&&typeof body==='object')
      }
      const sid=req.headers.cookie?.match(/(?:^|;\s*)__Host-session=([\w-]+)/)?.[1]
      const signedIn=sessions.get(sid)?.until>Date.now()
      if(!get && path==='/api/login'){
        limit(ip)
        const valid=timingSafeEqual(loginKey(body.username,body.password),adminKey)
        logs.write('access',valid?'登录成功':'登录失败',{ip},valid?'info':'warn')
        check(valid,401,'用户名或密码不正确')
        sessions.delete(sid)
        attempts.delete(ip)
        const key=token();sessions.set(key,{until:Date.now()+ttl*1000})
        res.setHeader('Set-Cookie',cookie(key))
        return send({ok:true})
      }
      check(signedIn,401,'请先登录')
      if(get && path==='/api/logs')return send(await logs.query(searchParams))
      if(get && path==='/api/me'){
        proxy.flush()
        const devices=db.prepare('SELECT id,name,ip,client,enabled,up,down,udpEnabled,udpUp,udpDown,last,link FROM devices ORDER BY id DESC').all()
          .map(({link,...d})=>({...d,url:`${origin}/sub/${link}`,enabled:!!d.enabled,udpEnabled:!!d.udpEnabled,online:proxy.online(d.id),udpOnline:proxy.udpOnline(d.id)}))
        const sum=k=>devices.reduce((n,d)=>n+d[k],0)
        return send({up:sum('up'),down:sum('down'),udpEnabled:config.udp.enabled,udpUp:sum('udpUp'),udpDown:sum('udpDown'),devices})
      }
      check(!get,405)
      if(path==='/api/logs/clear'){
        check(body.confirm===true);logs.clear(ip)
      }else if(path==='/api/logout'){
        logs.write('access','退出登录',{ip})
        sessions.delete(sid);res.setHeader('Set-Cookie',cookie())
      }else if(path==='/api/devices'){
        const result=db.prepare('INSERT INTO devices(name,link,secret,credential) VALUES(?,?,?,?) ON CONFLICT(name) DO NOTHING').run(deviceName(body.name),...credentials())
        check(result.changes,409,'设备名称已存在')
        logs.write('access','添加设备',{ip,device:body.name.trim(),deviceId:result.lastInsertRowid})
      }else if(path==='/api/device'){
        const {id,action}=body
        check(Number.isSafeInteger(id))
        check(db.prepare('SELECT id FROM devices WHERE id=?').get(id),404,'设备不存在')
        if(action==='udp'){
          check(typeof body.enabled==='boolean'&&config.udp.enabled)
          db.prepare('UPDATE devices SET udpEnabled=? WHERE id=?').run(Number(body.enabled),id)
          if(!body.enabled)proxy.disconnect(id,true)
        }else if(action==='rename'){
          check(db.prepare('UPDATE OR IGNORE devices SET name=? WHERE id=?').run(deviceName(body.name),id).changes,409,'设备名称已存在')
        }else{
          if(action==='rotate')db.prepare("UPDATE devices SET link=?,secret=?,credential=?,client='' WHERE id=?").run(...credentials(),id)
          else{check(action==='toggle');db.prepare('UPDATE devices SET enabled=1-enabled WHERE id=?').run(id)}
          proxy.disconnect(id)
        }
        const d=db.prepare('SELECT name,enabled FROM devices WHERE id=?').get(id)
        const event={udp:body.enabled?'启用 UDP':'禁用 UDP',rename:'重命名设备',rotate:'重置订阅',toggle:d.enabled?'启用设备':'禁用设备'}[action]
        logs.write('access',event,{ip,device:d.name,deviceId:id})
      }else check(false,404,'不存在')
      send({ok:true})
    }catch(e){
      if(e.status===429)logs.write('access','登录请求过于频繁',{ip},'warn')
      if(!e.status){logs.write('error','网页服务异常',{ip,detail:e.code||e.name},'error');console.error('Request failed:',e.code||e.name)}
      send({error:e.status?e.message:'服务异常'},'application/json',e.status||500)
    }
  })
  for(const [name,service] of [['HTTPS',web],['代理',proxy.server]]){
    service.on('listening',()=>logs.write('system',name+' 服务启动',{detail:`端口 ${service.address().port}`}))
    service.on('error',e=>{logs.write('error',name+' 监听异常',{detail:e.code},'error');logs.flush();throw e})
  }
  return {web,proxy,db,logs}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  const env=parseEnv(readFileSync('.env','utf8'))
  const config=configuration(env)
  mkdirSync('data',{recursive:true,mode:0o700})
  const certs={cert:readFileSync(env.TLS_CERT||'certs/fullchain.pem'),key:readFileSync(env.TLS_KEY||'certs/privkey.pem')}
  const {web,proxy,logs}=await createApp({certs,file:'data/panel.db',config})
  delete env.ADMIN_PASSWORD
  web.listen(config.webPort,()=>console.log('HTTPS:',config.origin))
  proxy.server.listen(config.port,()=>console.log('Trojan TCP:',config.port))
  process.on('uncaughtExceptionMonitor',e=>{logs.write('error','进程异常退出',{detail:e?.code||e?.name},'error');logs.flush()})
  for(const signal of ['SIGINT','SIGTERM'])process.once(signal,()=>{
    proxy.flush();logs.write('system','服务停止',{detail:signal});logs.close();process.exit(0)
  })
}
