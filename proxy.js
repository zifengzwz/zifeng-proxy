import tls from 'node:tls'
import net from 'node:net'
import {lookup} from 'node:dns/promises'
import {createHash} from 'node:crypto'
import {udpRelay} from './udp.js'

export const digest = password => createHash('sha224').update(password).digest('hex')

// Only dial validated, pinned public IPv4 addresses. No private DNS suffix search.
const blocked = new net.BlockList()
for (const range of ['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.88.99.0/24','192.168.0.0/16','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/3','168.63.129.16/32']) {
  const [ip,bits] = range.split('/')
  blocked.addSubnet(ip,Number(bits))
}
export async function resolvePublic(host) {
  if (!net.isIPv4(host) && !/^(?=.{1,253}$)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i.test(host)) throw Error('Invalid domain')
  const ip = net.isIPv4(host) ? host : (await lookup(host+'.',{family:4})).address
  if (!net.isIPv4(ip) || blocked.check(ip)) throw Error('Non-public destination')
  return ip
}

export function makeProxy({certs,db,udp,resolve=resolvePublic,log=()=>{}}) {
  const associate=udpRelay(udp,resolve)
  const auth=db.prepare('SELECT id,name,udpEnabled FROM devices WHERE credential=? AND enabled=1')
  const seen=db.prepare('UPDATE devices SET ip=?,last=? WHERE id=?')
  const record=db.prepare('UPDATE devices SET up=up+?,down=down+?,udpUp=udpUp+?,udpDown=udpDown+?,last=max(last,?) WHERE id=?')
  const active=new Map(), usage=new Map()
  function flush(){
    for(const [id,m] of usage) record.run(m.up,m.down,m.udpUp,m.udpDown,m.last,id)
    usage.clear()
  }
  const timer=setInterval(flush,2000)
  timer.unref()
  function disconnect(id,udpOnly=false){
    if(id===undefined){for(const key of active.keys())disconnect(key);return}
    const group=active.get(id)
    for(const socket of group || [])if(!udpOnly||socket.isUdp){socket.destroy();group.delete(socket)}
    if(!group?.size)active.delete(id)
    flush()
  }
  const server=tls.createServer({...certs,minVersion:'TLSv1.2',handshakeTimeout:10000}, client=>{
    let buf=Buffer.alloc(0), upstream, group
    const source=client.remoteAddress?.replace(/^::ffff:/,'')
    const stop=()=>{client.destroy();upstream?.destroy()}
    client.on('error',stop).on('close',()=>{group?.delete(client);upstream?.destroy()})
    client.setTimeout(10000,stop)
    client.on('data',parse)
    // Trojan CONNECT (1) or UDP ASSOCIATE (3); the latter may use a zero placeholder address.
    function parse(chunk){
      buf=Buffer.concat([buf,chunk])
      if(buf.length<61)return
      const isUdp=buf[58]===3
      if(buf.readUInt16BE(56)!==0x0d0a || (!isUdp&&buf[58]!==1) || ![1,3,4].includes(buf[59]))return stop()
      if(!isUdp&&buf[59]===4)return stop()
      const end=buf[59]===1?64:buf[59]===4?76:61+buf[60]
      if(buf.length<end+4)return
      const port=buf.readUInt16BE(end)
      if((!isUdp&&(!port||port===25)) || buf.readUInt16BE(end+2)!==0x0d0a)return stop()
      const device=auth.get(buf.toString('latin1',0,56))
      if(!device){log('proxy','代理认证失败',{ip:source},'warn');return stop()}
      if(isUdp&&(!udp.enabled||!device.udpEnabled))return stop()
      client.isUdp=isUdp
      const {id}=device
      group=active.get(id) || new Set()
      if(group.size>=256)return stop()
      seen.run(source,Date.now(),id)
      const fields={ip:source,device:device.name,deviceId:id},bytes={up:0,down:0}
      const protocol=isUdp?'UDP':'TCP'
      log('proxy','设备连接',{...fields,detail:protocol})
      client.once('close',()=>log('proxy','连接断开',{...fields,detail:`${protocol} · 上传 ${bytes.up} B · 下载 ${bytes.down} B`}))
      function failed(e){
        if(!client.destroyed)log('error','代理转发失败',{...fields,detail:protocol+' · '+(e.code||'地址或数据不可用')},'error')
        stop()
      }
      active.set(id,group); group.add(client)
      client.pause().off('data',parse)
      const target=buf[59]===1?buf.subarray(60,64).join('.'):buf.toString('latin1',61,end)
      const payload=buf.subarray(end+4)
      buf=null
      function count(key,n){
        bytes[key]+=n
        const m=usage.get(id)||{up:0,down:0,udpUp:0,udpDown:0}
        if(isUdp)m[key==='up'?'udpUp':'udpDown']+=n
        m[key]+=n; m.last=Date.now();usage.set(id,m)
      }
      if(isUdp){
        if(payload.length)client.unshift(payload)
        return associate(client,id,count,failed)
      }
      resolve(target).then(ip=>{
        if(client.destroyed)return
        upstream=net.connect({host:ip,port,family:4})
        upstream.on('error',failed).on('close',()=>client.end())
        upstream.once('connect',()=>{
          if(client.destroyed)return upstream.destroy()
          client.setTimeout(300000)
          if(payload.length)client.unshift(payload)
          client.on('data',b=>count('up',b.length))
          upstream.on('data',b=>count('down',b.length))
          client.pipe(upstream).pipe(client)
        })
      }).catch(failed)
    }
  })
  server.maxConnections=4096
  server.on('close',()=>{clearInterval(timer);flush()})
  return {server,flush,disconnect,online:id=>active.get(id)?.size||0,udpOnline:id=>Array.from(active.get(id)||[]).filter(c=>c.isUdp).length}
}
