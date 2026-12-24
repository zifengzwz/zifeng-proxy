import dgram from 'node:dgram'

export function udpConfig(env){
  function flag(key){
    const value=env[key]??'true'
    if(!['true','false'].includes(value))throw Error(`${key} 必须为 true 或 false`)
    return value==='true'
  }
  function limit(key,fallback,max){
    const n=Number(env[key]??fallback)
    if(!Number.isInteger(n)||n<1||n>max)throw Error(`${key} 必须为 1–${max} 的整数`)
    return n
  }
  return {enabled:flag('UDP_ENABLED'),dns:flag('UDP_ALLOW_DNS'),quic:flag('UDP_ALLOW_QUIC'),
    timeout:1000*limit('UDP_TIMEOUT',60,3600),max:limit('UDP_MAX_SESSIONS',128,256),
    size:limit('UDP_MAX_PACKET_SIZE',8192,65507),rate:limit('UDP_MAX_PPS',500,10000)}
}
const denied=new Set([0,7,13,17,19,69,111,123,137,138,161,162,389,520,1900,3702,5353,11211])
export function allowed(port,config){
  return !denied.has(port)&&(port!==53||config.dns)&&(port!==443||config.quic)
}

// Each TLS association owns its connected UDP sockets. The kernel only accepts
// replies from the validated peer. Limits are shared across a device's tunnels.
export function udpRelay(config,resolve){
  const limits=new Map()
  let total=0
  return function associate(client,id,count,failed){
    const peers=new Map()
    const state=limits.get(id)||{sessions:0,peers:0,start:Date.now(),packets:0}
    if(state.sessions>=config.max)return client.destroy()
    state.sessions++;limits.set(id,state)
    function remove(key,socket){
      if(peers.get(key)!==socket)return
      peers.delete(key);state.peers--;total--;clearTimeout(socket.expiry);socket.close()
    }
    client.setTimeout(config.timeout)
    client.once('close',()=>{
      for(const [key,socket] of peers)remove(key,socket)
      if(!--state.sessions)limits.delete(id)
    })
    function permit(){
      const now=Date.now()
      if(now-state.start>=1000){state.start=now;state.packets=0}
      return ++state.packets<=config.rate
    }
    function peer(ip,port){
      const key=ip+':'+port
      if(peers.has(key)){
        const socket=peers.get(key);socket.expiry.refresh();return socket
      }
      if(total>=2048||state.peers>=config.max)throw Error('UDP session limit')
      const socket=dgram.createSocket('udp4')
      peers.set(key,socket);state.peers++;total++
      socket.expiry=setTimeout(()=>remove(key,socket),config.timeout).unref()
      socket.on('error',()=>remove(key,socket))
      socket.on('message',msg=>{
        if(client.destroyed||client.writableNeedDrain||msg.length>config.size||!permit())return
        socket.expiry.refresh()
        const head=Buffer.from([1,...ip.split('.').map(Number),port>>8,port&255,msg.length>>8,msg.length&255,13,10])
        client.write(Buffer.concat([head,msg]));count('down',msg.length)
      })
      socket.connect(port,ip)
      return socket
    }
    let buf=Buffer.alloc(0)
    async function consume(chunk){
      client.pause()
      try{
        buf=Buffer.concat([buf,chunk])
        // Trojan UDP frames: SOCKS address, port, length, CRLF, payload.
        while(buf.length>=2&&!client.destroyed){
          const type=buf[0],end=type===1?5:type===3?2+buf[1]:type===4?17:0
          if(!end)throw Error('UDP address')
          if(buf.length<end+6)break
          const port=buf.readUInt16BE(end),size=buf.readUInt16BE(end+2)
          if(size>config.size||buf.readUInt16BE(end+4)!==0x0d0a)throw Error('UDP frame')
          if(buf.length<end+6+size)break
          const frame=buf;buf=buf.subarray(end+6+size)
          if(!permit())throw Error('UDP rate limit')
          if(type===4||!allowed(port,config))continue
          const host=type===1?frame.subarray(1,5).join('.'):frame.toString('latin1',2,end)
          let ip
          try{ip=await resolve(host)}catch{continue}
          if(client.destroyed)return
          const socket=peer(ip,port)
          // A new dgram socket connects asynchronously. Also unblock on close.
          if(!socket.ready){
            await new Promise(done=>{socket.once('connect',()=>{socket.ready=true;done()});socket.once('close',done)})
          }
          if(client.destroyed)return
          if(!socket.ready||socket.getSendQueueSize()>262144)continue
          socket.send(frame.subarray(end+6,end+6+size),err=>{if(!err)count('up',size)})
        }
        if(!client.destroyed)client.resume()
      }catch(e){failed(e)}
    }
    client.on('data',consume);client.resume()
  }
}
