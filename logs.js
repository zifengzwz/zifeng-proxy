import {appendFileSync, mkdirSync, readdirSync, statSync, unlinkSync} from 'node:fs'
import {open} from 'node:fs/promises'
import {join,resolve} from 'node:path'

const types=['system','access','proxy','error'], levels=['info','warn','error']
const pattern=/^(system|access|proxy|error)-(\d{4}-\d\d-\d\d)(?:\.(\d+))?\.log$/
const day=time=>new Date(time).toISOString().slice(0,10)
export function logConfig(env){
  const {LOG_ENABLED='true',LOG_DIR='logs',LOG_LEVEL='info'}=env
  function number(key,fallback,max){
    const n=Number(env[key]??fallback)
    if(!Number.isInteger(n)||n<1||n>max)throw Error(`${key} 必须为 1–${max} 的整数`)
    return n
  }
  if(!['true','false'].includes(LOG_ENABLED)||!LOG_DIR.trim()||!levels.includes(LOG_LEVEL))throw Error('检查 LOG_ENABLED、LOG_DIR、LOG_LEVEL 配置')
  return {enabled:LOG_ENABLED==='true',dir:resolve(LOG_DIR),level:LOG_LEVEL,retention:number('LOG_RETENTION_DAYS',7,365),maxSize:number('LOG_MAX_SIZE_MB',20,512)*1024*1024}
}

// Read backwards in bounded chunks, including lines split across UTF-8 boundaries.
async function* reverseLines(path){
  let file
  try{
    file=await open(path,'r')
    let end=(await file.stat()).size,tail=Buffer.alloc(0)
    while(end>0){
      const size=Math.min(end,65536),chunk=Buffer.alloc(size)
      end-=size
      const {bytesRead}=await file.read(chunk,0,size,end)
      const data=Buffer.concat([chunk.subarray(0,bytesRead),tail])
      let right=data.length
      for(let i=right-1;i>=0;i--)if(data[i]===10){
        if(right>i+1)yield data.toString('utf8',i+1,right)
        right=i
      }
      tail=right<8192?data.subarray(0,right):Buffer.alloc(0)
    }
    if(tail.length)yield tail.toString()
  }catch(e){if(e.code!=='ENOENT')throw e}finally{await file?.close()}
}

export function createLogs({enabled,dir,level,retention,maxSize}){
  const pending=new Map(),current=new Map()
  let count=0, generation=0, lastWarning=0
  function files(){
    const list=[]
    for(const entry of readdirSync(dir,{withFileTypes:true})){
      const match=pattern.exec(entry.name)
      if(entry.isFile()&&match)list.push({path:join(dir,entry.name),type:match[1],date:match[2],part:Number(match[3]||0)})
    }
    return list.sort((a,b)=>b.date.localeCompare(a.date)||b.part-a.part)
  }
  function prune(){
    const earliest=day(Date.now()-(retention-1)*86400000)
    for(const f of files())if(f.date<earliest)unlinkSync(f.path)
  }
  function write(type,event,{ip,device,deviceId,detail}={},severity='info',audit=false){
    if(!enabled||(!audit&&levels.indexOf(severity)<levels.indexOf(level)))return
    const time=Date.now(),date=day(time)
    const line=JSON.stringify({time,type,level:severity,event,ip,device,deviceId,detail})+'\n'
    const key=type+'-'+date
    if(!pending.has(key))pending.set(key,{type,date,lines:[]})
    pending.get(key).lines.push(line)
    if(++count>=256)flush()
  }
  function flush(){
    if(!count)return
    try{
      for(const {type,date,lines} of pending.values()){
        let f=current.get(type)
        if(f?.date!==date){
          f=files().find(x=>x.type===type&&x.date===date)||{date,part:0,path:join(dir,`${type}-${date}.log`)}
          current.set(type,f)
        }
        let size=statSync(f.path,{throwIfNoEntry:false})?.size||0,batch=''
        const append=()=>{if(batch)appendFileSync(f.path,batch,{mode:0o600});batch=''}
        for(const line of lines){
          const bytes=Buffer.byteLength(line)
          if(size+bytes>maxSize){append();f.path=join(dir,`${type}-${date}.${++f.part}.log`);size=0}
          batch+=line;size+=bytes
        }
        append()
      }
    }catch(e){
      if(Date.now()-lastWarning>60000){console.error('日志写入失败',e.code);lastWarning=Date.now()}
    }finally{pending.clear();count=0}
  }
  async function query(params){
    const type=params.get('type'),device=params.get('device')?.toLowerCase(),ip=params.get('ip')
    const from=Number(params.get('from')||0),to=Number(params.get('to')||8640000000000000)
    if((type&&!types.includes(type))||!Number.isSafeInteger(from)||!Number.isSafeInteger(to)||from<0||to<from||to>8640000000000000)throw Object.assign(Error('日志筛选参数无效'),{status:400})
    const result={enabled,retention,entries:[]}
    if(!enabled)return result
    flush()
    const version=generation,first=day(from),last=to>=253402300799999?'9999-12-31':day(to)
    const list=files().filter(f=>f.date>=first&&f.date<=last)
    for(const category of type?[type]:types){
      let found=0
      outer:for(const f of list){
        if(f.type!==category)continue
        for await(const line of reverseLines(f.path)){
          if(version!==generation)return {enabled,retention,entries:[]}
          let row
          try{row=JSON.parse(line)}catch{continue}
          if(row?.type!==category||!Number.isFinite(row.time)||row.time<from||row.time>to)continue
          if(ip&&!row.ip?.includes(ip))continue
          if(device&&!row.device?.toLowerCase().includes(device)&&String(row.deviceId)!==device)continue
          result.entries.push(row)
          if(++found===200)break outer
        }
      }
    }
    result.entries=version===generation?result.entries.sort((a,b)=>b.time-a.time).slice(0,200):[]
    return result
  }
  function clear(ip){
    if(!enabled)throw Object.assign(Error('日志已关闭'),{status:400})
    generation++;pending.clear();current.clear();count=0
    for(const f of files())unlinkSync(f.path)
    write('system','管理员清空日志',{ip},'warn',true);flush()
  }
  let timer,cleanup
  if(enabled){
    mkdirSync(dir,{recursive:true,mode:0o700});prune()
    timer=setInterval(flush,500).unref()
    cleanup=setInterval(()=>{try{prune()}catch(e){console.error('日志清理失败',e.code)}},3600000).unref()
  }
  return {write,query,clear,flush,close(){clearInterval(timer);clearInterval(cleanup);flush()}}
}
