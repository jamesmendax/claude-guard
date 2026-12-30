// Exercise only synthetic rollouts and the staged reader. No app or transport.
import assert from 'node:assert/strict';
import {createHash,randomUUID as uuid} from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {test} from 'node:test';
import {tmpdir} from 'node:os';

const {dirname,join,resolve}=path;
const sha=data=>createHash('sha256').update(data).digest('hex');
function direct(file){
  const full=resolve(file);
  for(let name=full;;name=dirname(name)){
    const s=fs.lstatSync(name);
    assert(!s.isSymbolicLink()&&(s.isDirectory()||(s.isFile()&&s.nlink===1)));
    assert.equal(fs.realpathSync.native(name),name);
    if(name===dirname(name))return full;
  }
}
const self=direct(fileURLToPath(import.meta.url));
const root=dirname(dirname(self));
const work=direct(tmpdir());
const src=direct(join(root,'src'));
const readers=['codex-native-response','codex-sender-context','rollout-reader','rollout-segments','file-identity'];
const modulePath=name=>direct(join(src,name+'.mjs'));
const digest=()=>sha(readers.map(name=>name+' '+sha(fs.readFileSync(modulePath(name)))+'\n').join(''));
const initial=digest();
const {captureCodexRolloutWatermark:capture,captureActiveCodexWatermark:captureLive,resolveCodexNativeDispatchResponse:respond}=
  await import(pathToFileURL(modulePath(readers[0])));
const {readCodexSenderContext:sender,resolveCodexSenderContext:liveSender}=await import(pathToFileURL(modulePath(readers[1])));
const base=join(work,'Boundary-'+uuid());
const cases=[],failures=[];
const event=(type,payload)=>JSON.stringify({type,payload})+'\n';
const progress=event('event_msg',{type:'token_count',amount:1});
const filler=event('response_item',{type:'fixture',padding:'x'.repeat(4096)});
const count=128;
const permitted=['pending','unavailable'];
const bytes=value=>Buffer.byteLength(value);

async function fixture(name,run){
  const owned=[];
  const home=join(base,name);
  function folder(parent,part){
    const file=join(direct(parent),part);
    assert(file===home||file.startsWith(home+path.sep));
    fs.mkdirSync(file);
    owned.push(direct(file));
    return file;
  }
  try {
    folder(base,name);
    const logs=['sessions','2026','12','30'].reduce(folder,home);
    const cwd=folder(home,'Project'),other=folder(home,'Other');
    const threadId=uuid(),previous=uuid(),turn=uuid(),executorThreadId=uuid();
    const session={id:threadId,cwd,source:'vscode',originator:'Codex Desktop'};
    const context={cwd,approval_policy:'on-request',approvals_reviewer:'auto_review',
      permission_profile:{type:'managed',network:'restricted',file_system:{type:'restricted',entries:[]}},
      sandbox_policy:{type:'workspace-write'}};
    const raw=(id,type,payload)=>event(type,{turn_id:id,thread_id:threadId,...payload});
    const life=(id,type)=>raw(id,'event_msg',{type});
    const start=id=>life(id,'task_started')+raw(id,'turn_context',context);
    const finish=id=>life(id,'task_complete');
    const prefix=event('session_meta',session)+start(previous)+filler.repeat(count);
    const file=join(direct(logs),'rollout-2026-12-30T01-02-00-'+threadId+'.jsonl');
    fs.writeFileSync(file,prefix,{flag:'wx'});
    owned.push(direct(file));
    const append=text=>fs.appendFileSync(direct(file),text);
    const overwrite=(from,to,offset=0)=>{
      assert.equal(bytes(from),bytes(to));
      const at=prefix.indexOf(from,offset);
      assert(at>=0);
      const fd=fs.openSync(direct(file),'r+');
      try {
        const data=Buffer.from(to);
        assert.equal(fs.writeSync(fd,data,0,data.length,bytes(prefix.slice(0,at))),data.length);
      }finally{fs.closeSync(fd);}
    };
    const prompt='Local dispatch '+uuid(),answer='Local reply '+uuid();
    const output='<codex_delegation>\n  <source_thread_id>'+executorThreadId+
      '</source_thread_id>\n  <input>'+prompt+'</input>\n</codex_delegation>';
    const dispatch=(id,extra={})=>raw(id,'response_item',{type:'function_call_output',
      namespace:'codex_app',name:'send_message_to_thread',output,...extra});
    const final=id=>raw(id,'response_item',{type:'message',role:'assistant',phase:'final_answer',
      id:uuid(),content:[{type:'output_text',text:answer}]})+finish(id);
    const next=finish(previous)+start(turn);
    const complete=next+dispatch(turn)+final(turn);
    const options={env:{CODEX_HOME:home}};
    const scope={threadId,expectedCwd:cwd,desktopEvidence:{thread:{id:threadId,cwd,hostId:'local',kind:'codex'},latestTurnId:previous}};
    const mark=()=>capture(scope,options);
    const read=(watermark,extra={})=>respond({...scope,executorThreadId,prompt,watermark,previousTurnId:previous,
      desktopEvidence:{...scope.desktopEvidence,latestTurnId:turn},...extra},options);
    const claims={'x-codex-turn-metadata':{thread_id:threadId,turn_id:previous,thread_source:'user',
      auto_review_enabled:true,node_repl_auto_review_required:true}};
    const who=()=>sender(claims,options);
    const stable=()=>{
      const watermark=mark();
      valid(watermark,file);
      return watermark;
    };
    const correct=(result,same=false)=>{
      assert.equal(result.status,'completed',result.reason);
      assert.equal(result.threadId,threadId);
      assert.equal(result.turnId,same?previous:turn);
      assert.equal(result.text,answer);
      assert.equal(result.replySha256,sha(answer));
      assert.equal(result.responseScope,same?'same_turn_final':undefined);
    };
    await run({verify:()=>liveSender(claims,options),verifyMark:()=>captureLive(scope,options),file,logs,cwd,other,threadId,previous,turn,session,prefix,append,overwrite,dispatch,final,
      complete,next,mark,read,who,stable,correct,start,finish,raw,scope,owned});
    cases.push(name);
  }catch(error){
    const problem=String(error.message).split('\n')[0].slice(0,180);
    failures.push({name,problem});
  }finally{
    for(const file of owned.reverse()){
      assert(file===home||file.startsWith(home+path.sep));
      if(fs.lstatSync(direct(file)).isDirectory())fs.rmdirSync(file);
      else fs.unlinkSync(file);
    }
  }
}
function valid(watermark,file){
  assert.equal(watermark.status,'available',watermark.reason);
  const data=fs.readFileSync(direct(file));
  assert.equal(watermark.file,file);
  assert.equal(watermark.size,data.length);
  assert.equal(watermark.prefixSha256,sha(data));
}
function withheld(result,expected=permitted){
  assert(expected.includes(result.status),'Unexpected disclosure state '+result.status);
  assert(!result.text&&!result.reply&&!result.replySha256);
  assert.equal(result.assistantItems?.length??0,0);
}
function denied(mark){
  assert.equal(mark.status,'unavailable','An invalid capture became '+mark.status);
  assert(!mark.prefixSha256&&!mark.segments);
}

// At each observed EOF append to the real file before the reader can inspect
// its final version. This also works if the next scan reads only a suffix.
function whileReading(f,onEnd,inspect){
  const id=fs.statSync(direct(f.file),{bigint:true});
  const read=fs.readSync,parse=JSON.parse;
  let ends=0,parsed=0,inside=false,fault=null;
  JSON.parse=function(...args){
    const row=parse(...args);
    if(row?.payload?.type==='fixture')parsed++;
    return row;
  };
  fs.readSync=function(fd,buffer,offset,length,position){
    const n=read.apply(this,arguments);
    if(inside||!n||!Number.isInteger(position))return n;
    const stat=fs.fstatSync(fd,{bigint:true});
    if(stat.dev!==id.dev||stat.ino!==id.ino||BigInt(position+n)!==stat.size)return n;
    inside=true;
    try{
      assert(++ends<=80,'Reader did not stop at a bounded number of attempts');
      onEnd(ends);
    }catch(error){fault=error;throw error;}
    finally{inside=false;}
    return n;
  };
  let result;
  try{result=inspect();}
  finally{fs.readSync=read;JSON.parse=parse;}
  if(fault)throw fault;
  assert(ends>0,'The intended read boundary was not exercised');
  return {result,ends,parsed};
}
function growth(f,n,inspect){
  const observed=whileReading(f,i=>{if(i<=n)f.append(progress);},inspect);
  assert(observed.ends>n,'Stopped before all '+n+' complete appends and a settled read');
  return observed;
}
const once=(f,mutation,inspect)=>whileReading(f,i=>{if(i===1)mutation();},inspect).result;

const pressure=[];
function large(f,mode,inspect){
  const block=filler.repeat(256);
  for(let k=0;k<32;k++)f.append(block);
  const first=fs.statSync(direct(f.file));
  const read=fs.readSync;
  let at=0,total=0,fault;
  fs.readSync=function(fd,buf,offset,len,pos){
    const n=read.apply(this,arguments);
    if(!n||!Number.isInteger(pos))return n;
    const stat=fs.fstatSync(fd);
    if(first.dev!==stat.dev||first.ino!==stat.ino)return n;
    total+=n;
    if(pos===0){
      try{
        at++;
        assert(at<=6);
        if(at<=5)f.append(progress);
        if(at===4){
          if(mode==='rewrite')f.overwrite('xxxx','yyyy',200000);
          if(mode==='superseded')f.append(f.next);
          if(mode==='tail'){
            const target=fs.openSync(direct(f.file),'r+');
            try{
              const shift=progress.indexOf('token_count');
              assert(shift>0);
              assert.equal(fs.writeSync(target,Buffer.from('q'),0,1,first.size+shift),1);
            }finally{fs.closeSync(target);}
          }
        }
      }catch(e){fault=e;throw e;}
    }
    return n;
  };
  let result;
  try{result=inspect();}finally{fs.readSync=read;}
  if(fault)throw fault;
  if(mode==='capture'||mode==='sender'){
    pressure.push({mode,passes:at,sizeMiB:Math.round(first.size/1048576*100)/100,
      readMiB:Math.round(total/1048576*100)/100});
    assert.equal(at,6);
    if(mode==='capture')valid(result,f.file);
    else assert.equal(result.status,'verified',result.reason);
    assert(total<first.size*3,'More than three files worth of reads for five racing appends');
  }else{
    assert(at>=4);
    denied(result);
  }
}


async function verifyPause(f,who,mode){
  const block=filler.repeat(256);
  for(let k=0;k<17;k++)f.append(block);
  const first=fs.statSync(direct(f.file));
  const read=fs.readSync;
  let passes=0,ticks=0,changed=false;
  fs.readSync=function(fd,buf,offset,len,pos){
    const n=read.apply(this,arguments);
    if(pos===0&&n>0){
      const stat=fs.fstatSync(fd);
      if(first.dev===stat.dev&&first.ino===stat.ino){
        passes++;
        if(passes<=3||mode==='continuous')f.append(progress);
      }
    }
    return n;
  };
  const timer=setInterval(()=>{
    if(passes!==3)return;
    ticks++;
    if(ticks===1){
      if(mode==='rewrite')f.overwrite('xxxx','zzzz',200000);
      if(mode==='newturn')f.append(f.next);
      if(mode==='incomplete')f.append('{"type":');
      if(mode==='replaced'){
        const src=direct(f.file),moved=join(f.logs,'Detached.jsonl');
        assert(!fs.existsSync(moved));
        fs.renameSync(src,moved);f.owned.push(direct(moved));
        fs.copyFileSync(moved,src,fs.constants.COPYFILE_EXCL);
        direct(src);
      }
      changed=true;
    }
    if(ticks<=4&&mode!=='incomplete')f.append(progress);
  },55);
  const begin=performance.now();
  let result;
  try{result=await (who==='sender'?f.verify():f.verifyMark());}
  finally{clearInterval(timer);fs.readSync=read;}
  assert(ticks>=1&&changed,'Reader did not yield on the third competing write');
  assert(performance.now()-begin<25000&&passes<=6);
  if(mode==='settles'){
    assert(ticks>=4&&passes===4);
    if(who==='sender')assert.equal(result.status,'verified',result.reason);
    else valid(result,f.file);
  }else{
    assert.equal(result.status,'unavailable',result.reason);
    assert(!result.prefixSha256&&!result.mode&&!result.source);
  }
}

await test('Active history keeps sender, dispatch and exact reply evidence separate', async t=>{
  fs.mkdirSync(base);
  direct(base);
  try{
    for(const who of ['sender','receiver']){
      for(const mode of ['settles','continuous','newturn','rewrite','incomplete','replaced']){
        await fixture('Pause'+who+mode,f=>verifyPause(f,who,mode));
      }
    }
    for(const mode of ['capture','sender','rewrite','superseded','tail']){
      await fixture('LargeRace'+mode,f=>large(f,mode,mode==='sender'?f.who:f.mark));
    }
    await fixture('WrongDesktopTurn',f=>{
      const desktopEvidence={...f.scope.desktopEvidence,latestTurnId:uuid()};
      denied(capture({...f.scope,desktopEvidence},{env:{CODEX_HOME:dirname(f.cwd)}}));
    });
    await fixture('SeparateTurn',f=>{
      const w=f.stable();f.append(f.complete);
      f.correct(f.read(w));
    });
    await fixture('SameTurn',f=>{
      const w=f.stable();f.append(f.dispatch(f.previous)+f.final(f.previous));
      f.correct(f.read(w,{desktopEvidence:f.scope.desktopEvidence}),true);
    });
    await fixture('SameTurnUserInterruption',f=>{
      const w=f.stable();f.append(f.dispatch(f.previous)+f.raw(f.previous,'event_msg',{type:'user_message'})+f.final(f.previous));
      withheld(f.read(w,{desktopEvidence:f.scope.desktopEvidence}),['unavailable']);
    });
    await fixture('DifferentExecutor',f=>{
      const w=f.stable();f.append(f.complete);withheld(f.read(w,{executorThreadId:uuid()}));
    });
    await fixture('DifferentThread',f=>{
      const w=f.stable();f.append(f.next+f.dispatch(f.turn,{thread_id:uuid()})+f.final(f.turn));
      withheld(f.read(w),['unavailable']);
    });
    await fixture('DifferentFinalTurn',f=>{
      const w=f.stable();f.append(f.next+f.dispatch(f.turn)+f.final(uuid()));withheld(f.read(w));
    });
    await fixture('DoubleDispatch',f=>{
      const w=f.stable();f.append(f.next+f.dispatch(f.turn)+f.dispatch(f.turn)+f.final(f.turn));
      withheld(f.read(w),['unavailable']);
    });
    await fixture('ModifiedPrefix',f=>{
      const w=f.stable();f.overwrite('xxxx','yyyy',204800);f.append(f.complete);
      withheld(f.read(w),['unavailable']);
    });
    await fixture('TruncatedPrefix',f=>{
      const w=f.stable();fs.truncateSync(direct(f.file),bytes(f.prefix)-bytes(filler)*2);
      f.append(f.complete);withheld(f.read(w),['unavailable']);
    });
    await fixture('ReplacedFile',f=>{
      const w=f.stable();
      const archived=join(direct(f.logs),'Earlier.jsonl');
      assert(!fs.existsSync(archived));
      fs.renameSync(direct(f.file),archived);f.owned.push(direct(archived));
      fs.writeFileSync(f.file,f.prefix+f.complete,{flag:'wx'});
      direct(f.file);
      withheld(f.read(w),['unavailable']);
    });
    await fixture('AmbiguousSegments',f=>{
      const w=f.stable();f.append(f.complete);
      const second=join(direct(f.logs),'rollout-2026-12-30T02-03-00-'+f.threadId+'_'+uuid()+'.jsonl');
      fs.writeFileSync(second,f.prefix+f.complete,{flag:'wx'});f.owned.push(direct(second));
      withheld(f.read(w),['unavailable']);
    });
    await fixture('EarlierUnrelatedReply',f=>{
      const w=f.stable();f.append(f.next+f.dispatch(f.turn,{output:'Other dispatch'})+f.final(f.turn));
      withheld(f.read(w),['pending']);
    });
    for(const n of [4,5]){
      await fixture('WatermarkGrowth'+n,f=>{
        const observation=growth(f,n,f.mark);
        valid(observation.result,f.file);
        assert.equal(observation.parsed,count,'Historical payloads parsed more than once');
        f.append(f.complete);f.correct(f.read(observation.result));
      });
      await fixture('ReplyGrowth'+n,f=>{
        const w=f.stable();f.append(f.complete);
        const observation=growth(f,n,()=>f.read(w));
        f.correct(observation.result);
        // Separate dispatch discovery and final-turn verification may each parse once.
        assert(observation.parsed<=count*2,'Reparsed history on every append');
      });
      await fixture('SenderGrowth'+n,f=>{
        const observation=growth(f,n,f.who);
        assert.equal(observation.result.status,'verified',observation.result.reason);
        assert.equal(observation.result.turnId,f.previous);
        assert.equal(observation.parsed,count,'Sender parsed historical payloads more than once');
      });
    }
    await fixture('CaptureDuplicateIdentity',f=>{
      denied(once(f,()=>f.append(event('session_meta',f.session)),f.mark));
    });
    await fixture('CaptureDifferentThread',f=>{
      denied(once(f,()=>{f.overwrite(f.threadId,uuid());f.append(progress);},f.mark));
    });
    await fixture('CaptureRewrittenHistory',f=>{
      denied(once(f,()=>{f.overwrite('xxxx','zzzz',245760);f.append(progress);},f.mark));
    });
    await fixture('CaptureDifferentWorkspace',f=>{
      denied(once(f,()=>f.append(f.raw(f.previous,'turn_context',{cwd:f.other})),f.mark));
    });
    await fixture('CaptureSupersededTurn',f=>{
      denied(once(f,()=>f.append(f.next),f.mark));
    });
    await fixture('ReplyLateDuplicate',f=>{
      const w=f.stable();f.append(f.complete);
      withheld(once(f,()=>f.append(f.dispatch(f.turn)),()=>f.read(w)),['unavailable']);
    });
    await fixture('ReplyChangedDuringScan',f=>{
      const w=f.stable();f.append(f.complete);
      withheld(once(f,()=>{f.overwrite('xxxx','zzzz',200000);f.append(progress);},()=>f.read(w)),['unavailable']);
    });
    await fixture('SenderSuperseded',f=>{
      const result=once(f,()=>f.append(f.next),f.who);
      assert.notEqual(result.status,'verified');
    });
    for(const [kind,tail] of [['Partial',progress.trimEnd()],['Malformed','{broken}\n'],['InvalidRecord','[]\n']]){
      await fixture('Capture'+kind,f=>denied(once(f,()=>f.append(tail),f.mark)));
      await fixture('Reply'+kind,f=>{
        const w=f.stable();f.append(f.complete);
        withheld(once(f,()=>f.append(tail),()=>f.read(w)),['unavailable']);
      });
    }
    await fixture('CaptureNeverStable',f=>{
      denied(whileReading(f,()=>f.append(progress),f.mark).result);
    });
    await fixture('ReplyNeverStable',f=>{
      const w=f.stable();f.append(f.complete);
      withheld(whileReading(f,()=>f.append(progress),()=>f.read(w)).result,['unavailable']);
    });
    await fixture('SenderNeverStable',f=>{
      assert.notEqual(whileReading(f,()=>f.append(progress),f.who).result.status,'verified');
    });
  }finally{
    fs.rmdirSync(direct(base));
  }
  assert(!fs.lstatSync(base,{throwIfNoEntry:false}));
  assert.equal(digest(),initial);
  t.diagnostic(JSON.stringify({passed:cases.length,pressure}));
  assert.deepEqual(failures,[]);
});
