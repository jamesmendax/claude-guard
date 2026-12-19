'use strict';
const {join,fs,v,work,put,output,hash,cp,env,check}=require('./Build');
const src=put('IdleFixture.cs','using System.Threading; internal static class IdleFixture { static int Main(){ Thread.Sleep(300); return 57; } }');
const out=output('IdleFixture.exe');
const cmd=join(process.env.SystemRoot,'Microsoft.NET/Framework64/v4.0.30319/csc.exe');
const r=cp.spawnSync(cmd,['/nologo','/target:winexe','/platform:x64','/out:'+out,src],{cwd:v(work),env,encoding:'utf8',windowsHide:true});
if(r.status!==0||r.stderr)throw Error(r.stdout+r.stderr);
check(fs.readFileSync(v(out)));console.log(hash(out));
