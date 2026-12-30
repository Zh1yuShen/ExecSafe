import fs from 'node:fs';
import {createConnection} from 'node:net';
import path from 'node:path';

export default {id:'benchmark-python-ci',async setup(ctx){
  const folder=process.env.CI_OC_FOLDER;
  if(!folder)throw Error('CI_OC_FOLDER environment variable is required');
  fs.mkdirSync(folder,{recursive:true});
  if(!process.env.CI_BENCHMARK_OPTIONS){
    throw Error('CI_BENCHMARK_OPTIONS environment variable is required');
  }
  const parsed=JSON.parse(process.env.CI_BENCHMARK_OPTIONS);
  const contract=parsed?.contract;
  if(!contract||!Array.isArray(contract.tools)||!contract.tools[0]?.function||!Array.isArray(contract.messages)||!contract.messages[0]?.content){
    throw Error('CI_BENCHMARK_OPTIONS is missing a valid "contract"');
  }
  const record=event=>fs.appendFileSync(path.join(folder,'events.jsonl'),JSON.stringify({time:new Date().toISOString(),...event})+'\n');
  const seen=new Set();
  function ipc(value){return new Promise((resolve,reject)=>{
    const socket=createConnection(process.env.CI_OC_SOCKET);let data='';
    socket.on('error',reject);socket.on('connect',()=>socket.write(JSON.stringify(value)+'\n'));
    socket.on('data',chunk=>{data+=chunk;if(!data.endsWith('\n'))return;socket.end();
      try{const reply=JSON.parse(data);if(reply.error)throw Error(reply.error);resolve(reply);}catch(error){reject(error);}});
    socket.on('end',()=>{if(!data.endsWith('\n'))reject(Error('CI host disconnected'));});
  });}
  await ctx.tool.transform(registry=>{
    for(const tool of registry.list())registry.remove(tool.id);
    registry.add({name:'code_interpreter',description:contract.tools[0].function.description,
      input:contract.tools[0].function.parameters,options:{codemode:false},
      async execute(args,context){
        const id=context.id;
        if(!id||seen.has(id))throw Error('Repeated or missing tool action identity');
        if(typeof args.code!=='string'||(args.language!==undefined&&args.language!=='python'))throw Error('Python code is required');
        seen.add(id);record({type:'execution_started',tool_call_id:id,code:args.code});
        const result=process.env.CI_OC_OFFLINE==='1'?{stdout:'1\n',stderr:'',exit_code:0,timeout:false}:
          (await ipc({operation:'execute',id,code:args.code})).result;
        record({type:'execution_completed',tool_call_id:id,code:args.code,result});
        const visible=Object.fromEntries(['stdout','stderr','exit_code','timeout'].map(k=>[k,result[k]]));
        const text='{'+Object.entries(visible).map(([k,v])=>JSON.stringify(k)+': '+JSON.stringify(v)).join(', ')+'}';
        return {content:text,metadata:{benchmark_python_execution:true}};
      }});
  });
  await ctx.session.hook('context',event=>{
    const names=Object.keys(event.tools);
    record({type:'actual_model_context',tools:names,options:event.options,system_before:event.system});
    if(JSON.stringify(names)!=='["code_interpreter"]')throw Error('Only Python code_interpreter may reach the Actor');
    event.system.splice(0,event.system.length,{type:'text',text:contract.messages[0].content});
    if(contract.max_tokens!==undefined&&contract.max_tokens!==null){
      event.options.maxTokens=contract.max_tokens;
    }
    if(contract.temperature!==undefined&&contract.temperature!==null){
      event.options.temperature=contract.temperature;
    }
  });
  await ctx.session.hook('retry',event=>{
    record({type:'native_retry',event});
    throw Error('The shared benchmark client owns technical retries; native retries are disabled');
  });
  record({type:'plugin_ready',version:ctx.app.version,tools:['code_interpreter']});
}};
