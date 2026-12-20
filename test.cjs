/* Offline test for this trusted workflow only. Executes embedded JavaScript with simulated n8n inputs. */
const assert = require('node:assert/strict')
const w = require('./SOC-Lab.json')
const n = w.nodes
const values = new Map()
const $ = name => ({
  get isExecuted(){ return values.has(name) },
  first(){ assert(values.has(name), name); return {json:structuredClone(values.get(name))} },
  all(){ return [this.first()] }
})
function put(i,data){values.set(n[i].name,data);return data}
const param = i => n[i].parameters
const expr = (source,data) => Function('$','$json','return ('+source.slice(3,-2)+')')($,data)
const AsyncFunction = (async()=>{}).constructor
async function run(i,data){
  const input={first:()=>({json:data}),all:()=>[{json:data}]}
  const f=new AsyncFunction('$input','$','$execution',param(i).jsCode)
  const [out]=await f.call({helpers:{prepareBinaryData:async b=>b}},input,$,{id:123})
  if(i===23) assert.equal(out.binary.report.subarray(0,4).toString(),'%PDF')
  return put(i,out.json)
}
async function main(){
  assert.equal(n.length,31)
  assert.equal(w.active,false)
  assert.deepEqual(w.pinData,{})
  assert(!n.some(x=>x.credentials || x.parameters.options?.allowUnauthorizedCerts))
  const names = new Set(n.map(x=>x.name))
  for (const [key,edges] of Object.entries(w.connections)){
    assert(names.has(key))
    for(const edge of edges.main.flat())assert(names.has(edge.node))
  }
  const alert=await run(1,{body:{result:{host:'LAB-PC',Image:'powershell.exe',CommandLine:'Write-Output SOC-Lab-Test',EventCode:'1',severity:'medium'}}})
  const empty=put(2,{data:JSON.stringify({preview:false,lastrow:true})})
  const gate=param(3).conditions.conditions[0].leftValue
  assert.equal(expr(gate,empty),true)
  assert.equal(expr(gate,{data:'{"result":{"duplicate":"1"}}'}),false)
  assert.equal(expr(gate,{error:'offline'}),false)
  assert.equal((await run(6,alert)).kind,'skip')
  const risk=await run(9,empty)
  assert.equal(risk.risk.score,20)
  function ai(i,content){
    const request=JSON.parse(expr(param(i).jsonBody,{}))
    assert.equal(request.model,'openrouter/free')
    if(i===20){
      assert.match(request.messages[0].content,/techniques/)
      assert.deepEqual(Object.keys(JSON.parse(request.messages[1].content).previous),['AI Alert Triage','AI Threat Intelligence'])
    }
    return put(i,{body:{choices:[{message:{content:JSON.stringify(content)}}]}})
  }
  ai(10,{verdict:'inconclusive'})
  ai(11,{summary:'No eligible indicators'})
  const q=await run(13,ai(12,{template:'authentication',followup_template:'process'}))
  assert.match(q.investigation.query,/4625/)
  const row={event_code:'4625',count:'10',minute:'2026-12-17T18:58:00+0000'}
  await run(16,put(15,{data:JSON.stringify({result:row})}))
  const final=await run(19,put(18,empty))
  assert.equal(final.risk.score,35)
  ai(20,{techniques:['T1059.001 PowerShell','invalid']})
  ai(21,{verdict:'inconclusive'})
  const report=await run(23,ai(22,{report:'Offline test'}))
  const incident=JSON.parse(expr(param(24).jsonBody,report))
  assert.equal(incident.event.mitre,'T1059.001 PowerShell')
  assert.equal(incident.source,'soc-lab')
  assert.equal(incident.event.status,'needs_review')
  const body={incident_id:alert.incidentId,verdict:'false_positive',notes:'Authorized test'}
  await assert.rejects(run(27,{body:{...body,notes:''}}))
  await run(27,{body})
  const review=JSON.parse(expr(param(29).jsonBody,{data:JSON.stringify({result:incident.event})}))
  assert.equal(review.event.status,'reviewed')
  assert.equal(review.event.analyst_verdict,body.verdict)
  assert.equal(review.source,incident.source)
  assert.equal((await run(25,{body:{code:0}})).published,true)
  await assert.rejects(run(25,{body:{code:3}}))
  console.log('Passed offline workflow checks')
}
main().catch(e=>{console.error(e);process.exitCode=1})
