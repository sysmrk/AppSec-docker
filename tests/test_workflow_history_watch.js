// Exercise actual pagination and watch rendering helpers using a tiny DOM.
const assert=require("node:assert/strict");
const fs=require("node:fs");
const vm=require("node:vm");
const path=require("node:path");
const source=fs.readFileSync(path.join(__dirname,"../runner/appsecctl/webui/assets/app.js"),"utf8");
class Element{
  constructor(tag,css,value){this.tag=tag;this.className=css||"";this.textContent=value==null?"":String(value);this.children=[];this.dataset={};this.listeners={};this.classList={add:c=>{this.className+=" "+c;}};this.scrollTop=0;this.scrollHeight=100;}
  appendChild(c){this.children.push(c);return c;}
  append(...children){children.forEach(c=>this.appendChild(c));}
  replaceChildren(...children){this.children=children;}
  setAttribute(){}
  addEventListener(event,fn){this.listeners[event]=fn;}
}
const node=(tag,css,value)=>new Element(tag,css,value);
const button=(label,handler)=>{const n=node("button","",label);n.addEventListener("click",handler);return n;};
const text=v=>v==null||v===""?"—":String(v);
const date=v=>v==null?"—":String(v);
const timers=[];
const events=[{created_at:"2026-12-08T10:00:00Z",event:"scan",detail:"Vulnerability scan started"},
 {created_at:"2026-12-08T10:00:01Z",event:"verified",detail:"Verified scan findings: 0"},
 {created_at:"2026-12-08T10:00:02Z",event:"trial_option",detail:"Signed version option under evaluation: 1"},
 {created_at:"2026-12-08T10:00:03Z",event:"trial_reduction",detail:"Trial with observed net Trivy reduction (findings): 2"},
 {created_at:"2026-12-08T10:00:04Z",event:"trial_rejected",detail:"Trial rejected by local evidence gate"}];
const context={node,button,text,date,clear:n=>n.replaceChildren(),bulkBusy:false,
  document:{hidden:false,createElement:tag=>new Element(tag)},state:{view:"results"},
  section:(root,title)=>{const n=node("section","",title);root.appendChild(n);return n;},
  request:async()=>({events,state:"running",next_cursor:5}),
  setTimeout:(fn,ms)=>{timers.push({fn,ms});return timers.length;},clearTimeout:()=>{},
  notification:()=>{},navigator:{clipboard:{writeText:async()=>{}}}};
vm.createContext(context);
vm.runInContext(source.slice(source.indexOf("  function visibleHistory("),source.indexOf("  async function refreshOverview("))+
 source.slice(source.indexOf("  let watchSession = null;"),source.indexOf("  function optimizationPanel(")),context);
const rows=Array.from({length:10},(_,i)=>i+1),history={items:rows,page:1,total:23,total_pages:3};
assert.equal(context.visibleHistory(history,false).length,5);
assert.equal(context.visibleHistory(history,true).length,10);
assert.equal(context.visibleHistory({...history,page:2},false).length,10);
let page=null,expanded=null;
const pager=node("div");
const flatten=n=>[n,...n.children.flatMap(flatten)];
const byLabel=(root,label)=>flatten(root).find(n=>n.textContent===label);
context.renderHistoryPager(pager,history,false,n=>page=n,v=>expanded=v);
assert.ok(byLabel(pager,"1–5 of 23 workflows"));
assert.equal(byLabel(pager,"Next"),undefined);
byLabel(pager,"More · show up to 10").listeners.click();
assert.equal(expanded,true);
context.renderHistoryPager(pager,history,true,n=>page=n,v=>expanded=v);
assert.ok(byLabel(pager,"1–10 of 23 workflows"));
byLabel(pager,"Next").listeners.click();
assert.equal(page,2);
context.renderHistoryPager(pager,{...history,page:3,items:[21,22,23]},true,n=>page=n,v=>expanded=v);
assert.ok(byLabel(pager,"21–23 of 23 workflows"));
assert.equal(byLabel(pager,"Next").disabled,true);
assert.equal(context.watchSeconds(3661),"1h 1m 1s");
(async()=>{
  const root=node("div");
  context.attachWatch(root,"/api/security-jobs/id/watch");
  // Flush the async request/poll.
  await new Promise(resolve=>setImmediate(resolve));
  assert.ok(byLabel(root,"Connected"));
  const metrics=flatten(root).filter(n=>n.className==="watch-metric");
  const metric=label=>metrics.find(n=>n.children[0].textContent===label).children[1].textContent;
  assert.equal(metric("Last scan findings"),"0");
  assert.equal(metric("Last OS inventory"),"—");
  assert.equal(metric("Warning / failure events"),"1");
  assert.equal(metric("Version trials observed"),"1");
  assert.equal(flatten(root).filter(n=>n.className.startsWith("watch-event " )||n.className==="watch-event").length,5);
  const select=flatten(root).find(n=>n.tag==="select");
  select.value="Errors";select.listeners.change();
  assert.ok(byLabel(root,"Showing 1 of 5 retained events"));
  assert.ok(byLabel(root,"Trial rejected by local evidence gate"));
  context.stopWatch();
  console.log("Workflow pagination, actual zero/unknown metrics, event filters and safe watch state verified.");
})().catch(e=>{console.error(e);process.exitCode=1;});
