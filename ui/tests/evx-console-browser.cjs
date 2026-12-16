// EPIX_BROWSER_TEST_TOOLS=/path/to/node_modules node ui/tests/evx-console-browser.cjs
// Exercises the production pane in Chromium, with operator command replies supplied locally.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {chromium} = require(process.env.EPIX_BROWSER_TEST_TOOLS ? path.join(process.env.EPIX_BROWSER_TEST_TOOLS, "playwright") : "playwright");
const address = "epix15d5fe2khg8lfv9fqd0mejkqn5dd07ssku4kjl8";
const m = 1048576;
const limits = {memory_bytes:4*m,storage_bytes:2*m,process_rss_bytes:64*m,wall_seconds:10,process_cpu_seconds:3,host_call_seconds:1,host_calls:100,fuel:500000};
const ceilings = {memory_bytes:64*m,storage_bytes:16*m,process_rss_bytes:128*m,wall_seconds:20,process_cpu_seconds:10,host_call_seconds:5,host_calls:256,fuel:1000000};

// Use the shipped wrapper link and consent renderers in both routing modes.
const wrapperSource = fs.readFileSync(path.resolve(__dirname,"../media/all.js"),"utf8");
const methods = ["canonicalXiteLink","evxDeclaration","evxSessionConsent","evxTerminalResources","evxTerminalPrompt","evxSessionHtml","verifyEvent","evxTrackerConsent","evxTrackerFeedHtml","evxPromptBody","evxRunnableOnce","displayChoice"].map(name => {
  const start = wrapperSource.indexOf("Wrapper.prototype."+name+" = function");
  const end = wrapperSource.indexOf("\n    };",start);
  assert.ok(start>0 && end>start);
  return wrapperSource.slice(start,end+"\n    };".length);
});
const wrapperMethods = "window.Wrapper=function(){};var indexOf=[].indexOf;"+methods.join("\n");
async function openFixture(page,url) {
  await page.route(url,route => route.fulfill({contentType:"text/html",body:"<main></main>"}));
  await page.goto(url);
  await page.addScriptTag({content:wrapperMethods});
  await page.addScriptTag({path:path.resolve(__dirname,"../media/evx-console.js")});
}

async function main() {
  const browser = await chromium.launch({headless:true, ...(process.env.EPIX_CHROMIUM ? {executablePath:process.env.EPIX_CHROMIUM} : {})});
  try {
    const page = await browser.newPage();
    const errors = []; page.on("pageerror",err => errors.push(err.message));
    await openFixture(page,"http://127.0.0.1:42222/"+address+"/");
    await page.evaluate(({address,limits,ceilings,m}) => {
      window.fixture = {calls:[],uiState:"ok",deferGlobal:false};
      const f = fixture;
      f.data = {xite:address,declaration_digest:"a".repeat(64),integrity:"verified",grant:{enabled:true,allow_run_once:true,allow_background:true,covers_declaration:true,generation:4,limits_generation:8,limits:{...limits}},
        requested:{limits:{...limits,wall_seconds:30}},effective:{limits:{...limits,wall_seconds:20}},host:{ceiling:ceilings},
        declaration:{programs:{pull:{runtime_profile:"wasm",entry:"pull.wasm",allow_run_once:true,usable:true,capabilities:["workspace.read"],limits:{...limits},effective_limits:{...limits}}},
          jobs:{refresh:{usable:true,program:"pull",schedule:{type:"daily_utc",minute:720}}}}};
      const jobs = [{job:"refresh",program:"pull",next_due_unix:1900000000,enabled:true,paused_reason:null}];
      const run = {xite:address,program:"pull",trigger:"job",status:"ok",started_unix:1800000000,finished_unix:1800000003,cpu_seconds:0.5,peak_rss:8*m};
      const hostile = "<img src=x onerror=alert(1)>";
      f.runs = [run, {...run,program:"audit",status:"trap",message:hostile,job:"audit-job",trigger:"manual_job",started_unix:1790000000}];
      Object.defineProperty(navigator,"clipboard",{value:{writeText: async text=>{f.copied=text;}}});
      f.wrapper = {xite_info:{address}, ...Wrapper.prototype, ws:{cmd(cmd,params,cb) {
        f.calls.push([cmd,structuredClone(params)]);
        const activity = {running:[{xite:address,program:"pull",started_unix:1800000000,trigger:"job"}],queued:[{xite:address,program:"next",started_unix:1800000001,trigger:"job"}],scheduled:jobs.map(j=>({...j,xite:address})),runs:f.runs};
        if (cmd==="evxActivity" && !params.xite && f.deferGlobal) {f.late=()=>cb({running:[{program:"late global result"}]});return;}
        const replies = {
          evxInspect:()=>f.uiState==="absent"?{error:"content.json declares no evx section"}:f.data,
          evxStatus:()=>({grant:f.uiState==="absent"?null:f.data.grant,jobs:f.uiState==="absent"?[]:jobs,runs:f.uiState==="absent"?[]:f.runs,host:{execution:true},running:false}),
          evxWorkspaceUsage:()=>({used_bytes:m,entries:2}),evxActivity:()=>f.uiState==="absent"?{running:[],queued:[],scheduled:[],runs:[]}:activity,
          evxJobPause:()=>{jobs[0].paused_reason="user";return jobs[0];},evxJobResume:()=>{jobs[0].paused_reason=null;return jobs[0];},
          evxRunOnce:()=>({status:"error",message:"worker stopped"}), evxRunJob:()=>({status:"ok"}),
          evxSetLimits:()=>{f.data.grant.limits={...params.limits}; f.data.grant.limits_generation++; return {limits:params.limits};}
        };
        cb(structuredClone(replies[cmd]()));
      }},actionEvxRequest(message,cb){f.consent=message;cb({granted:false});},actionEvxManage(message,cb){f.manage=message;cb({revoked:false});}};
      f.view=EvxConsoleView(f.wrapper, document.querySelector("main")); f.view.show();
    },{address,limits,ceilings,m});
    const get = async () => page.evaluate(()=>fixture.calls);
    const click = name => page.getByRole("button",{name,exact:true}).click();
    const scope = page.getByRole("combobox",{name:"EVX activity scope"});
    const storage = page.getByRole("spinbutton",{name:"Workspace storage in MiB"});
    await storage.waitFor(); assert.equal(await storage.inputValue(),"2");
    assert.deepEqual((await get()).map(([cmd,p])=>[cmd,p.xite]),["evxInspect","evxStatus","evxWorkspaceUsage","evxActivity"].map(c=>[c,address]));
    // Every budget comes from the authority used to admit the invocation.
    // A grant can exceed the program request; an allow-once token is clamped per program.
    await page.evaluate(()=>{
      const p=fixture.data.declaration.programs.pull;
      for (const key of Object.keys(p.limits)) {p.limits[key]/=2;p.effective_limits[key]/=2;}
      p.limits.wall_seconds=30; p.effective_limits.wall_seconds=20;
      fixture.view.show();
    });
    const programLimits = page.locator(".evx-console-program-limits");
    await programLimits.locator("summary").click();
    const budgetRows = programLimits.locator("tbody tr");
    assert.deepEqual(await budgetRows.evaluateAll(list=>list.map(row=>[...row.cells].map(cell=>cell.textContent))),[
      ["Wasm memory","2 MiB","2 MiB","4 MiB"], ["Workspace storage","1 MiB","1 MiB","2 MiB"],
      ["Process memory","32 MiB","32 MiB","64 MiB"], ["Run time","30 s","20 s","10 s"],
      ["CPU time","1.5 s","1.5 s","3 s"], ["Host call time","0.5 s","0.5 s","1 s"],
      ["Instruction fuel","250000","250000","500000"], ["Host calls","50","50","100"]
    ]);
    assert.match(await page.locator("main").innerText(),/Workspace used: 1 MiB/);
    assert.match(await page.locator(".evx-console-site").innerText(),/Queued/);
    assert.match(await page.locator(".evx-console-site").innerText(),/12:00 UTC/);
    const runPanel = page.locator(".evx-console-site .evx-console-run-browser");
    const audit = runPanel.getByRole("button",{name:/audit, trap,/});
    await audit.click();
    assert.equal(await runPanel.locator(".evx-console-run-program").innerText(),"audit");
    assert.equal(await runPanel.locator(".evx-console-run-message").innerText(),"<img src=x onerror=alert(1)>");
    assert.equal(await runPanel.locator("img").count(),0);
    assert.equal(await runPanel.getAttribute("data-detail-open"),"true");
    await runPanel.getByRole("button",{name:"Copy details"}).click();
    assert.match(await page.evaluate(()=>fixture.copied),/Job: audit-job/);
    assert.match(await page.evaluate(()=>fixture.copied),/<img src=x onerror=alert\(1\)>/);
    await audit.focus();
    await page.evaluate(()=>{fixture.runs.unshift({...fixture.runs[0],program:"newest"});fixture.view.show();});
    assert.equal(await runPanel.locator(".evx-console-run-program").innerText(),"audit");
    assert.equal(await audit.evaluate(button=>button===document.activeElement),true);
    await runPanel.getByRole("button",{name:"Back",exact:true}).click();
    assert.equal(await runPanel.getAttribute("data-detail-open"),"false");
    assert.equal(await audit.evaluate(button=>button===document.activeElement),true);
    const callsBeforePause=(await get()).length;
    await click("Pause updates"); assert.equal((await get()).length,callsBeforePause);
    await click("Resume updates");
    await storage.fill("3.5"); await page.evaluate(()=>fixture.view.show());
    assert.equal(await storage.inputValue(),"3.5"); assert.equal(await storage.evaluate(input=>input===document.activeElement),true);
    await page.evaluate(()=>{fixture.data.grant.limits.host_calls=90;});
    await click("Save limits");
    let write=(await get()).filter(([c])=>c==="evxSetLimits").at(-1);
    assert.deepEqual(write[1],{xite:address,limits:{...limits,host_calls:90,storage_bytes:3.5*m},expected_generation:4,expected_limits_generation:8});
    assert.equal(await programLimits.evaluate(panel=>panel.open),true);
    assert.deepEqual(await budgetRows.filter({hasText:"Workspace storage"}).locator("td").allTextContents(),["Workspace storage","1 MiB","1 MiB","3.5 MiB"]);
    await storage.fill("4"); await page.evaluate(()=>{fixture.data.grant.limits.storage_bytes=6*1048576;fixture.view.show();});
    await click("Save limits"); assert.match(await page.getByRole("status").innerText(),/changed on this node/);
    assert.equal((await get()).filter(([c])=>c==="evxSetLimits").length,1); assert.equal(await storage.inputValue(),"4");
    await click("Discard edits");assert.equal(await storage.inputValue(),"6");
    await storage.fill("5"); await page.evaluate(()=>{fixture.data.grant.generation++;fixture.view.show();});
    await click("Save limits"); assert.match(await page.getByRole("status").innerText(),/grant changed/);
    assert.equal((await get()).filter(([c])=>c==="evxSetLimits").length,1);
    assert.equal(await storage.inputValue(),"5");await click("Discard edits");
    await click("Use signed defaults"); assert.equal(await storage.inputValue(),"2");
    assert.equal(await page.getByRole("spinbutton",{name:"Run time in s",exact:true}).inputValue(),"20");
    assert.equal((await get()).filter(([c])=>c==="evxSetLimits").length,1); await click("Save limits");
    await click("Run once");assert.match(await page.getByRole("status").innerText(),/worker stopped/);
    await click("Pause");await click("Resume");await click("Run now");
    assert.ok((await get()).filter(([c])=>["evxJobPause","evxJobResume","evxRunJob"].includes(c)).every(([,p])=>p.xite===address&&p.job==="refresh"));
    await click("Turn off EVX");assert.deepEqual(await page.evaluate(()=>fixture.manage),{cmd:"evxRequestRevoke",params:{}});
    await scope.selectOption("all"); assert.ok(await page.getByRole("heading",{name:"Running and queued"}).isVisible());
    assert.match(await page.locator(".evx-console-activity").innerText(),/Queued/);
    assert.equal(await page.locator(".evx-console-activity a").first().getAttribute("href"),"/"+address+"/#EpixNet:Console:EVX");
    assert.equal(await page.getByRole("button",{name:"Run now"}).count(),0);
    assert.deepEqual((await get()).at(-1),["evxActivity",{}]);
    await page.evaluate(()=>{fixture.deferGlobal=true;fixture.view.show();});await scope.selectOption("site");
    await page.evaluate(()=>{fixture.late();fixture.data.grant=null;fixture.view.show();});
    assert.match(await programLimits.innerText(),/No active grant/);
    await page.evaluate(()=>{fixture.data.declaration.programs.pull.allow_run_once=false;fixture.view.show();});
    assert.deepEqual(await budgetRows.filter({hasText:"Workspace storage"}).locator("td").allTextContents(),["Workspace storage","1 MiB","Not requested","No active grant"]);
    await page.evaluate(()=>{fixture.data.declaration.programs.pull.allow_run_once=true;fixture.view.show();});
    await click("Review and enable EVX");assert.deepEqual(await page.evaluate(()=>fixture.consent),{cmd:"evxRequest",params:{}});
    await click("Review and run once");assert.deepEqual(await page.evaluate(()=>fixture.consent),{cmd:"evxRequest",params:{program:"pull"}});
    const primary = "https://newtrackon.com/api/stable";
    const fallback = "https://cdn.jsdelivr.net/gh/project/" + "full-path".repeat(48) + "/list&more.txt";
    const second = "https://raw.githubusercontent.com/project/main/list.txt";
    const destinations = [primary,fallback,second];
    const network = [];
    page.on("request",request=>{ if (destinations.some(url=>new URL(url).host===new URL(request.url()).host)) network.push(request.url()); });
    await page.evaluate(({primary,fallback,second,limits})=>{
      fixture.data.tracker_signer="epix1local";
      fixture.data.tracker_feeds=[{url:primary,mirrors:[fallback]},{url:second,mirrors:[]}];
      fixture.data.declaration.programs.pull.capabilities=["trackers.refresh"];
      fixture.data.grant={enabled:true,allow_run_once:true,allow_background:true,covers_declaration:false,capabilities:["trackers.refresh"],tracker_urls:[primary,second],limits};
      fixture.view.show();
    },{primary,fallback,second,limits});
    const feeds=page.locator(".evx-console-site .evx-feed-consent");
    assert.deepEqual(await feeds.locator(".evx-feed-url").allTextContents(),destinations);
    assert.deepEqual(await feeds.locator(".evx-feed-label").allTextContents(),["Primary feed 1","Fallback 1 New URL","Primary feed 2"]);
    assert.equal(await feeds.locator("a,img,iframe,script").count(),0);
    await click("Review changes"); assert.deepEqual(await page.evaluate(()=>fixture.consent),{cmd:"evxRequest",params:{}});
    await click("Review and run once"); assert.deepEqual(await page.evaluate(()=>fixture.consent),{cmd:"evxRequest",params:{program:"pull"}});
    assert.equal(await page.getByRole("button",{name:"Run now",exact:true}).count(),0);
    await page.addStyleTag({path:path.resolve(__dirname,"../media/all.css")});
    await page.addScriptTag({path:path.resolve(__dirname,"../media/lib/00-jquery.min.js")});
    await page.setViewportSize({width:320,height:700});
    await page.evaluate(()=>{
      // Mount the production choice dialog into the wrapper's notification card.
      const notifications=$('<div class="notifications"></div>').appendTo(document.body);
      fixture.wrapper.notifications={elem:notifications,add(id,type,body){
        const card=$('<div class="notification notification-ask"><span class="notification-icon">?</span><span class="body"></span><a class="close" href="#Close">×</a></div>').appendTo(notifications);
        card.find(".body").append(body);
        return card;
      }};
      const prompt=fixture.wrapper.evxPromptBody(fixture.data,"pull",true);
      fixture.wrapper.displayChoice("evx-prompt-test",prompt,[{caption:"Enable",value:"enable"},{caption:"Deny",value:"deny",safe:true}],()=>{});
    });
    assert.equal(await page.evaluate(()=>document.activeElement.textContent),"Deny","keyboard default stays safe");
    assert.ok(await page.locator(".notifications").evaluate(node=>node.scrollHeight>node.clientHeight && node.scrollTop<32),"the long permission prompt opens at the top");
    for (const width of [320,1280]) {
      await page.setViewportSize({width,height:800});
      const urls=page.locator(".notifications .evx-feed-url");
      assert.deepEqual(await urls.allTextContents(),destinations);
      assert.equal(await urls.evaluateAll(nodes=>nodes.every(node=>{
        const rect=node.getBoundingClientRect();
        return rect.width>0 && rect.left>=0 && rect.right<=innerWidth && node.scrollWidth<=node.clientWidth+1;
      })),true,"every complete URL fits the consent card at "+width+"px");
      assert.ok(await urls.nth(1).evaluate(node=>node.clientHeight>parseFloat(getComputedStyle(node).fontSize)*2),"long path wraps onto multiple lines");
    }
    assert.deepEqual(network,[],"the Console and consent card never request a displayed endpoint");
    await page.evaluate(()=>{
      document.querySelector(".notifications").remove();
      fixture.data.tracker_feeds=null;
      fixture.data.tracker_feeds_error="Signed feeds unavailable <script>";
      fixture.view.show();
    });
    assert.match(await feeds.textContent(),/Signed feeds unavailable <script>/);
    assert.equal(await feeds.locator("script").count(),0);
    assert.equal(await page.getByRole("button",{name:"Review and run once"}).count(),0);
    assert.equal(await page.getByRole("button",{name:"Review changes"}).count(),0);
    const longHost=("a".repeat(58)+".").repeat(4)+"example.org:443";
    const scopes=[longHost,"example.org:53","<img/src=x>"];
    await page.evaluate(scopes=>{
      delete fixture.data.tracker_signer;
      delete fixture.data.tracker_feeds;
      delete fixture.data.tracker_feeds_error;
      fixture.data.grant=null;
      const program=fixture.data.declaration.programs.pull;
      program.capabilities=["session.binary","network.http","network.udp"];
      program.destinations={"network.http":[scopes[0]],"network.udp":scopes.slice(1)};
      fixture.data.declaration.jobs={};
      fixture.data.effective.allow_background=false;
      fixture.view.show();
      document.body.append(fixture.wrapper.notifications.elem[0]);
      fixture.wrapper.notifications.elem.empty();
      const prompt=fixture.wrapper.evxPromptBody(fixture.data,"pull",true);
      fixture.wrapper.displayChoice("evx-session-test",prompt,[{caption:"Start session",value:"start"},{caption:"Cancel",value:"deny",safe:true}],()=>{});
    },scopes);
    assert.equal(await page.evaluate(()=>document.activeElement.textContent),"Cancel");
    assert.equal(await page.getByRole("button",{name:"Review and run once"}).count(),0);
    for (const parent of [".evx-console-site",".notifications"]) {
      const panel=page.locator(parent+" .evx-session-consent");
      assert.deepEqual((await panel.locator(".evx-session-target").allTextContents()).sort(),[...scopes].sort());
      assert.equal(await panel.locator("a,img,iframe,script").count(),0);
      assert.match(await panel.innerText(),/binary data/);
    }
    await page.setViewportSize({width:320,height:700});
    assert.ok(await page.locator(".notifications").evaluate(node=>node.scrollTop<32));
    assert.ok(await page.locator(".notifications .evx-session-target").evaluateAll(nodes=>nodes.every(node=>node.scrollWidth<=node.clientWidth+1)));
    await page.evaluate(()=>document.querySelector(".notifications").remove());
    // The resource prompt is a native wrapper modal. The selected budget and
    // controls must remain readable even when the permission list scrolls.
    await page.evaluate(({m,limits})=>{
      Object.assign(fixture.wrapper,{allowed_event_constructors:[MouseEvent,KeyboardEvent,PointerEvent],CHOICE_GUARD_MS:0});
      const data=fixture.data;
      const program=data.declaration.programs.pull;
      const previous={...limits,memory_bytes:64*m};
      const next={...previous,memory_bytes:128*m,storage_bytes:4*m};
      Object.assign(program,{capabilities:["terminal.io","terminal.storage","network.http"],
        destinations:{"network.http":["*"]},effective_limits:previous,host_ceiling:next});
      data.host.terminal_resources=true;
      data.publisher=data.xite;
      const options={persistent_storage:true,resource_limits:next,guest_ram_bytes:96*m};
      const resources=fixture.wrapper.evxTerminalResources(data,"pull",options,previous,{});
      const body=fixture.wrapper.evxPromptBody(data,"pull",true,null,null,options,resources);
      fixture.review=()=>{
        fixture.answer="pending";
        fixture.wrapper.displayChoice("evx-prompt-budget",body,[
          {caption:"Allow and remember",value:"enable"},{caption:"Allow once",value:"once"},
          {caption:"Deny",value:"deny",safe:true}
        ],value=>{fixture.answer=value;});
      };
    },{m,limits});
    for (const [width,height,choice] of [[320,540,"deny"],[390,740,"once"],[1280,800,"enable"],[740,420,null]]) {
      await page.setViewportSize({width,height});
      await page.evaluate(()=>fixture.review());
      const dialog=page.getByRole("dialog",{name:"Allow higher limits?"});
      await dialog.waitFor();
      assert.equal(await page.evaluate(()=>document.activeElement.textContent),"Deny");
      assert.equal(await dialog.locator(".evx-raised").count(),3);
      assert.match(await dialog.innerText(),/96 MiB/);
      assert.ok(await dialog.locator(".message").evaluate(n=>n.scrollTop===0 && n.scrollWidth<=n.clientWidth+1));
      assert.ok(await dialog.locator(".buttons a").evaluateAll(nodes=>nodes.every(node=>{
        const rect=node.getBoundingClientRect();
        return rect.left>=0 && rect.right<=innerWidth && rect.bottom<=innerHeight && rect.top>=0;
      })));
      if (choice) await dialog.locator(".button-choice-"+choice).click();
      else await page.keyboard.press("Escape");
      await dialog.waitFor({state:"detached"});
      assert.equal(await page.evaluate(()=>fixture.answer),choice);
    }
    await page.evaluate(()=>{fixture.uiState="absent";fixture.view.show();});
    assert.match(await page.locator("main").innerText(),/no EVX declaration/);
    assert.equal(await page.getByRole("button",{name:"Review and enable EVX"}).count(),0);
    const before=(await get()).length;
    await page.evaluate(()=>{window.ui_restrict=true;fixture.view.show();});
    assert.equal((await get()).length,before);assert.match(await page.getByRole("status").innerText(),/local node/);
    await page.evaluate(()=>{fixture.view.hide();fixture.view.destroy();fixture.view.show();});
    assert.equal(await page.locator("main").innerText(),"");assert.deepEqual(errors,[]);
    const desktop = await browser.newPage();
    await openFixture(desktop,"https://dashboard.epix/");
    await desktop.evaluate(address=>{
      const view=EvxConsoleView({xite_info:{address},...Wrapper.prototype,ws:{cmd(command,params,cb){
        cb(command==="evxActivity" ? {running:[{xite:address,program:"pull",trigger:"job"}]} : {error:"content.json declares no evx section"});
      }}},document.querySelector("main"));view.show();
    },address);
    await desktop.getByRole("combobox").selectOption("all");
    assert.equal(await desktop.getByRole("link",{name:address}).getAttribute("href"),"https://"+address+".epix/#EpixNet:Console:EVX");
    console.log("EVX Console browser checks passed");
  } finally { await browser.close(); }
}
main().catch(error=>{console.error(error);process.exitCode=1;});
