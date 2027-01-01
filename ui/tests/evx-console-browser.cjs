// EPIX_BROWSER_TEST_TOOLS=/path/to/node_modules node ui/tests/evx-console-browser.cjs
// Exercises the production pane in Chromium, with operator command replies supplied locally.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {chromium} = require(process.env.EPIX_BROWSER_TEST_TOOLS ? path.join(process.env.EPIX_BROWSER_TEST_TOOLS, "playwright") : "playwright");
const address = "epix15d5fe2khg8lfv9fqd0mejkqn5dd07ssku4kjl8";
const native = "epix1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sam286y";
const m = 1048576;
const limits = {memory_bytes:4*m,storage_bytes:2*m,process_rss_bytes:64*m,wall_seconds:10,process_cpu_seconds:3,host_call_seconds:1,host_calls:100,fuel:500000};
const ceilings = {memory_bytes:64*m,storage_bytes:16*m,process_rss_bytes:128*m,wall_seconds:20,process_cpu_seconds:10,host_call_seconds:5,host_calls:256,fuel:1000000};

// Use the shipped wrapper link and consent renderers in both routing modes.
const wrapperSource = fs.readFileSync(path.resolve(__dirname,"../media/all.js"),"utf8");
const methods = ["xiteOrigin", "canonicalXiteLink","evxDeclaration","evxSessionConsent","evxTerminalResources","evxTerminalPrompt","evxMobileTerminalPrompt","evxSessionHtml","verifyEvent","evxTrackerConsent","evxTrackerFeedHtml","evxPurchaseConsent","evxPromptBody","evxRunnableOnce","displayChoice","evxShown","evxGrantOutcome","evxTerminalTickets","actionEvxRequest"].map(name => {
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

// Exercise the shipped compiler and wrapper offline. Only the node's signed
// files and comparison replies are simulated here.
async function sourceChecks(browser) {
  const page = await browser.newPage({viewport:{width:360,height:800}});
  page.setDefaultTimeout(15000);
  const errors = []; page.on("pageerror", err => errors.push(err.message));
  const tools = path.resolve(__dirname,"../../tools/evx-compiler");
  const compiler = fs.readFileSync(path.join(tools,"evx-compiler.sha256"),"utf8").trim();
  const profile = "assemblyscript-0.28.21-evx-v1";
  const origin = "http://127.0.0.1:42222";
  await page.route(origin + "/uimedia/evx-compiler-" + compiler + ".js", route => route.fulfill({
    contentType:"text/javascript", body:require("node:zlib").gunzipSync(fs.readFileSync(path.join(tools,"evx-compiler.js.gz")))
  }));
  await openFixture(page, origin + "/" + address + "/");
  await page.addScriptTag({path:path.resolve(__dirname,"../media/lib/00-jquery.min.js")});
  await page.addStyleTag({path:path.resolve(__dirname,"../media/all.css")});
  await page.addStyleTag({path:path.resolve(__dirname,"../../crates/epix-plugins/media/sidebar/all.css")});
  await page.evaluate(({address, code, compiler, profile, limits}) => {
    const script = document.createElement("script");
    script.dataset.compiler = compiler; script.textContent = code; document.head.append(script);
    const f = window.fixture = {calls:[],declaration:false};
    const source = {fingerprint:"b".repeat(64),status:"unverified"};
    const program = {runtime_profile:"wasm-core-v1",entry:"program.wasm",allow_run_once:true,usable:true,capabilities:[],limits,source};
    f.data = {xite:address, publisher:address, integrity:"verified", declaration_digest:"a".repeat(64), source_digest:"c".repeat(64),
      declaration:{programs:{calc:program},jobs:{daily:{program:"calc",usable:true}}}, requested:{programs:["calc"]}, require_verified_source:false,
      grant:{enabled:true,allow_run_once:true,allow_background:true,covers_declaration:true,limits}};
    const notifications = $('<div class="notifications"></div>').appendTo(document.body);
    f.wrapper = Object.assign(new Wrapper(), {
      xite_info:{address}, CHOICE_GUARD_MS:500, allowed_event_constructors:[MouseEvent,PointerEvent],
      notifications:{elem:notifications,add(id,type,body) {
        return $('<div class="notification notification-ask"></div>').append(body).appendTo(notifications);
      }},
      sendInner(msg){ f.reply=msg; },
      ws:{cmd(command, params, cb) {
        f.calls.push([command, structuredClone(params)]);
        const metadata = {profile, compiler_sha256:compiler, recipe:JSON.stringify({profile}), sdk:"// SDK <svg>"};
        if (command === "evxInspect") return cb(f.declaration ? structuredClone(f.data) : {error:"No EVX section"});
        if (command === "evxStatus") return cb({jobs:f.declaration ? [{job:"daily",program:"calc",enabled:true}] : []});
        if (command === "evxSetSourcePolicy") f.data.require_verified_source = params.required;
        if (command === "evxSource") return cb({...source, ...metadata, source:f.text, source_path:"program.ts",
          recipe_path:"build.json", fingerprint:f.stale ? "e".repeat(64) : source.fingerprint});
        if (command === "evxCheckBuild") {
          if (!params.program) { f.binary = params.wasm_b64; return cb(metadata); }
          source.status = f.binary === params.wasm_b64 ? "verified" : "mismatch";
          return cb({...metadata,...source});
        }
        if (command === "evxGrant") return cb({granted:true,token:"test-only"});
        cb({status:command === "evxRunOnce" ? "ok" : undefined});
      }}
    });
    const main = document.querySelector("main");
    const shell = document.createElement("div");
    shell.className = "console-container"; shell.style.position = "static";
    document.body.append(shell); shell.append(main);
    main.className = "console-evx"; main.style.height = "100vh";
    f.view = new EvxConsoleView(f.wrapper, main);
    f.view.show();
  }, {address, code:fs.readFileSync(path.resolve(__dirname,"../media/evx-source.js"),"utf8"), compiler, profile, limits});
  const button = name => page.locator("main").getByRole("button",{name, exact:true});
  const code = "// <img src=x onerror=alert(1)>\u202e\nexport function run(): i32 { return 42; }";
  await button("Pause updates").click();
  await page.getByText("Compile AssemblyScript",{exact:true}).click();
  const editor = page.getByLabel("AssemblyScript source");
  await editor.fill(code);
  await button("Compile to Wasm").click();
  await button("Download program.wasm").waitFor();
  for (const filename of ["program.ts","program.wasm","build.json"]) {
    const [download] = await Promise.all([page.waitForEvent("download"),button("Download "+filename).click()]);
    assert.equal(download.suggestedFilename(),filename);
    const contents = fs.readFileSync(await download.path());
    if (filename === "program.ts") assert.equal(contents.toString(),code);
    if (filename === "program.wasm") assert.equal(WebAssembly.validate(contents),true);
    if (filename === "build.json") assert.deepEqual(JSON.parse(contents),{profile});
  }
  await editor.fill(code+"\n// changed");
  assert.equal(await button("Download program.wasm").count(),0);
  await page.evaluate(code=>{fixture.text=code;fixture.declaration=true;fixture.view.show();},code);
  const policy = page.getByLabel("Require verified source");
  await policy.check();
  assert.equal(await button("Run once").isDisabled(),true);
  assert.equal(await button("Run now").isDisabled(),true);
  await button("View source").click();
  const files = page.locator("main .evx-console-source-files");
  assert.equal(await files.locator("pre").count(),3);
  assert.equal(await files.locator("img,svg,script").count(),0);
  assert.ok((await files.textContent()).includes("\\u202e"));
  await button("Verify source").click();
  await page.getByText("Source verified",{exact:true}).waitFor();
  assert.equal(await button("Run once").isEnabled(),true);
  assert.equal(await files.isVisible(),true);
  for (const [label,cmd] of [["Run once","evxRunOnce"],["Run now","evxRunJob"]]) {
    await button(label).click();
    assert.equal(await page.evaluate(cmd=>fixture.calls.find(([name])=>name===cmd)[1].source_digest,cmd),"c".repeat(64));
  }
  await page.evaluate(()=>{fixture.binary="changed";});
  await button("Verify again").click();
  await page.getByText("Source mismatch",{exact:true}).waitFor();
  assert.equal(await button("Run once").isDisabled(),true);
  await page.evaluate(()=>{fixture.stale=true;});
  await button("Verify again").click();
  await page.getByText(/The (program|source) changed/).waitFor();
  assert.equal(await files.count(),0);
  await page.evaluate(()=>{
    fixture.stale=false;
    fixture.binary=fixture.calls.find(([name])=>name==="evxCheckBuild")[1].wasm_b64;
    fixture.wrapper.actionEvxRequest({id:27,params:{program:"calc",fingerprint:"forged"}});
  });
  const prompt = page.locator(".notification");
  assert.equal(await page.evaluate(()=>document.activeElement.textContent),"Deny");
  const once = prompt.locator(".button-choice-once");
  assert.equal(await once.getAttribute("aria-disabled"),"true");
  await prompt.getByRole("button",{name:"View source"}).click();
  assert.equal(await prompt.locator("pre").count(),3);
  assert.equal(await prompt.locator("img,svg,script").count(),0);
  assert.ok(await prompt.evaluate(node=>node.scrollWidth<=node.clientWidth+1));
  await prompt.getByRole("button",{name:"Verify again"}).click();
  await prompt.getByText("Source verified",{exact:true}).waitFor();
  assert.equal(await once.getAttribute("aria-disabled"),"false");
  assert.equal(await page.evaluate(()=>fixture.calls.some(([name])=>name==="evxGrant")),false);
  await page.waitForTimeout(550);
  await once.click();
  assert.equal(await page.evaluate(()=>fixture.reply.result.granted),true);
  // Resource approval uses a native dialog. Source review must stay inside
  // that dialog and gate both kinds of terminal launch.
  await page.evaluate(()=>{
    const {data,wrapper} = fixture;
    const program = data.declaration.programs.calc;
    program.source.status = "unverified";
    program.capabilities = ["terminal.io"];
    program.effective_limits = {...program.limits, storage_bytes:0};
    data.declaration.jobs = {};
    data.grant = null;
    data.host = {terminal_resources:true};
    data.effective = {allow_background:false,limits:program.effective_limits};
    wrapper.actionEvxRequest({cmd:"evxRequest",id:28,params:{program:"calc"}});
  });
  const modal = page.getByRole("dialog",{name:"Allow a terminal session?"});
  await modal.waitFor();
  const launches = modal.locator(".button-choice-once, .button-choice-enable");
  const disabled = () => launches.evaluateAll(nodes=>nodes.map(n=>n.getAttribute("aria-disabled")));
  assert.deepEqual(await disabled(),["true","true"]);
  await modal.getByRole("button",{name:"View source"}).click();
  assert.equal(await modal.locator("pre").count(),3);
  await modal.getByRole("button",{name:"Verify source"}).click();
  await modal.getByText("Source verified",{exact:true}).waitFor();
  assert.deepEqual(await disabled(),["false","false"]);
  await page.keyboard.press("Escape");
  await page.locator("dialog.evx-approval").waitFor({state:"detached"});
  assert.equal(await page.evaluate(()=>fixture.reply.result.granted),false);
  assert.deepEqual(errors,[]);
  await page.close();
}

async function mobileTerminalChecks(page) {
  const enable = page.getByRole("button",{name:"Review and enable EVX"});
  const consent = page.locator(".evx-console-site .evx-session-consent");
  await page.evaluate(limits=>{
    const data = fixture.data;
    data.grant = null;
    data.host = {mobile_interpreter:true, ceiling:limits};
    data.requested = {programs:[]};
    data.declaration = {jobs:{}, programs:{
      shell:{capabilities:["terminal.io","network.http"],destinations:{"network.http":["*"]},
        usable:true,allow_run_once:true,limits,effective_limits:limits}
    }};
    fixture.view.show();
  }, limits);
  assert.equal(await enable.count(),0);
  assert.match(await consent.innerText(), /Guest network access is blocked/);
  assert.match(await consent.innerText(), /Allow once/);
  assert.doesNotMatch(await consent.innerText(), /Wildcard network access/);

  // A capable phone shows the same inspected scopes in the Console and
  // the trusted per-launch dialog. Test wrapping on a narrow screen.
  await page.setViewportSize({width:320,height:540});
  const target = ("a".repeat(58)+".").repeat(4)+"example.org:443";
  await page.evaluate(target=>{
    const {data,wrapper,view} = fixture;
    Object.assign(data.host,{mobile_interactive:true,terminal_options:true,terminal_resources:false});
    const shell = data.declaration.programs.shell;
    shell.capabilities.push("terminal.storage","network.udp");
    shell.destinations["network.udp"] = [target];
    view.show();
    Wrapper.prototype.actionEvxRequest.call({
      ...wrapper, event_xite_info:$.Deferred().resolve(), sendInner(msg){fixture.reply=msg;}
    }, {cmd:"evxRequest",params:{program:"shell",terminal_options:{persistent_storage:true}},id:32});
  },target);
  const dialog = page.getByRole("dialog",{name:"Start a terminal with saved data?"});
  await dialog.waitFor();
  assert.equal(await page.evaluate(()=>document.activeElement.textContent),"Deny");
  for (const panel of [dialog,consent]) {
    assert.match(await panel.innerText(),/Wildcard network access \(\*\) for HTTP and HTTPS/);
    assert.doesNotMatch(await panel.innerText(),/Guest network access is blocked/);
    assert.deepEqual(await panel.locator(".evx-session-target").allTextContents(),[target]);
  }
  assert.match(await dialog.innerText(),/read and replace its saved snapshot/);
  assert.ok(await dialog.locator(".message").evaluate(n=>n.scrollTop===0 && n.scrollWidth<=n.clientWidth+1));
  assert.deepEqual(await dialog.locator(".buttons a").allTextContents(),["Allow once","Deny"]);
  await dialog.locator(".button-choice-deny").click();
  await page.locator("dialog.evx-approval").waitFor({state:"detached"});
  assert.equal(await page.evaluate(()=>fixture.reply.result.granted),false);

  // Only the ordinary sibling can be enabled and use the saved limits.
  await page.evaluate(limits=>{
    const data = fixture.data;
    data.declaration.programs.calc = {usable:true,allow_run_once:true,capabilities:[],limits,effective_limits:limits};
    data.requested.programs = ["calc"];
    fixture.view.show();
  }, limits);
  await enable.click();
  assert.deepEqual(await page.evaluate(()=>fixture.consent),{cmd:"evxRequest",params:{}});
  await page.evaluate(limits=>{
    fixture.data.grant = {enabled:true,allow_run_once:true,covers_declaration:true,limits};
    fixture.view.show();
  }, limits);
  const grantCell = id => page.locator('[data-evx-detail="'+id+'"] tbody tr').first().locator("td").last();
  assert.equal(await grantCell("shell").textContent(), "Not applicable");
  assert.equal(await grantCell("calc").textContent(), "4 MiB");
  await page.evaluate(()=>{
    delete fixture.data.declaration.programs.shell;
    fixture.data.grant = null;
    fixture.view.show();
  });
  assert.equal(await enable.count(),1);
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
      // Closing removes the accessible role before the close listener
      // settles the request and removes the dialog from the document.
      await page.locator("dialog.evx-approval").waitFor({state:"detached"});
      assert.equal(await page.evaluate(()=>fixture.answer),choice);
    }
    await mobileTerminalChecks(page);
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
    await desktop.evaluate(({address,native})=>{
      const view=EvxConsoleView({xite_info:{address},...Wrapper.prototype,ws:{cmd(command,params,cb){
        cb(command==="evxActivity" ? {running:[address,native].map(xite=>({xite,program:"pull",trigger:"job"}))} : {error:"content.json declares no evx section"});
      }}},document.querySelector("main"));view.show();
    },{address,native});
    await desktop.getByRole("combobox").selectOption("all");
    for (const xite of [address,native]) {
      assert.equal(await desktop.getByRole("link",{name:xite}).getAttribute("href"),"https://"+xite+".epix/#EpixNet:Console:EVX");
    }
    await sourceChecks(browser);
    console.log("EVX Console browser checks passed");
  } finally { await browser.close(); }
}
main().catch(error=>{console.error(error);process.exitCode=1;});
