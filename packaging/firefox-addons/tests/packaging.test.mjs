import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
const root=fileURLToPath(new URL('../',import.meta.url));
const pythonOptions={env:{...process.env,PYTHONDONTWRITEBYTECODE:'1'},stdio:'pipe'};
test('fixed local anchors are staged for Linux/Windows and macOS without changing original precomplete',()=>{
 const temporary=mkdtempSync(join(tmpdir(),'epix-addon-package-'));
 try{for(const relative of ['firefox','Firefox.app/Contents/Resources']){
  const dir=join(temporary,relative);mkdirSync(dir,{recursive:true});const original='remove "browser/omni.ja"\n';writeFileSync(join(dir,'precomplete'),original);
  execFileSync('python3',[join(root,'install.py'),dir],pythonOptions);
  assert.equal(readFileSync(join(dir,'precomplete'),'utf8'),original);
  for(const name of ['epix-addons.cfg','defaults/pref/epix-addons.js','distribution/epix-addon-installer/manager.sys.mjs','distribution/epix-addon-installer/policy.sys.mjs','distribution/epix-addon-installer/manager.xhtml'])assert.ok(existsSync(join(dir,name)),name);
  assert.equal(readFileSync(join(dir,'epix-addons.cfg'),'utf8'),readFileSync(join(root,'epix-addons.cfg'),'utf8'));
  assert.deepEqual(readFileSync(join(dir,'distribution/epix-addon-installer/xite-address.sys.mjs')),readFileSync(join(root,'xite-address.sys.mjs')));
  assert.deepEqual(readFileSync(join(dir,'distribution/epix-addon-installer/browser-routing.sys.mjs')),readFileSync(join(root,'browser-routing.sys.mjs')));
  assert.deepEqual(readFileSync(join(dir,'distribution/epix-addon-installer/epix-address.js')),readFileSync(join(root,'../../crates/epix-browser/assets/epix-address.js')));
  assert.deepEqual(readFileSync(join(dir,'distribution/epix-addon-installer/welcome.sys.mjs')),readFileSync(join(root,'welcome.sys.mjs')));
  assert.deepEqual(readFileSync(join(dir,'distribution/epix-addon-installer/welcome.png')),readFileSync(join(root,'../linux/icons/epix-128.png')));
  assert.deepEqual(readFileSync(join(dir,'distribution/epix-addon-installer/theme.sys.mjs')),readFileSync(join(root,'theme.sys.mjs')));
  assert.deepEqual(readFileSync(join(dir,'distribution/epix-addon-installer/theme/manifest.json')),readFileSync(join(root,'../../shells/epix-theme/manifest.json')));
 }}finally{rmSync(temporary,{recursive:true,force:true})}
});
test('packaging refuses a precomplete that would remove the custom guard during Mozilla update',()=>{
 const temporary=mkdtempSync(join(tmpdir(),'epix-addon-package-'));try{writeFileSync(join(temporary,'precomplete'),'remove "epix-addons.cfg"\n');assert.throws(()=>execFileSync('python3',[join(root,'install.py'),temporary],pythonOptions));}finally{rmSync(temporary,{recursive:true,force:true})}
});
test('bundled Firefox restricts existing extensions without uninstalling or exempting per-ID rules',()=>{
 const temporary=mkdtempSync(join(tmpdir(),'epix-addon-permissions-'));
 try{
  const path=join(temporary,'distribution','policies.json');
  mkdirSync(join(temporary,'distribution'));
  const id='custom@example.invalid',certificates={Install:['epix-ca.pem']};
  const custom={blocked_permissions:['downloads'],allowed_permissions:['proxy','storage']};
  writeFileSync(path,JSON.stringify({policies:{Certificates:certificates,ExtensionSettings:{[id]:custom}}}));
  for(let i=0;i<2;i++)execFileSync('python3',[join(root,'install.py'),temporary],pythonOptions);
  const {policies}=JSON.parse(readFileSync(path,'utf8'));
  const blocked=['proxy','dns','privacy','browserSettings'];
  assert.deepEqual(policies.Certificates,certificates);
  assert.deepEqual(policies.ExtensionSettings,{
   '*':{blocked_permissions:blocked},
   [id]:{blocked_permissions:['downloads',...blocked],allowed_permissions:['storage']},
  });
 }finally{rmSync(temporary,{recursive:true,force:true})}
});
