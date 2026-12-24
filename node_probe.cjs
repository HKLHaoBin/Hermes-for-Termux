'use strict';
// Only the installed launcher can pass. Never print env, paths outside the
// payload, network addresses, command output or exception text.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {execFileSync} = require('node:child_process');
const dns = require('node:dns').promises;
const tls = require('node:tls');
const root = fs.realpathSync(__dirname);
const prefix = '/data/data/com.termux/files/usr';
const base = root + '/tools/node' + prefix;
const exe = base + '/bin/node';
const bin = root + '/bin';
const cli = root + '/tools/npm/lib/node_modules/npm/bin/npm-cli.js';
const mode = process.argv[2];
let stage = 'platform';
function check(ok) { if (!ok) throw new Error(stage); }
function digest(file) { return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'); }
function maps() {
  const files = new Set();
  for (const line of fs.readFileSync('/proc/self/maps', 'utf8').split('\n')) {
    const m = line.match(/^(?:\S+\s+){5}(\/.*)$/);
    if (m) files.add(m[1]);
  }
  const libs = ['libz.so.1','libcares.so','libsqlite3.so','libffi.so','libcrypto.so.4','libssl.so.4',
    'libicui18n.so.79','libicuuc.so.79','libicudata.so.79','libc++_shared.so'];
  const expected = [exe, ...libs.map(n => base + '/lib/' + n)];
  for (const file of expected) check(files.has(file));
  const libc = fs.realpathSync('/system/lib64/libc.so');
  const docker = prefix + '/opt/aosp/lib64/libc.so';
  if (libc === docker) check(digest(libc) === 'f9eacc7c6402ae1cca97e6e080340e12203bcd43cb44b054522239a7eed64fc4');
  else check(['/system/lib64/libc.so','/apex/com.android.runtime/lib64/bionic/libc.so'].includes(libc));
  check(files.has(libc));
  for (const file of files) {
    if (!/\.so(?:\.|$| )/.test(path.basename(file)) || expected.includes(file)) continue;
    check(!libs.includes(path.basename(file)) && !/lib(?:python|avcodec|avformat)|lib(?:crypto|ssl)\.so\.3|legacy\.so/.test(path.basename(file)));
    check(file.startsWith('/system/lib64/') || file.startsWith('/apex/') ||
      (libc === docker && file.startsWith(prefix + '/opt/aosp/lib64/')));
  }
  return {private:expected.map(p => path.relative(root,p)), libc:libc === docker ? 'image' : 'system'};
}
function local() {
  stage = 'home';
  check(path.isAbsolute(process.env.HFT_HOME || ''));
  const home = fs.realpathSync(process.env.HFT_HOME);
  check(home !== root && !home.startsWith(root + '/'));
  const cwd = fs.mkdtempSync(path.join(home,'node test-'));
  try {
    const env = {HOME:cwd,HFT_HOME:cwd,TMPDIR:cwd,PATH:bin+':'+prefix+'/bin:/system/bin',
      PREFIX:prefix,npm_config_offline:'true',npm_config_audit:'false',npm_config_fund:'false',
      LD_LIBRARY_PATH:root+'/runtime-libs/lib'};
    function run(cmd,...args) {
      stage = cmd;
      return execFileSync(bin+'/'+cmd,args,{cwd,env,encoding:'utf8',timeout:30000,
        stdio:['ignore','pipe','pipe']}).trim();
    }
    const npm = run('npm','--version');
    const npx = run('npx','--version');
    check(npm === '12.2.2' && npx === npm);
    fs.writeFileSync(cwd+'/package.json', JSON.stringify({name:'hft-smoke',version:'1.0.0',private:true,
      scripts:{smoke:'node child.cjs npm'}}));
    fs.writeFileSync(cwd+'/child.cjs', `
      const local = require('node:child_process').execFileSync('hft-local',['--child'],
        {encoding:'utf8',timeout:5000,stdio:['ignore','pipe','pipe']});
      console.log(JSON.stringify([process.argv[2],process.execPath,process.version,
        process.env.npm_node_execpath,process.env.npm_execpath,process.env.LD_LIBRARY_PATH || null,local]));`);
    const tool = cwd+'/node_modules/.bin/hft-local';
    fs.mkdirSync(path.dirname(tool),{recursive:true});
    // Only the initial npx call starts Node. Nested calls report the resolved executable.
    fs.writeFileSync(tool, `#!${prefix}/bin/sh
if [ "$#" -eq 0 ]; then exec node child.cjs npx; fi
[ "$#" -eq 1 ] && [ "$1" = --child ] || exit 2
printf '%s' "$0"
`,{mode:0o755});
    for (const cmd of ['npm','npx']) {
      const out = cmd === 'npm' ? run(cmd,'--offline','--silent','run','smoke') :
        run(cmd,'--offline','--yes=false','hft-local');
      check(out === JSON.stringify([cmd,exe,process.version,exe,cli,null,tool]));
    }
    return {npm,npx,local:['npm run smoke','npx hft-local'],npm_execpath:path.relative(root,cli)};
  } finally { fs.rmSync(cwd,{recursive:true,force:true}); }
}
async function online(ca) {
  const host = 'registry.npmjs.org';
  stage = 'dns';
  const [system, addresses] = await Promise.all([dns.lookup(host,{all:true}),dns.resolve4(host)]);
  check(system.length && addresses.length);
  stage = 'tls';
  const protocol = await new Promise((resolve,reject) => {
    const socket = tls.connect({host,port:443,servername:host,ca,rejectUnauthorized:true,minVersion:'TLSv1.2'});
    socket.setTimeout(15000,()=>socket.destroy(new Error('timeout')));
    socket.once('error',reject);
    socket.once('secureConnect',()=>{
      const cert = socket.getPeerCertificate();
      if (!socket.authorized || tls.checkServerIdentity(host,cert) || !tls.checkServerIdentity('invalid.invalid',cert)) reject(new Error('identity'));
      else resolve(socket.getProtocol());
      socket.destroy();
    });
  });
  return {host,dns:{lookup:system.length,resolve4:addresses.length},tls:{protocol,authorized:true,wrongNameRejected:true}};
}
async function main() {
  check(process.platform === 'android' && process.arch === 'arm64');
  stage = 'entry';
  check(['offline','online'].includes(mode) && process.argv.length === 3 && process.version === 'v26.15.1');
  check(process.execPath === exe && process.env.HERMES_NODE === bin+'/node' && !process.env.LD_LIBRARY_PATH);
  check(digest(exe) === '8d26a0e43e3c1c111bf11e83a9a5bb7f5349ecd72cb759f06bd4df74022acf2d');
  const ca = base+'/etc/tls/cert.pem';
  check(digest(ca) === 'e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12');
  stage = 'maps'; maps();
  const tools = local();
  const network = mode === 'online' ? await online(fs.readFileSync(ca)) : null;
  stage = 'maps';
  console.log(JSON.stringify({ok:true,mode,node:process.version,platform:process.platform,arch:process.arch,
    openssl:process.versions.openssl,icu:process.versions.icu,maps:maps(),...tools,network}));
}
function fail() { console.error('node probe failed: '+stage); process.exit(1); }
const timer = setTimeout(fail,60000);
main().then(()=>clearTimeout(timer),fail);
