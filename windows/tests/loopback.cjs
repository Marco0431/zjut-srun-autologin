'use strict';
// A local account portal implemented specifically for these tests.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {execFile, execFileSync} = require('node:child_process');
const {promisify} = require('node:util');

const driver = path.resolve(__dirname, '../build/tests/test-driver.exe');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'srun-loopback-'));
const token = 'ab01'.repeat(16);
const user = 'sample-user', password = 'sample-pass', ip = '192.0.2.41';
let port, state, totalLogins = 0;
const args = action => [action, dir, String(port)];
const run = async action => (await promisify(execFile)(driver,args(action),{timeout:20000,windowsHide:true})).stdout.trim();
const reset = mode => { state = {mode,requests:[],online:false,challenged:false,logins:0}; };

function decodeInfo(info) {
    const alphabet='LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA';
    const standard='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    assert.ok(info.startsWith('{SRBX1}'));
    const encoded=info.slice(7).replace(/[^=]/g,c=>standard[alphabet.indexOf(c)]);
    const buf=Buffer.from(encoded,'base64'), words=[];
    for(let i=0;i<buf.length;i+=4) words.push(buf.readUInt32LE(i));
    const key=Buffer.from(token.slice(0,16)), n=words.length;
    let sum=Math.imul(6+Math.floor(52/n),0x9e3779b9)>>>0;
    for(let r=6+Math.floor(52/n);r>0;--r) {
        let y=words[0];
        for(let p=n-1;p>=0;--p) {
            const z=words[(p+n-1)%n];
            const a=(z>>>5)^(y<<2), b=(y>>>3)^(z<<4)^(sum^y);
            const k=key.readUInt32LE(((p&3)^((sum>>>2)&3))*4);
            y=words[p]=(words[p]-(a+b+(k^z)))>>>0;
        }
        sum=(sum-0x9e3779b9)>>>0;
    }
    const length=words.pop();
    const plain=Buffer.alloc(words.length*4);
    words.forEach((w,i)=>plain.writeUInt32LE(w,i*4));
    assert.ok(length>0 && length<=plain.length);
    return JSON.parse(plain.toString('utf8',0,length));
}

function handle(req,res) {
    assert.equal(req.method,'GET');
    const u=new URL(req.url,'http://127.0.0.1'), p=u.pathname, q=u.searchParams;
    state.requests.push(p);
    const send = obj => {
        const cb=q.get('callback');
        if(cb) assert.equal(cb,'campusStatus');
        res.end(cb ? cb+'('+JSON.stringify(obj)+');' : JSON.stringify(obj));
    };
    switch(p) {
    case '/cgi-bin/rad_user_info':
        return send({error:state.online || state.mode==='online' || (state.mode==='race' && state.challenged)
            ? 'ok' : state.mode==='unknown' ? 'indeterminate' : 'not_online_error'});
    case '/generate_204':
        return res.writeHead(state.mode==='internet'?204:503).end();
    case '/connecttest.txt':
        return res.end('offline example');
    case '/srun_portal_pc': {
        if(state.mode==='redirect') return res.writeHead(302,{Location:'/unexpected-redirect'}).end();
        const cfg={page:'account',ac_id:state.mode==='wrong-ac'?9:7,user_ip:ip,portal:{UserAgreeSwitch:true}};
        if(state.mode==='cross-origin') cfg.portal.AuthIP='portal.invalid';
        const html='<script>window.CONFIG='+JSON.stringify(cfg)+'</script>'+
            '<input id="username"><input id="password" type="password"><button id="login-account">Sign in</button>';
        return res.end(html);
    }
    case '/v1/srun_portal_agree_new': return send({code:0,data:{id:3}});
    case '/v1/srun_portal_agrees': return send({code:0,data:state.mode==='agreement'?[]:[3]});
    case '/v2/srun_portal_captcha_image_info': return send({code:0,data:state.mode==='captcha'?1:0});
    case '/cgi-bin/get_challenge':
        state.challenged=true;
        if(state.mode==='forget-during-check') execFileSync(driver,args('forget'),{windowsHide:true});
        return send({error:'ok',challenge:token,client_ip:ip});
    case '/cgi-bin/srun_portal': {
        assert.equal(q.get('action'),'login'); assert.equal(q.get('username'),user);
        assert.equal(q.get('ip'),ip); assert.equal(q.get('ac_id'),'7');
        assert.equal(q.get('n'),'200');assert.equal(q.get('type'),'1');
        const hmd5=crypto.createHmac('md5',token).update(password).digest('hex');
        assert.equal(q.get('password'),'{MD5}'+hmd5);
        const info=q.get('info');
        assert.deepEqual(decodeInfo(info),{username:user,password,ip,acid:7,enc_ver:'srun_bx1'});
        const check=crypto.createHash('sha1').update([user,hmd5,'7',ip,'200','1',info].map(x=>token+x).join('')).digest('hex');
        assert.equal(q.get('chksum'),check);
        ++state.logins; ++totalLogins;
        if(state.mode==='reject') return send({error:'credentials_rejected',ecode:'E2531'});
        assert.equal(state.mode,'success');
        state.online=true;
        return send({error:'ok'});
    }
    default: throw new Error('Unexpected endpoint in isolated test: '+p);
    }
}

async function main() {
    const server=http.createServer(handle);
    await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
    port=server.address().port;
    try {
        reset('setup');
        await run('first-run');
        assert.deepEqual(state.requests,[]);
        for (const [mode,expected,login=0] of [
            ['online','AlreadyOnline'], ['internet','InternetAvailable'], ['unknown','PortalStatusUnknown'],
            ['agreement','AgreementRequired'], ['captcha','CaptchaRequired'], ['wrong-ac','AcIdMismatch'],
            ['cross-origin','UnsupportedPortal'], ['redirect','LoginHelperError'], ['race','AlreadyOnline'],
            ['success','Authenticated',1], ['reject','CredentialRejected',1], ['blocked','AccountNeedsAttention']
        ]) {
            reset(mode);
            assert.equal(await run('check'),expected,mode);
            assert.equal(state.logins,login,mode);
        }
        await run('remember');
        reset('read-only'); assert.equal(await run('read-only'),'OfflineCheckOnly');assert.equal(state.logins,0);
        await run('quiet'); reset('quiet');assert.equal(await run('check'),'QuietHours');assert.deepEqual(state.requests,[]);
        await run('allow');
        reset('forget-during-check'); assert.equal(await run('check'),'AccountChanged');assert.equal(state.logins,0);
        reset('forgotten');assert.equal(await run('check'),'PasswordNotSaved');assert.deepEqual(state.requests,[]);
        await run('remember');
        console.log(await run('benchmark'));
        assert.equal(totalLogins,2);
        console.log('PASS: empty installation, Add and Save, DPAPI profile, verified challenge-response login, session and quiet-hour guards, redirects, agreement, CAPTCHA, scoped credentials and zero logout requests.');
    } finally {
        await new Promise(resolve=>server.close(resolve));
        fs.rmSync(dir,{recursive:true,force:true});
    }
}
main().catch(err=>{console.error(err);process.exitCode=1;});
