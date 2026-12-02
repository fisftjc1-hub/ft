// Builds a password-protected page from a plain HTML file.
//   node tools/encrypt.js <plain.html> <password> <out.html> [--title T] [--note N] [--theme dark|light] [--keep KEY]   (in Git Bash a KEY that starts with / is turned into a Windows path: use a plain word)
// The plain page is gzipped, then encrypted with AES-256-GCM; the key comes from the password through
// PBKDF2-SHA256 (600,000 rounds, random salt). The page asks for the password and decrypts in the browser, so the
// server only ever holds the encrypted text. The plain file and the password are never written into the output.
// The protection is only as strong as the password: anybody can download the page and try passwords offline.
//   --title  the title of the page and the heading over the box (default: the <title> of the plain file)
//   --note   the line under the heading
//   --keep   the name under which the tab remembers the password (pages with the same name and the same password
//            open each other without asking again; default: the path of the page)
// From the head of the plain file the page takes over what a phone needs to put it on its home screen (viewport,
// theme colour, icon, manifest), so that this still works on the locked page.
const fs=require('fs'),zlib=require('zlib'),crypto=require('crypto');
const args=process.argv.slice(2),opt={};
for(let i=args.length-2;i>=0;i--)if(/^--(title|note|theme|keep)$/.test(args[i])){opt[args[i].slice(2)]=args[i+1];args.splice(i,2);}
const [src,password,out]=args;
if(!src||!password||!out){console.error('usage: node tools/encrypt.js <plain.html> <password> <out.html> [--title T] [--note N] [--theme dark|light] [--keep KEY]   (in Git Bash a KEY that starts with / is turned into a Windows path: use a plain word)');process.exit(1);}
const esc=s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/"/g,'&quot;');
const plain=fs.readFileSync(src),top=plain.subarray(0,6000).toString('utf8');
const title=opt.title||((/<title>([^<]*)<\/title>/.exec(top)||[])[1])||'';
const note=opt.note||'請輸入密碼開啟。',dark=(opt.theme||'dark')==='dark';
const viewport=(/<meta name="viewport"[^>]*>/.exec(top)||['<meta name="viewport" content="width=device-width,initial-scale=1">'])[0];
const extra=(top.match(/<meta name="(?:theme-color|apple-mobile-web-app[^"]*|mobile-web-app-capable)"[^>]*>|<link rel="(?:apple-touch-icon|manifest)"[^>]*>/g)||[]).join('\n');
const ROUNDS=600000,salt=crypto.randomBytes(16),iv=crypto.randomBytes(12);
const key=crypto.pbkdf2Sync(Buffer.from(password,'utf8'),salt,ROUNDS,32,'sha256');
const packed=zlib.gzipSync(plain,{level:9});
const c=crypto.createCipheriv('aes-256-gcm',key,iv);
const body=Buffer.concat([c.update(packed),c.final(),c.getAuthTag()]);   // WebCrypto expects the tag at the end
const b64=body.toString('base64').replace(/(.{120})/g,'$1\n');
const css=dark
 ?'html,body{height:100%;margin:0}body{display:flex;align-items:center;justify-content:center;background:#000;color:#e8e9f0;font:16px/1.6 "Segoe UI","Microsoft JhengHei","Noto Sans TC",sans-serif}\nform{background:#12131c;border:1px solid #2b2e3a;border-radius:12px;padding:28px 30px;width:min(420px,calc(100vw - 48px));box-sizing:border-box}\nh1{font-size:20px;font-weight:600;margin:0 0 4px}p{margin:0 0 16px;color:#8b90a0;font-size:14px}\nlabel{display:block;font-size:14px;margin-bottom:6px;color:#c9cbd3}\ninput{width:100%;box-sizing:border-box;font:inherit;padding:9px 11px;border:1px solid #3a3e4f;border-radius:8px;background:#06060a;color:#f2f2f5}\ninput:focus{outline:2px solid #FFE600;outline-offset:1px}\nbutton{margin-top:14px;width:100%;font:inherit;font-weight:600;padding:10px;border:0;border-radius:8px;background:#FFE600;color:#111;cursor:pointer}\nbutton[disabled]{opacity:.6;cursor:default}\n#msg{min-height:22px;margin-top:10px;font-size:14px;color:#ff7a6e}#msg.busy{color:#8b90a0}'
 :'html,body{height:100%;margin:0}body{display:flex;align-items:center;justify-content:center;background:#f6f7f9;color:#1c2c3c;font:16px/1.6 "Segoe UI","Microsoft JhengHei","Noto Sans TC",sans-serif}\nform{background:#fff;border:1px solid #dfe5ec;border-radius:12px;padding:28px 30px;width:min(420px,calc(100vw - 48px));box-sizing:border-box;box-shadow:0 6px 24px rgba(18,48,74,.08)}\nh1{font-size:20px;margin:0 0 4px}p{margin:0 0 16px;color:#607689;font-size:14px}\nlabel{display:block;font-size:14px;margin-bottom:6px}\ninput{width:100%;box-sizing:border-box;font:inherit;padding:9px 11px;border:1px solid #b9c9d6;border-radius:8px}\ninput:focus{outline:2px solid #1b648d;outline-offset:1px}\nbutton{margin-top:14px;width:100%;font:inherit;font-weight:600;padding:10px;border:0;border-radius:8px;background:#1b4f72;color:#fff;cursor:pointer}\nbutton[disabled]{opacity:.6;cursor:default}\n#msg{min-height:22px;margin-top:10px;font-size:14px;color:#9b1c1c}#msg.busy{color:#607689}';
const page=`<!doctype html>
<html lang="zh-Hant"><head><meta charset="utf-8">${viewport}
<meta name="robots" content="noindex,nofollow">
${extra}
<title>${esc(title)}</title>
<style>
${css}
</style></head><body>
<form id="gate" autocomplete="off">
<h1>${esc(title)}</h1><p>${esc(note)}</p>
<label for="pw">密碼</label><input id="pw" type="password" autofocus autocapitalize="off" autocorrect="off" spellcheck="false">
<button id="go" type="submit">開啟</button><div id="msg" role="alert"></div>
<noscript>這個頁面需要啟用 JavaScript 才能開啟。</noscript>
</form>
<script type="application/octet-stream" id="payload">
${b64}
</script>
<script>
(function(){
  var SALT="${salt.toString('base64')}",IV="${iv.toString('base64')}",ROUNDS=${ROUNDS},KEEP=${JSON.stringify(opt.keep?'pass:'+opt.keep:'')}||"pass:"+location.pathname;
  var form=document.getElementById("gate"),pw=document.getElementById("pw"),go=document.getElementById("go"),msg=document.getElementById("msg");
  function bytes(b64){var s=atob(b64.replace(/\\s+/g,"")),a=new Uint8Array(s.length);for(var i=0;i<s.length;i++)a[i]=s.charCodeAt(i);return a;}
  function say(t,busy){msg.textContent=t;msg.className=busy?"busy":"";}
  async function open(password,quiet){
    if(!window.crypto||!crypto.subtle||typeof DecompressionStream==="undefined"){say("這個瀏覽器不支援開啟所需的功能，請改用新版的 Chrome、Edge、Safari 或 Firefox。");return false;}
    go.disabled=true;say("解密中…",true);
    try{
      var base=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveKey"]);
      var key=await crypto.subtle.deriveKey({name:"PBKDF2",salt:bytes(SALT),iterations:ROUNDS,hash:"SHA-256"},base,{name:"AES-GCM",length:256},false,["decrypt"]);
      var packed=await crypto.subtle.decrypt({name:"AES-GCM",iv:bytes(IV)},key,bytes(document.getElementById("payload").textContent));
      var html=await new Response(new Blob([packed]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
      try{sessionStorage.setItem(KEEP,password);}catch(e){}
      document.open();document.write(html);document.close();
      return true;
    }catch(e){
      try{sessionStorage.removeItem(KEEP);}catch(x){}
      go.disabled=false;say(quiet?"":"密碼不正確。");if(!quiet){pw.select();}
      return false;
    }
  }
  form.addEventListener("submit",function(e){e.preventDefault();var v=pw.value.trim();if(v)open(v,false);});
  // same tab, already opened once: no need to type it again after a reload
  var kept=null;try{kept=sessionStorage.getItem(KEEP);}catch(e){}
  // A link may carry the password after the # (that part is not sent to the server): #k=<password>, or
  // #13&k=<password> to open at a page. It is taken out of the address at once, so that it is not left on the
  // screen; whatever else stood after the # (the page) stays.
  var fromLink=null;
  try{
    var parts=location.hash.slice(1).split("&"),rest=[];
    for(var n=0;n<parts.length;n++){if(fromLink===null&&parts[n].slice(0,2)==="k=")fromLink=decodeURIComponent(parts[n].slice(2)).trim();else if(parts[n])rest.push(parts[n]);}
    if(fromLink!==null)history.replaceState(null,"",location.pathname+location.search+(rest.length?"#"+rest.join("&"):""));
  }catch(e){}
  if(fromLink)open(fromLink,false).then(function(ok){if(!ok){say("連結裡的密碼不正確，請手動輸入。");if(kept)open(kept,true);}});
  else if(kept)open(kept,true);
})();
</script>
</body></html>
`;
fs.writeFileSync(out,page,'utf8');
// self-check: decrypt what was just written, the way the page will
const written=fs.readFileSync(out,'utf8');
const pay=Buffer.from(written.match(/id="payload">([\s\S]*?)<\/script>/)[1].replace(/\s+/g,''),'base64');
const d=crypto.createDecipheriv('aes-256-gcm',key,iv);d.setAuthTag(pay.subarray(pay.length-16));
const back=zlib.gunzipSync(Buffer.concat([d.update(pay.subarray(0,pay.length-16)),d.final()]));
if(!back.equals(plain))throw new Error('self-check failed: decrypted text differs from the plain file');
if(written.includes(password))throw new Error('the password appears in the output');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
console.log('plain  '+plain.length+' bytes  sha256 '+sha(plain));
console.log('output '+fs.statSync(out).size+' bytes  sha256 '+sha(fs.readFileSync(out)));
console.log('self-check: decrypts back to the plain file');
