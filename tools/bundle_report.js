// Makes one HTML file of a client report (the report page and its data folder), so that it can be locked as one
// page by tools/encrypt.js.
//   node tools/bundle_report.js <folder with the report .html and data\b*.js> <out.plain.html>
// The report is not changed except for one line: it fetched each block of its file map from data/b<N>.js; here the
// blocks are carried in the page and handed to it from memory. Nothing else of the report is touched.
const fs=require('fs'),path=require('path');
const [dir,out]=process.argv.slice(2),BOM=String.fromCharCode(0xFEFF),noBom=s=>s.startsWith(BOM)?s.slice(1):s;
if(!dir||!out){console.error('usage: node tools/bundle_report.js <report folder> <out.plain.html>');process.exit(1);}
const name=fs.readdirSync(dir).find(f=>f.endsWith('.html')&&f!=='index.html');
let html=noBom(fs.readFileSync(path.join(dir,name),'utf8'));
const LOAD="script.src='data/b'+id+'.js';";
if(html.split(LOAD).length!==2)throw new Error('the line that loads a block was not found exactly once');
html=html.replace(LOAD,'script.src=window.FT_BLOCK(id);');
const blocks={};
for(const f of fs.readdirSync(path.join(dir,'data'))){const m=/^b(\d+)\.js$/.exec(f);if(m)blocks[m[1]]=noBom(fs.readFileSync(path.join(dir,'data',f),'utf8'));}
const js='<script>window.FT_BLOCKS='+JSON.stringify(blocks).replace(/</g,'\\u003c')
  +';window.FT_BLOCK=function(id){return URL.createObjectURL(new Blob([window.FT_BLOCKS[id]],{type:"text/javascript"}));};</script>';
const at=html.toLowerCase().indexOf('<head>');
if(at<0)throw new Error('no <head> in the report');
html=html.slice(0,at+6)+js+html.slice(at+6);
fs.writeFileSync(out,html,'utf8');
console.log('report '+name+', '+Object.keys(blocks).length+' blocks -> '+out+' ('+fs.statSync(out).size+' bytes)');
