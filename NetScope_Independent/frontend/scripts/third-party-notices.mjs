// Include dependency notices with the browser build.
import fs from 'node:fs';
import path from 'node:path';
const root=process.cwd();
const lock=JSON.parse(fs.readFileSync(path.join(root,'package-lock.json'),'utf8'));
const output=['NetScope frontend — dependency notices','Generated from installed npm dependencies. Individual packages retain their original licenses.',''];
for(const [location,meta] of Object.entries(lock.packages??{})){
  if(!location.startsWith('node_modules/') || !fs.existsSync(location))continue;
  const pkg=path.join(location,'package.json');
  if(!fs.existsSync(pkg))continue;
  const data=JSON.parse(fs.readFileSync(pkg,'utf8'));
  const files=fs.readdirSync(location).filter(n=>/^(licen[cs]e|notice|copying)([._-].*)?$/i.test(n));
  output.push('='.repeat(72),data.name+' '+data.version,'License: '+(typeof data.license==='string'?data.license:JSON.stringify(data.license??meta.license??'See package metadata')));
  for(const f of files){const file=path.join(location,f);if(fs.statSync(file).isFile())output.push(f,fs.readFileSync(file,'utf8'));}
}
fs.mkdirSync('public',{recursive:true});
fs.writeFileSync('public/third-party-notices.txt',output.join('\n')+'\n');
