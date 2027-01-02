import { inflateSync, strFromU8 } from "fflate";
import { decompress as zstdDecompress } from "fzstd";

interface Env {
  DB: D1Database;
  PACKAGES: R2Bucket;
  APP_ORIGIN: string;
  GITHUB_REDIRECT_URI: string;
  SESSION_TTL_SECONDS: string;
  MAX_PACKAGE_BYTES: string;
  VT_REQUIRED: string;
  GITHUB_CLIENT_ID: string;
  GITHUB_CLIENT_SECRET: string;
  SESSION_SECRET: string;
  VIRUSTOTAL_API_KEY: string;
  ADMIN_GITHUB_IDS: string;
}
type User = { id: string; login: string; name: string | null; avatar: string | null; admin: boolean };
type ModMeta = {
  id: string; name: string; version: string; description?: string; geode?: string;
  gd?: Record<string, string | null>; developers?: Array<string | { username?: string; name?: string }>;
  repository?: string; developer?: string; about?: string; changelog?: string; logo?: Uint8Array; links?: Record<string, string | null>; tags?: string[];
  early_load?: boolean; "early-load"?: boolean; "requires-patching"?: boolean; api?: boolean; dependencies?: unknown[]; incompatibilities?: unknown[];
  [key: string]: unknown;
};
const json = (data: unknown, status = 200, headers: HeadersInit = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers } });
const envelope = (payload: unknown, status = 200) => json({ error: "", payload }, status);
const fail = (message: string, status = 400) => json({ error: message, payload: null }, status);
const id = () => crypto.randomUUID();
const now = () => new Date().toISOString();
const enc = new TextEncoder();
const b64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const fromB64url = (s: string) => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")), c => c.charCodeAt(0));
async function sign(value: string, secret: string) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name:"HMAC", hash:"SHA-256" }, false, ["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(value))));
}
async function sessionToken(user: User, env: Env) {
  const exp = Math.floor(Date.now()/1000) + Number(env.SESSION_TTL_SECONDS || 604800);
  const payload = b64url(enc.encode(JSON.stringify({ ...user, exp })));
  return payload + "." + await sign(payload, env.SESSION_SECRET);
}
async function getUser(req: Request, env: Env): Promise<User | null> {
  const raw = req.headers.get("cookie") || "";
  const cookieToken = raw.split(";").map(x=>x.trim()).find(x=>x.startsWith("emi_session="))?.slice(12);
  const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i,"") || cookieToken;
  if (!token || !env.SESSION_SECRET) return null;
  const [payload, signature] = token.split(".");
  if (!payload || !signature || await sign(payload, env.SESSION_SECRET) !== signature) return null;
  try { const u = JSON.parse(new TextDecoder().decode(fromB64url(payload))); if (u.exp < Date.now()/1000) return null; return u as User; } catch { return null; }
}
const isAdmin = (u: User, env: Env) => (env.ADMIN_GITHUB_IDS || "").split(",").map(x=>x.trim()).filter(Boolean).includes(u.id);
async function requireUser(req: Request, env: Env) { const u=await getUser(req,env); return u ? u : null; }
async function applyPackageMetadata(env:Env,modId:string,meta:any,logoKey:string|null) {
  await env.DB.prepare("UPDATE mods SET name=?,description=?,about=?,repository=?,homepage=?,source_url=?,community_url=?,developers_json=?,tags_json=?,logo_key=COALESCE(?,logo_key),updated_at=? WHERE id=?")
    .bind(String(meta.name||modId),String(meta.description||""),String(meta.about||""),String(meta.repository||""),meta.links?.homepage||null,meta.links?.source||null,meta.links?.community||null,JSON.stringify(developers(meta as ModMeta)),JSON.stringify(meta.tags||[]),logoKey,now(),modId).run();
}
async function audit(env: Env, actor: string, action: string, targetType: string, targetId: string, details: unknown = {}) {
  await env.DB.prepare("INSERT INTO audit_log(id,actor_id,action,target_type,target_id,details_json) VALUES(?,?,?,?,?,?)").bind(id(),actor,action,targetType,targetId,JSON.stringify(details)).run();
}
function cors(req: Request, env: Env, response: Response) {
  const origin=req.headers.get("origin");
  const h=new Headers(response.headers);
  if (origin === env.APP_ORIGIN) { h.set("access-control-allow-origin",origin); h.set("access-control-allow-credentials","true"); h.set("vary","Origin"); }
  h.set("access-control-allow-methods","GET,POST,PATCH,DELETE,OPTIONS");
  h.set("access-control-allow-headers","content-type,authorization");
  return new Response(response.body,{status:response.status,headers:h});
}
function slug(s: string) { return s.toLowerCase().replace(/[^a-z0-9._-]+/g,"-").replace(/^-+|-+$/g,"").slice(0,100); }
function safeReleaseUrl(value: string) {
  try { const u=new URL(value); return u.protocol==="https:" && u.hostname==="github.com" && u.pathname.includes("/releases/download/"); } catch { return false; }
}
async function fetchReleaseAsset(source:string,maxBytes:number) {
  let current=new URL(source), response:Response|undefined;
  const allowed=new Set(["github.com","objects.githubusercontent.com","release-assets.githubusercontent.com","github-releases.githubusercontent.com"]);
  for(let hop=0;hop<5;hop++) {
    if(current.protocol!=="https:" || !allowed.has(current.hostname)) throw new Error("Release redirected to an unsupported host.");
    response=await fetch(current.toString(),{redirect:"manual",headers:{"user-agent":"EMI-Index"}});
    if(response.status>=300 && response.status<400) {
      const location=response.headers.get("location");
      if(!location) throw new Error("GitHub release returned an invalid redirect.");
      current=new URL(location,current);
      continue;
    }
    break;
  }
  if(!response || !response.ok) throw new Error(`Release download failed (HTTP ${response?.status||0}).`);
  const length=Number(response.headers.get("content-length")||0);
  if(length>maxBytes) throw new Error("Package exceeds the configured size limit.");
  if(!response.body) throw new Error("GitHub returned an empty release response.");
  const reader=response.body.getReader(),chunks:Uint8Array[]=[];let total=0;
  while(true) {
    const part=await reader.read();if(part.done)break;
    total+=part.value.byteLength;
    if(total>maxBytes) {await reader.cancel();throw new Error("Package exceeds the configured size limit.");}
    chunks.push(part.value);
  }
  const result=new Uint8Array(total);let offset=0;
  for(const chunk of chunks){result.set(chunk,offset);offset+=chunk.byteLength;}
  return result.buffer as ArrayBuffer;
}
async function sha256(buf: ArrayBuffer) {
  const h=await crypto.subtle.digest("SHA-256",buf);
  return [...new Uint8Array(h)].map(x=>x.toString(16).padStart(2,"0")).join("");
}
function inspectZip(data:Uint8Array) {
  const view=new DataView(data.buffer,data.byteOffset,data.byteLength);
  let end=-1;
  for(let i=data.byteLength-22;i>=Math.max(0,data.byteLength-65557);i--) {
    if(view.getUint32(i,true)===0x06054b50){end=i;break;}
  }
  if(end<0) throw new Error("Invalid .geode ZIP archive.");
  const entries=view.getUint16(end+10,true),directoryOffset=view.getUint32(end+16,true);
  if(entries===0xffff || directoryOffset===0xffffffff) throw new Error("ZIP64 packages are not supported by this upload validator.");
  let offset=directoryOffset,total=0,hasMetadata=false;
  for(let i=0;i<entries;i++) {
    if(offset+46>data.byteLength || view.getUint32(offset,true)!==0x02014b50) throw new Error("Invalid ZIP central directory.");
    const compressed=view.getUint32(offset+20,true),uncompressed=view.getUint32(offset+24,true);
    const nameLength=view.getUint16(offset+28,true),extraLength=view.getUint16(offset+30,true),commentLength=view.getUint16(offset+32,true);
    if(uncompressed===0xffffffff || compressed===0xffffffff) throw new Error("ZIP64 entries are not supported.");
    const name=strFromU8(data.subarray(offset+46,offset+46+nameLength));
    total+=uncompressed;
    if(total>64*1024*1024) throw new Error("The uncompressed package exceeds the 64 MB Worker safety limit.");
    if(name==="mod.json") {hasMetadata=true;if(uncompressed>128*1024) throw new Error("mod.json exceeds the 128 KB metadata limit.");}
    offset+=46+nameLength+extraLength+commentLength;
  }
  if(!hasMetadata) throw new Error("The .geode package does not contain a root mod.json.");
}
async function resolveLatestGeodeAsset(repository:string) {
  const match=repository.trim().match(/^(?:https:\/\/github\.com\/)?([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/?$/);
  if(!match) throw new Error("Enter a GitHub repository as username/repository.");
  const owner=match[1],repo=match[2].replace(/\.git$/i,"");
  const response=await fetch(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/releases/latest`,{headers:{accept:"application/vnd.github+json","user-agent":"EMI-Index"}});
  if(response.status===404) throw new Error("No published GitHub release was found for that repository.");
  if(!response.ok) throw new Error(`GitHub release lookup failed (HTTP ${response.status}).`);
  const release:any=await response.json();
  const assets=Array.isArray(release.assets)?release.assets:[];
  const packages=assets.filter((asset:any)=>typeof asset.name==="string" && asset.name.toLowerCase().endsWith(".geode") && typeof asset.browser_download_url==="string");
  if(!packages.length) throw new Error("The latest GitHub release has no .geode package asset.");
  if(packages.length>1) throw new Error("The latest release contains multiple .geode assets. Please make sure the repository's latest release has only one .geode asset.");
  return {url:String(packages[0].browser_download_url),filename:String(packages[0].name),repository:`https://github.com/${owner}/${repo}`};
}
function extractPackageFiles(data:Uint8Array) {
  const view=new DataView(data.buffer,data.byteOffset,data.byteLength);
  let end=-1;
  for(let i=data.byteLength-22;i>=Math.max(0,data.byteLength-65557);i--) if(view.getUint32(i,true)===0x06054b50){end=i;break;}
  if(end<0) throw new Error("Invalid .geode ZIP archive.");
  const entries=view.getUint16(end+10,true),directoryOffset=view.getUint32(end+16,true);
  if(entries===0xffff || directoryOffset===0xffffffff) throw new Error("ZIP64 packages are not supported by this upload validator.");
  const wanted=new Set(["mod.json","about.md","changelog.md","logo.png"]);
  const files:Record<string,Uint8Array>=Object.create(null);
  let offset=directoryOffset;
  for(let i=0;i<entries;i++) {
    if(offset+46>data.byteLength || view.getUint32(offset,true)!==0x02014b50) throw new Error("Invalid ZIP central directory.");
    const method=view.getUint16(offset+10,true),compressed=view.getUint32(offset+20,true),uncompressed=view.getUint32(offset+24,true);
    const nameLength=view.getUint16(offset+28,true),extraLength=view.getUint16(offset+30,true),commentLength=view.getUint16(offset+32,true),localOffset=view.getUint32(offset+42,true);
    const name=strFromU8(data.subarray(offset+46,offset+46+nameLength)).replace(/\\/g,"/");
    const basename=name.split("/").pop()?.toLowerCase()||"";
    const targetName=wanted.has(name) ? name : basename==="logo.png" ? "logo.png" : null;
    if(targetName) {
      if(uncompressed===0xffffffff || compressed===0xffffffff || localOffset===0xffffffff) throw new Error("ZIP64 entries are not supported.");
      if(localOffset+30>data.byteLength || view.getUint32(localOffset,true)!==0x04034b50) throw new Error("Invalid ZIP local file header.");
      const localNameLength=view.getUint16(localOffset+26,true),localExtraLength=view.getUint16(localOffset+28,true);
      const start=localOffset+30+localNameLength+localExtraLength,endData=start+compressed;
      if(endData>data.byteLength) throw new Error("ZIP entry extends beyond the package.");
      const packed=data.subarray(start,endData);
      let unpacked:Uint8Array;
      if(method===0) unpacked=packed.slice();
      else if(method===8) unpacked=inflateSync(packed,{out:new Uint8Array(uncompressed)});
      else if(method===93) unpacked=zstdDecompress(packed);
      else throw new Error(`Unsupported ZIP compression method ${method} for ${name}.`);
      if(unpacked.byteLength!==uncompressed) throw new Error(`Invalid decompressed size for ${name}.`);
      files[targetName]=unpacked;
    }
    offset+=46+nameLength+extraLength+commentLength;
  }
  return files;
}
function parsePackage(buf: Uint8Array): ModMeta {
  inspectZip(buf);
  const files=extractPackageFiles(buf);
  if(!files["mod.json"]) throw new Error("The .geode package does not contain a root mod.json.");
  if(files["mod.json"].byteLength>128*1024) throw new Error("mod.json exceeds the 128 KB metadata limit.");
  const meta=JSON.parse(strFromU8(files["mod.json"])) as ModMeta;
  for (const field of ["id","name","version","geode"]) if (typeof meta[field] !== "string" || !String(meta[field]).trim()) throw new Error(`Required metadata field '${field}' is missing.`);
  if(!meta.gd || typeof meta.gd!=="object" || Array.isArray(meta.gd)) throw new Error("Required metadata field 'gd' is missing or invalid.");
  if (!/^[a-zA-Z0-9_.-]+\.[a-zA-Z0-9_.-]+$/.test(meta.id)) throw new Error("The package contains an invalid Geode mod ID.");
  meta.version=meta.version.replace(/^v/,"");
  if(files["about.md"]) { if(files["about.md"].byteLength>1024*1024) throw new Error("about.md exceeds 1 MB."); meta.about=strFromU8(files["about.md"]); }
  if(files["changelog.md"]) { if(files["changelog.md"].byteLength>1024*1024) throw new Error("changelog.md exceeds 1 MB."); meta.changelog=strFromU8(files["changelog.md"]); }
  if(files["logo.png"]) { if(files["logo.png"].byteLength>2*1024*1024) throw new Error("logo.png exceeds 2 MB."); meta.logo=files["logo.png"]; }
  return meta;
}
function normalizeRules(raw: unknown) {
  if(Array.isArray(raw)) return raw.map((value:any)=>({mod_id:value.mod_id||value.id,version:String(value.version||"*"),importance:String(value.importance||"required")}));
  if(!raw || typeof raw!=="object") return [];
  return Object.entries(raw as Record<string,unknown>).map(([mod_id,value])=>{
    if(typeof value==="string") return {mod_id,version:value,importance:"required"};
    const item=(value && typeof value==="object"?value:{}) as Record<string,unknown>;
    return {mod_id,version:String(item.version||"*"),importance:String(item.importance||((item.required===false)?"recommended":"required"))};
  });
}
function developers(meta: ModMeta) {
  const names=(meta.developers || []).map(d=>typeof d==="string"?d:(d.username || d.name || "")).map(x=>x.trim()).filter(Boolean);
  if(names.length) return [...new Set(names)];
  return meta.developer?.trim() ? [meta.developer.trim()] : [];
}

function developerMatches(raw: unknown, ...identities: Array<string | null | undefined>) {
  const wanted=new Set(identities.map(value=>String(value||"").trim().toLowerCase()).filter(Boolean));
  if(!wanted.size || !Array.isArray(raw)) return false;
  return raw.some((entry:any)=>{
    const names=typeof entry==="string"?[entry]:[entry?.username,entry?.name];
    return names.some((name:any)=>wanted.has(String(name||"").trim().toLowerCase()));
  });
}
async function scanVirusTotal(buf: ArrayBuffer, filename: string, env: Env) {
  if (!env.VIRUSTOTAL_API_KEY) return { status:"unavailable", id:null, report:null };
  try {
    const form=new FormData();
    form.append("file",new Blob([buf]),filename);
    const upload=await fetch("https://www.virustotal.com/api/v3/files",{method:"POST",headers:{"x-apikey":env.VIRUSTOTAL_API_KEY},body:form});
    if (!upload.ok) return {status:"error",id:null,report:{http:upload.status}};
    const data:any=await upload.json(); const scanId=data.data?.id;
    if (!scanId) return {status:"error",id:null,report:data};
    const check=await fetch(`https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(scanId)}`,{headers:{"x-apikey":env.VIRUSTOTAL_API_KEY}});
    if (!check.ok) return {status:"pending",id:scanId,report:{http:check.status}};
    const result:any=await check.json(); const stats=result.data?.attributes?.stats || {};
    const malicious=Number(stats.malicious||0)+Number(stats.suspicious||0);
    const completed=Number(stats.harmless||0)+Number(stats.undetected||0)+malicious;
    return {status:malicious>0?"malicious":(completed>0 && result.data?.attributes?.status==="completed"?"clean":"pending"),id:scanId,report:result.data?.attributes||result};
  } catch(e) { return {status:"error",id:null,report:{message:String(e)}}; }
}
function compareVersion(a:string,b:string) {
  const aa=a.replace(/^v/,"").split(/[.+-]/).slice(0,3).map(x=>Number(x)||0);
  const bb=b.replace(/^v/,"").split(/[.+-]/).slice(0,3).map(x=>Number(x)||0);
  for(let i=0;i<3;i++) if((aa[i]||0)!==(bb[i]||0)) return (aa[i]||0)>(bb[i]||0)?1:-1;
  return 0;
}
function geodeSatisfies(version:string,range:string) {
  if(!range || range==="*" || range==="latest") return true;
  return range.split("||").some(part=>{
    const terms=part.trim().split(/\s+/).filter(Boolean);
    return terms.every(term=>{
      const m=term.match(/^(>=|<=|>|<|=|\^|~)?v?(\d+(?:\.\d+){0,2})/);
      if(!m) return true;
      const op=m[1]||"=", cmp=compareVersion(version,m[2]);
      if(op===">=") return cmp>=0;
      if(op==="<=") return cmp<=0;
      if(op===">") return cmp>0;
      if(op==="<") return cmp<0;
      if(op==="^") return cmp>=0 && Number(version.split(".")[0])===Number(m[2].split(".")[0]);
      if(op==="~") return cmp>=0 && version.split(".")[0]===m[2].split(".")[0] && (m[2].split(".").length<2 || version.split(".")[1]===m[2].split(".")[1]);
      return cmp===0;
    });
  });
}
function developerId(name:string) {
  let hash=2166136261;
  for(const ch of name.toLowerCase()) hash=Math.imul(hash^ch.charCodeAt(0),16777619);
  return (hash>>>0)%2147483647 || 1;
}
// Geode's ServerDateTime parser requires whole-second ISO-8601 UTC timestamps.
function geodeDateTime(value:any):string|null {
  if(value==null || value==="") return null;
  const raw=String(value).trim();
  const match=raw.match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z)?$/);
  return match ? `${match[1]}T${match[2]}Z` : raw;
}
function geodeMod(row: any, versions: any[]) {
  const accepted=versions.filter(v=>v.status==="accepted");
  return {
    id:row.id, name:row.name, description:row.description||"", repository:row.repository || null,
    logo_url:row.logo_key ? "/v1/mods/"+encodeURIComponent(row.id)+"/logo" : null,
    featured:!!row.featured,
    developers:JSON.parse(row.developers_json || "[]").map((username:string)=>({id:developerId(username),username,display_name:username,is_owner:false})),
    download_count:accepted.reduce((n,v)=>n+Number(v.download_count||0),0),
    tags:JSON.parse(row.tags_json||"[]"), versions:versions.map(v=>geodeVersion(v,row.name)),
    about:row.about||"", changelog:accepted[0]?.changelog||"",
    created_at:geodeDateTime(row.created_at),updated_at:geodeDateTime(row.updated_at),
    links:{community:row.community_url||null,homepage:row.homepage||null,source:row.source_url||null}
  };
}
function geodeVersion(v:any,modName:string) {
  return {name:modName,download_count:Number(v.download_count||0),description:v.description||"",early_load:!!v.early_load,requires_patching:!!v.requires_patching,api:!!v.api,geode:v.geode||"*",version:v.version,download_link:v.download_url,hash:v.sha256,gd:JSON.parse(v.gd_json||"{}"),mod_id:v.mod_id,dependencies:JSON.parse(v.dependencies_json||"[]"),incompatibilities:JSON.parse(v.incompatibilities_json||"[]"),status:v.status,direct_download_link:v.download_url,info:v.scan_status,created_at:v.created_at,updated_at:v.updated_at};
}
async function listMods(url: URL, env: Env) {
  const page=Math.max(1,Number(url.searchParams.get("page")||1));
  const per=Math.min(100,Math.max(1,Number(url.searchParams.get("per_page")||url.searchParams.get("limit")||20)));
  const q=(url.searchParams.get("query")||"").trim();
  const tags=(url.searchParams.get("tags")||url.searchParams.get("tag")||"").split(",").map(x=>x.trim()).filter(Boolean);
  const developer=url.searchParams.get("developer")||"";
  const geode=url.searchParams.get("geode")||"";
  const gd=url.searchParams.get("gd")||"";
  const platforms=(url.searchParams.get("platforms")||url.searchParams.get("platform")||"").split(",").map(x=>x.trim()).filter(Boolean);
  const sort=url.searchParams.get("sort")||"downloads";
  const order:Record<string,string>={
    downloads:"(SELECT COALESCE(SUM(v2.download_count),0) FROM versions v2 WHERE v2.mod_id=m.id AND v2.status='accepted') DESC,m.name COLLATE NOCASE ASC",
    recently_updated:"m.updated_at DESC",
    recently_published:"m.created_at DESC",
    name:"m.name COLLATE NOCASE ASC",
    name_reverse:"m.name COLLATE NOCASE DESC",
    oldest:"m.created_at ASC"
  };
  const where=`m.hidden=0
    AND EXISTS(SELECT 1 FROM versions v WHERE v.mod_id=m.id AND v.status='accepted')
    AND (?='' OR m.id LIKE '%'||?||'%' OR m.name LIKE '%'||?||'%' OR m.description LIKE '%'||?||'%' OR EXISTS(SELECT 1 FROM json_each(m.developers_json) d WHERE d.value LIKE '%'||?||'%'))
    AND (?=0 OR EXISTS(SELECT 1 FROM json_each(m.tags_json) t WHERE t.value IN (SELECT value FROM json_each(?))))
    AND (?='' OR EXISTS(SELECT 1 FROM json_each(m.developers_json) d WHERE d.value=?))`;
  const bindings:any[]=[q,q,q,q,q,tags.length,JSON.stringify(tags),developer,developer];
  const rows=await env.DB.prepare(`SELECT m.* FROM mods m WHERE ${where} ORDER BY ${order[sort]||order.recently_updated}`).bind(...bindings).all();
  const collected:any[]=[];
  for(const row of rows.results as any[]) {
    const vs=await env.DB.prepare("SELECT * FROM versions WHERE mod_id=? AND status='accepted' ORDER BY created_at DESC").bind(row.id).all();
    const compatible=(vs.results as any[]).filter(v=>{
      if(geode&&!geodeSatisfies(geode,String(v.geode||"*"))) return false;
      const map=JSON.parse(v.gd_json||"{}");
      if(platforms.length && !platforms.some(p=>Object.prototype.hasOwnProperty.call(map,p))) return false;
      if(gd) {
        const targets=platforms.length?platforms.map(p=>map[p]).filter(Boolean):Object.values(map);
        if(!targets.length || !targets.some((target:any)=>target==="*"||geodeSatisfies(gd,String(target)))) return false;
      }
      return true;
    });
    if((geode||gd||platforms.length) && !compatible.length) continue;
    collected.push(geodeMod(row,compatible.length?compatible:vs.results));
  }
  const total=collected.length;
  const data=collected.slice((page-1)*per,page*per);
  return envelope({data,count:total,page,per_page:per,total_pages:Math.ceil(total/per),sort,filters:{query:q,tags,developer,geode,gd,platforms}});
}
async function route(req: Request, env: Env): Promise<Response> {
  const url=new URL(req.url), path=url.pathname, method=req.method;
  if(method==="OPTIONS") return new Response(null,{status:204});
  if(path==="/health") {
    const counts=await env.DB.prepare("SELECT COUNT(DISTINCT m.id) AS mods,(SELECT COUNT(*) FROM versions WHERE status='accepted') AS accepted_versions FROM mods m JOIN versions v ON v.mod_id=m.id WHERE m.hidden=0 AND v.status='accepted'").first<any>();
    return json({ok:true,service:"emi-index-api",database:"connected",mods:Number(counts?.mods||0),accepted_versions:Number(counts?.accepted_versions||0),time:now()});
  }
  if(path==="/auth/github" && method==="GET") {
    const state=b64url(crypto.getRandomValues(new Uint8Array(24)));
    const target=new URL("https://github.com/login/oauth/authorize");
    target.searchParams.set("client_id",env.GITHUB_CLIENT_ID);target.searchParams.set("redirect_uri",env.GITHUB_REDIRECT_URI);target.searchParams.set("scope","read:user");target.searchParams.set("state",state);
    return new Response(null,{status:302,headers:{location:target.toString(),"set-cookie":`emi_oauth_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/auth/github/callback; Max-Age=600`}});
  }
  if(path==="/auth/github/callback" && method==="GET") {
    const code=url.searchParams.get("code"), state=url.searchParams.get("state");
    const cookie=(req.headers.get("cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("emi_oauth_state="))?.slice(16);
    if(!code || !state || !cookie || state!==cookie) return fail("GitHub OAuth state validation failed.",401);
    const tokenRes=await fetch("https://github.com/login/oauth/access_token",{method:"POST",headers:{accept:"application/json","content-type":"application/json"},body:JSON.stringify({client_id:env.GITHUB_CLIENT_ID,client_secret:env.GITHUB_CLIENT_SECRET,code,redirect_uri:env.GITHUB_REDIRECT_URI})});
    const token:any=await tokenRes.json(); if(!token.access_token) return fail("GitHub sign-in failed.",401);
    const profileRes=await fetch("https://api.github.com/user",{headers:{authorization:`Bearer ${token.access_token}`,accept:"application/vnd.github+json","user-agent":"EMI-Index"}});
    if(!profileRes.ok) return fail("Unable to retrieve GitHub account.",401);
    const p:any=await profileRes.json(); const u:User={id:String(p.id),login:p.login,name:p.name||null,avatar:p.avatar_url||null,admin:(env.ADMIN_GITHUB_IDS||"").split(",").map(x=>x.trim()).includes(String(p.id))};
    await env.DB.prepare("INSERT INTO users(github_id,login,display_name,avatar_url,last_seen_at) VALUES(?,?,?,?,?) ON CONFLICT(github_id) DO UPDATE SET login=excluded.login,display_name=excluded.display_name,avatar_url=excluded.avatar_url,last_seen_at=excluded.last_seen_at").bind(u.id,u.login,u.name,u.avatar,now()).run();
    const tokenValue=await sessionToken(u,env);
    return new Response(null,{status:302,headers:{location:env.APP_ORIGIN+"/#session="+encodeURIComponent(tokenValue),"cache-control":"no-store","set-cookie":"emi_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/auth/github/callback; Max-Age=0"}});
  }
  if(path==="/auth/me" && method==="GET") {const u=await getUser(req,env);return json({user:u?{...u,admin:isAdmin(u,env)}:null});}
  if(path==="/auth/logout" && method==="POST") return json({ok:true});
  if(path==="/v1/mods" && method==="GET") return listMods(url,env);
  if(path==="/v1/stats" && method==="GET") {
    const row=await env.DB.prepare("SELECT COUNT(DISTINCT m.id) AS mods,(SELECT COALESCE(SUM(download_count),0) FROM versions WHERE status='accepted') AS downloads,(SELECT COUNT(DISTINCT j.value) FROM mods m2,json_each(m2.developers_json) j WHERE m2.hidden=0) AS developers FROM mods m JOIN versions v ON v.mod_id=m.id WHERE m.hidden=0 AND v.status='accepted'").first<any>();
    return envelope({mods:Number(row?.mods||0),downloads:Number(row?.downloads||0),developers:Number(row?.developers||0)});
  }
  if(path==="/v1/detailed-tags" && method==="GET") {
    const r=await env.DB.prepare("SELECT DISTINCT j.value AS name FROM mods, json_each(mods.tags_json) j WHERE hidden=0 ORDER BY name").all();
    return envelope(r.results.map((x:any)=>({name:x.name,description:"",color:"#777777",mod_count:0})));
  }
  if(path==="/v1/developers" && method==="GET") {
    const page=Math.max(1,Number(url.searchParams.get("page")||1)),per=Math.min(100,Math.max(1,Number(url.searchParams.get("per_page")||10))),query=(url.searchParams.get("query")||"").toLowerCase();
    const rows=await env.DB.prepare("SELECT developers_json FROM mods WHERE hidden=0").all();
    const names=new Set<string>();
    for(const row of rows.results as any[]) for(const name of JSON.parse(row.developers_json||"[]")) names.add(String(name));
    const data=[...names].filter(name=>name.toLowerCase().includes(query)).sort((a,b)=>a.localeCompare(b)).map(username=>({id:developerId(username),username,display_name:username,verified:false,admin:false,github_id:null}));
    return envelope({data:data.slice((page-1)*per,page*per),count:data.length});
  }
  const developer=path.match(/^\/v1\/developers\/([^/]+)$/);
  if(developer && method==="GET") {
    const rows=await env.DB.prepare("SELECT developers_json FROM mods WHERE hidden=0").all();
    const names=new Set<string>();for(const row of rows.results as any[])for(const name of JSON.parse(row.developers_json||"[]"))names.add(String(name));
    const username=[...names].find(name=>name===decodeURIComponent(developer[1])||String(developerId(name))===developer[1]);
    if(!username)return fail("Developer not found.",404);
    return envelope({id:developerId(username),username,display_name:username,verified:false,admin:false,github_id:null});
  }
  if(path==="/v1/mods/updates" && method==="GET") {
    const ids=(url.searchParams.get("ids")||"").split(";").filter(Boolean).slice(0,200);
    const platform=url.searchParams.get("platform")||"win";
    const gd=url.searchParams.get("gd")||"";
    const geode=url.searchParams.get("geode")||"0.0.0";
    const updates=[];
    for(const modId of ids) {
      const versions=await env.DB.prepare("SELECT * FROM versions WHERE mod_id=? AND status='accepted' ORDER BY created_at DESC").bind(modId).all();
      const compatible=(versions.results as any[]).find(v=>{
        const map=JSON.parse(v.gd_json||"{}"), target=map[platform];
        const gdOk=!target || target==="*" || geodeSatisfies(gd,String(target));
        const req=String(v.geode||"*");
        const geodeOk=geodeSatisfies(geode,req);
        return gdOk && geodeOk;
      });
      if(compatible) updates.push({id:modId,version:compatible.version,download_link:compatible.download_url,replacement:null,dependencies:JSON.parse(compatible.dependencies_json||"[]"),incompatibilities:JSON.parse(compatible.incompatibilities_json||"[]")});
    }
    const major=Number(geode.split(".")[0]||0);
    return envelope(major>=5?{updates,deprecations:[]} : updates);
  }
  const one=path.match(/^\/v1\/mods\/([^/]+)$/);
  if(one && method==="GET") {
    const row=await env.DB.prepare("SELECT * FROM mods WHERE id=? AND hidden=0").bind(decodeURIComponent(one[1])).first();
    if(!row) return fail("Mod not found.",404);
    const vs=await env.DB.prepare("SELECT * FROM versions WHERE mod_id=? AND status='accepted' ORDER BY created_at DESC").bind((row as any).id).all();
    return envelope(geodeMod(row,vs.results));
  }
  const versions=path.match(/^\/v1\/mods\/([^/]+)\/versions$/);
  if(versions && method==="GET") {
    const mod=await env.DB.prepare("SELECT name FROM mods WHERE id=? AND hidden=0").bind(decodeURIComponent(versions[1])).first<any>();
    if(!mod) return fail("Mod not found.",404);
    const r=await env.DB.prepare("SELECT * FROM versions WHERE mod_id=? AND status='accepted' ORDER BY created_at DESC").bind(decodeURIComponent(versions[1])).all();
    return envelope({data:r.results.map(v=>geodeVersion(v,mod.name)),count:r.results.length});
  }
  const logo=path.match(/^\/v1\/mods\/([^/]+)\/logo$/);
  if(logo && method==="GET") {
    const modId=decodeURIComponent(logo[1]);
    const row=await env.DB.prepare("SELECT logo_key FROM mods WHERE id=? AND hidden=0").bind(modId).first<any>();
    if(!row) return new Response(null,{status:404});
    if(row.logo_key) {
      const saved=await env.PACKAGES.get(row.logo_key);
      if(saved) return new Response(saved.body,{headers:{"content-type":"image/png","cache-control":"public, max-age=3600"}});
    }
    // Backfill logos for packages uploaded before logo extraction was fixed.
    const latest=await env.DB.prepare("SELECT package_key,version,sha256 FROM versions WHERE mod_id=? AND status='accepted' AND package_key IS NOT NULL ORDER BY created_at DESC LIMIT 1").bind(modId).first<any>();
    if(!latest?.package_key) return new Response(null,{status:404});
    const pkg=await env.PACKAGES.get(latest.package_key);
    if(!pkg) return new Response(null,{status:404});
    try {
      const files=extractPackageFiles(new Uint8Array(await pkg.arrayBuffer()));
      const logoBytes=files["logo.png"];
      if(!logoBytes) return new Response(null,{status:404});
      const key=`logos/${slug(modId)}/${slug(latest.version)}-${String(latest.sha256||"").slice(0,12)}.png`;
      await env.PACKAGES.put(key,logoBytes,{httpMetadata:{contentType:"image/png"}});
      await env.DB.prepare("UPDATE mods SET logo_key=?,updated_at=? WHERE id=?").bind(key,now(),modId).run();
      return new Response(logoBytes,{headers:{"content-type":"image/png","cache-control":"public, max-age=3600"}});
    } catch { return new Response(null,{status:404}); }
  }

  const packageDownload=path.match(/^\/v1\/packages\/([^/]+)\/([^/]+)$/);
  if(packageDownload && method==="GET") {
    const modId=decodeURIComponent(packageDownload[1]),version=decodeURIComponent(packageDownload[2]);
    const row=await env.DB.prepare("SELECT id,package_key FROM versions WHERE mod_id=? AND version=? AND status='accepted'").bind(modId,version).first<any>();
    if(!row?.package_key) return fail("Package not found.",404);
    await env.DB.prepare("UPDATE versions SET download_count=download_count+1 WHERE id=?").bind(row.id).run();
    const object=await env.PACKAGES.get(row.package_key);
    if(!object) return fail("Package file is missing.",404);
    return new Response(object.body,{headers:{"content-type":"application/octet-stream","content-disposition":`attachment; filename="${slug(modId)}-${slug(version)}.geode"`,"cache-control":"public, max-age=3600"}});
  }

  const user=await requireUser(req,env);
  const profilePath=path.match(/^\/api\/profiles\/([^/]+)$/);
  if(profilePath && method==="GET") {
    const login=decodeURIComponent(profilePath[1]);
    let profile=await env.DB.prepare("SELECT github_id,login,display_name,avatar_url FROM users WHERE lower(login)=lower(?)").bind(login).first<any>();
    if(!profile) {
      const gh=await fetch("https://api.github.com/users/"+encodeURIComponent(login),{headers:{accept:"application/vnd.github+json","user-agent":"EMI-Index"}});
      if(!gh.ok) return fail("Developer profile not found.",404);
      const account:any=await gh.json();
      await env.DB.prepare("INSERT OR IGNORE INTO users(github_id,login,display_name,avatar_url) VALUES(?,?,?,?)").bind(String(account.id),String(account.login),account.name||null,account.avatar_url||null).run();
      profile=await env.DB.prepare("SELECT github_id,login,display_name,avatar_url FROM users WHERE github_id=?").bind(String(account.id)).first<any>();
    }
    const mods=await env.DB.prepare("SELECT m.id,m.name,m.description,m.logo_key,m.developers_json,m.tags_json,m.updated_at,(SELECT v.version FROM versions v WHERE v.mod_id=m.id AND v.status='accepted' ORDER BY v.created_at DESC LIMIT 1) latest_version,(SELECT COALESCE(SUM(v.download_count),0) FROM versions v WHERE v.mod_id=m.id AND v.status='accepted') downloads FROM mods m WHERE m.hidden=0 ORDER BY m.name COLLATE NOCASE").all();
    const owned=(mods.results as any[]).filter(m=>developerMatches(JSON.parse(m.developers_json||"[]"),profile.login,profile.display_name));
    const followers=await env.DB.prepare("SELECT COUNT(*) AS count FROM profile_follows WHERE followed_id=?").bind(profile.github_id).first<any>();
    const viewer=await getUser(req,env);
    const following=viewer?await env.DB.prepare("SELECT 1 AS yes FROM profile_follows WHERE follower_id=? AND followed_id=?").bind(viewer.id,profile.github_id).first<any>():null;
    return json({profile:{login:profile.login,display_name:profile.display_name||profile.login,avatar:profile.avatar_url},followers:Number(followers?.count||0),following:!!following,mods:owned.map(m=>({id:m.id,name:m.name,description:m.description,latest_version:m.latest_version,downloads:Number(m.downloads||0),tags:JSON.parse(m.tags_json||"[]"),logo_url:m.logo_key?"/v1/mods/"+encodeURIComponent(m.id)+"/logo":null}))});
  }
  const followPath=path.match(/^\/api\/profiles\/([^/]+)\/follow$/);
  if(followPath && method==="POST") {
    if(!user) return fail("Sign in to follow developers.",401);
    const target=await env.DB.prepare("SELECT github_id FROM users WHERE lower(login)=lower(?)").bind(decodeURIComponent(followPath[1])).first<any>();
    if(!target) return fail("Developer profile not found.",404);
    if(target.github_id===user.id) return fail("You cannot follow yourself.",400);
    const body:any=await req.json().catch(()=>({}));
    if(body.follow===false) await env.DB.prepare("DELETE FROM profile_follows WHERE follower_id=? AND followed_id=?").bind(user.id,target.github_id).run();
    else await env.DB.prepare("INSERT OR IGNORE INTO profile_follows(follower_id,followed_id) VALUES(?,?)").bind(user.id,target.github_id).run();
    const count=await env.DB.prepare("SELECT COUNT(*) AS count FROM profile_follows WHERE followed_id=?").bind(target.github_id).first<any>();
    return json({following:body.follow!==false,followers:Number(count?.count||0)});
  }
  const managePath=path.match(/^\/api\/manage\/mods\/([^/]+)$/);
  if(managePath) {
    if(!user) return fail("Sign in to manage mods.",401);
    const modId=decodeURIComponent(managePath[1]);
    const mod=await env.DB.prepare("SELECT * FROM mods WHERE id=?").bind(modId).first<any>();
    if(!mod) return fail("Mod not found.",404);
    const owns=developerMatches(JSON.parse(mod.developers_json||"[]"),user.login,user.name);
    if(!owns && !isAdmin(user,env)) return fail("Only a developer listed on this mod can manage it.",403);
    if(method==="GET") {
      const latest=await env.DB.prepare("SELECT version,changelog FROM versions WHERE mod_id=? AND status='accepted' ORDER BY created_at DESC LIMIT 1").bind(modId).first<any>();
      return json({data:{id:mod.id,name:mod.name,about:mod.about||"",changelog:latest?.changelog||"",latest_version:latest?.version||null,repository:mod.repository||""}});
    }
    if(method==="PATCH") {
      const body:any=await req.json();
      await env.DB.prepare("UPDATE mods SET about=?,updated_at=? WHERE id=?").bind(String(body.about??mod.about??""),now(),modId).run();
      if(typeof body.changelog==="string") {
        const latest=await env.DB.prepare("SELECT id FROM versions WHERE mod_id=? AND status='accepted' ORDER BY created_at DESC LIMIT 1").bind(modId).first<any>();
        if(latest) await env.DB.prepare("UPDATE versions SET changelog=?,updated_at=? WHERE id=?").bind(body.changelog,now(),latest.id).run();
      }
      await audit(env,user.id,"manage-mod","mod",modId,{about:typeof body.about==="string",changelog:typeof body.changelog==="string"});
      return json({ok:true});
    }
  }
  if(path==="/api/submissions" && method==="POST") {
    if(!user) return fail("Sign in with GitHub to submit a mod.",401);
    const recent=await env.DB.prepare("SELECT COUNT(*) AS n FROM submissions WHERE submitter_id=? AND created_at > datetime('now','-1 day')").bind(user.id).first<number>("n")||0;
    if(recent>=20) return fail("Submission limit reached. Try again later.",429);
    let form:FormData;
    try{form=await req.formData();}catch{return fail("Submit the repository and .geode file as a multipart form.",400);}
    const repository=String(form.get("repository")||"").trim();
    const repoMatch=repository.match(/^(?:https:\/\/github\.com\/)?([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/?$/);
    if(!repoMatch) return fail("Enter a GitHub repository as username/repository.",422);
    const canonicalRepository=`https://github.com/${repoMatch[1]}/${repoMatch[2].replace(/\.git$/i,"")}`;
    const uploaded=form.get("package");
    if(!(uploaded instanceof File) || !uploaded.name.toLowerCase().endsWith(".geode")) return fail("Choose a valid .geode package file.",422);
    const filename=uploaded.name;
    const max=Number(env.MAX_PACKAGE_BYTES||33554432);
    if(uploaded.size>max) return fail("Package exceeds the configured size limit.",413);
    let buf:ArrayBuffer;
    try{buf=await uploaded.arrayBuffer();}catch{return fail("The uploaded package could not be read.",422);}
    if(buf.byteLength===0) return fail("Package is empty.",413);
    let meta:ModMeta; try{meta=parsePackage(new Uint8Array(buf));}catch(e){return fail(String(e),422);}
    if(meta.id.startsWith("geode.") && !isAdmin(user,env)) return fail("The geode.* namespace is reserved for index administrators.",403);
    const source=canonicalRepository;
    const hash=await sha256(buf), vt=await scanVirusTotal(buf,filename,env);
    const scanStatus=vt.status;
    // Validated packages are accepted automatically. Keep VirusTotal results for visibility.
    const publish=true;
    const versionId=id(), submissionId=id();
    const existing=await env.DB.prepare("SELECT id,developers_json FROM mods WHERE id=?").bind(meta.id).first<any>();
    if(existing) {
      const owns=developerMatches(JSON.parse(existing.developers_json||"[]"),user.login,user.name);
      if(!owns && !isAdmin(user,env)) return fail("This mod already exists. Only a listed developer can publish a new version.",403);
    }
    const modId=meta.id;
    if(!existing) await env.DB.prepare("INSERT INTO mods(id,name,description,about,repository,homepage,source_url,community_url,developers_json,tags_json) VALUES(?,?,?,?,?,?,?,?,?,?)").bind(modId,meta.name,String(meta.description||""),String(meta.about||""),canonicalRepository,meta.links?.homepage||null,meta.links?.source||null,meta.links?.community||null,JSON.stringify(developers(meta)),JSON.stringify(meta.tags||[])).run();
    const duplicate=await env.DB.prepare("SELECT id FROM versions WHERE mod_id=? AND version=?").bind(modId,meta.version).first();
    if(duplicate) return fail("This mod version has already been submitted.",409);
    const packageKey=`mods/${slug(modId)}/${slug(meta.version)}-${hash.slice(0,12)}.geode`;
    const packageUrl=new URL(`/v1/packages/${encodeURIComponent(modId)}/${encodeURIComponent(meta.version)}`,req.url).toString();
    await env.PACKAGES.put(packageKey,buf,{httpMetadata:{contentType:"application/octet-stream"}});
    let logoKey:string|null=null;
    if(meta.logo) {
      logoKey=`logos/${slug(modId)}/${slug(meta.version)}-${hash.slice(0,12)}.png`;
      await env.PACKAGES.put(logoKey,meta.logo,{httpMetadata:{contentType:"image/png"}});
    }
    const metadataSnapshot:any={...meta,logo_key:logoKey};delete metadataSnapshot.logo;
    const status=publish?"accepted":"pending";
    await env.DB.prepare("INSERT INTO versions(id,mod_id,version,geode,gd_json,description,changelog,download_url,package_key,sha256,size_bytes,status,scan_status,scan_id,scan_json,metadata_json,early_load,requires_patching,api,dependencies_json,incompatibilities_json,submitter_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)").bind(versionId,modId,meta.version,String(meta.geode||"*"),JSON.stringify(meta.gd||{}),String(meta.description||""),String(meta.changelog||""),packageUrl,packageKey,hash,buf.byteLength,status,scanStatus,vt.id,JSON.stringify(vt.report),JSON.stringify(metadataSnapshot),(meta.early_load||meta["early-load"])?1:0,meta["requires-patching"]?1:0,meta.api?1:0,JSON.stringify(normalizeRules(meta.dependencies)),JSON.stringify(normalizeRules(meta.incompatibilities)),user.id).run();
    await env.DB.prepare("INSERT INTO submissions(id,mod_id,version_id,submitter_id,source_url,state,scan_status,reason) VALUES(?,?,?,?,?,?,?,?)").bind(submissionId,modId,versionId,user.id,source,status,scanStatus,publish?null:`VirusTotal status: ${scanStatus}`).run();
    if(publish) await applyPackageMetadata(env,modId,metadataSnapshot,logoKey);
    await audit(env,user.id,"submit","version",versionId,{mod_id:modId,scan_status:scanStatus,status});
    return json({submission_id:submissionId,mod_id:modId,version:meta.version,status,scan_status:scanStatus,developers:developers(meta),submitter:user.login},202);
  }
  if(path==="/api/my/submissions" && method==="GET") {
    if(!user) return fail("Authentication required.",401);
    const r=await env.DB.prepare("SELECT s.*,m.name,v.version,v.scan_json FROM submissions s JOIN mods m ON m.id=s.mod_id JOIN versions v ON v.id=s.version_id WHERE s.submitter_id=? ORDER BY s.created_at DESC").bind(user.id).all();
    return json({data:r.results});
  }
  if(path==="/api/mods" && method==="GET") {
    if(!user) return fail("Authentication required.",401);
    const r=await env.DB.prepare("SELECT m.*,v.id version_id,v.version,v.status,v.scan_status,v.submitter_id FROM mods m JOIN versions v ON v.mod_id=m.id WHERE v.submitter_id=? ORDER BY m.updated_at DESC").bind(user.id).all();
    return json({data:r.results});
  }
  if(path.startsWith("/api/admin/")) {
    if(!user || !isAdmin(user,env)) return fail("Admin access required.",403);
    if(path==="/api/admin/mods" && method==="GET") {
      const r=await env.DB.prepare("SELECT m.id,m.name,m.description,m.about,m.developers_json,m.repository,m.featured,m.hidden,m.updated_at,(SELECT v.version FROM versions v WHERE v.mod_id=m.id AND v.status='accepted' ORDER BY v.created_at DESC LIMIT 1) AS latest_version FROM mods m ORDER BY m.updated_at DESC LIMIT 500").all();
      return json({data:r.results});
    }
    if(path==="/api/admin/submissions" && method==="GET") {
      const r=await env.DB.prepare("SELECT s.*,m.name,v.version,v.scan_status,v.scan_json,v.sha256,u.login submitter FROM submissions s JOIN mods m ON m.id=s.mod_id JOIN versions v ON v.id=s.version_id JOIN users u ON u.github_id=s.submitter_id ORDER BY s.created_at DESC LIMIT 200").all();
      return json({data:r.results});
    }
    const review=path.match(/^\/api\/admin\/versions\/([^/]+)$/);
    if(review && method==="PATCH") {
      const body:any=await req.json(), status=String(body.status||"");
      if(!["accepted","rejected","unlisted","pending"].includes(status)) return fail("Invalid status.");
      await env.DB.prepare("UPDATE versions SET status=?,updated_at=? WHERE id=?").bind(status,now(),review[1]).run();
      await env.DB.prepare("UPDATE submissions SET state=?,reason=?,updated_at=? WHERE version_id=?").bind(status,body.reason||null,now(),review[1]).run();
      if(status==="accepted") { const version=await env.DB.prepare("SELECT mod_id,metadata_json FROM versions WHERE id=?").bind(review[1]).first<any>(); if(version) { const meta=JSON.parse(version.metadata_json||"{}"); await applyPackageMetadata(env,version.mod_id,meta,meta.logo_key||null); } }
      await audit(env,user.id,"set-version-status","version",review[1],{status,reason:body.reason||null});
      return json({ok:true,status});
    }
    const manage=path.match(/^\/api\/admin\/mods\/([^/]+)$/);
    if(manage && method==="GET") {
      const modId=decodeURIComponent(manage[1]);
      const mod=await env.DB.prepare("SELECT * FROM mods WHERE id=?").bind(modId).first<any>();
      if(!mod) return fail("Mod not found.",404);
      const latest=await env.DB.prepare("SELECT version,changelog FROM versions WHERE mod_id=? AND status='accepted' ORDER BY created_at DESC LIMIT 1").bind(modId).first<any>();
      return json({data:{id:mod.id,name:mod.name,about:mod.about||"",changelog:latest?.changelog||"",latest_version:latest?.version||null}});
    }
    const edit=path.match(/^\/api\/admin\/mods\/([^/]+)$/);
    if(edit && method==="PATCH") {
      const b:any=await req.json();
      await env.DB.prepare("UPDATE mods SET name=COALESCE(?,name),description=COALESCE(?,description),about=COALESCE(?,about),repository=COALESCE(?,repository),homepage=COALESCE(?,homepage),source_url=COALESCE(?,source_url),community_url=COALESCE(?,community_url),featured=COALESCE(?,featured),hidden=COALESCE(?,hidden),developers_json=COALESCE(?,developers_json),tags_json=COALESCE(?,tags_json),updated_at=? WHERE id=?").bind(b.name??null,b.description??null,b.about??null,b.repository??null,b.homepage??null,b.source_url??null,b.community_url??null,b.featured===undefined?null:(b.featured?1:0),b.hidden===undefined?null:(b.hidden?1:0),b.developers?JSON.stringify(b.developers):null,b.tags?JSON.stringify(b.tags):null,now(),decodeURIComponent(edit[1])).run();
      if(typeof b.changelog==="string") { const latest=await env.DB.prepare("SELECT id FROM versions WHERE mod_id=? AND status='accepted' ORDER BY created_at DESC LIMIT 1").bind(decodeURIComponent(edit[1])).first<any>(); if(latest) await env.DB.prepare("UPDATE versions SET changelog=?,updated_at=? WHERE id=?").bind(b.changelog,now(),latest.id).run(); }
      await audit(env,user.id,"edit-mod","mod",edit[1],b);return json({ok:true});
    }
    const del=path.match(/^\/api\/admin\/mods\/([^/]+)$/);
    if(del && method==="DELETE") {await env.DB.prepare("UPDATE mods SET hidden=1,updated_at=? WHERE id=?").bind(now(),decodeURIComponent(del[1])).run();await audit(env,user.id,"hide-mod","mod",del[1]);return json({ok:true});}
    if(path==="/api/admin/audit" && method==="GET") {const r=await env.DB.prepare("SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 500").all();return json({data:r.results});}
  }
  return fail("Not found.",404);
}
async function refreshPendingScans(env: Env) {
  if (!env.VIRUSTOTAL_API_KEY) return;
  const rows=await env.DB.prepare("SELECT id,mod_id,scan_id,metadata_json FROM versions WHERE status='pending' AND scan_status='pending' AND scan_id IS NOT NULL LIMIT 40").all();
  for (const row of rows.results as any[]) {
    try {
      const res=await fetch(`https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(row.scan_id)}`,{headers:{"x-apikey":env.VIRUSTOTAL_API_KEY}});
      if(!res.ok) continue;
      const data:any=await res.json(), attrs=data.data?.attributes;
      if(attrs?.status!=="completed") continue;
      const stats=attrs.stats||{}, bad=Number(stats.malicious||0)+Number(stats.suspicious||0);
      const scanStatus=bad>0?"malicious":"clean", versionStatus=bad>0?"pending":"accepted";
      await env.DB.prepare("UPDATE versions SET scan_status=?,scan_json=?,status=?,updated_at=? WHERE id=?").bind(scanStatus,JSON.stringify(attrs),versionStatus,now(),row.id).run();
      await env.DB.prepare("UPDATE submissions SET scan_status=?,state=?,reason=?,updated_at=? WHERE version_id=?").bind(scanStatus,versionStatus,bad>0?"VirusTotal reported malicious or suspicious detections.":null,now(),row.id).run();
      if(versionStatus==="accepted") { const meta=JSON.parse(row.metadata_json||"{}"); await applyPackageMetadata(env,row.mod_id,meta,meta.logo_key||null); }
      await audit(env,"system","virustotal-complete","version",row.id,{scan_status:scanStatus,status:versionStatus});
    } catch { /* Keep inconclusive scans pending and retry on the next scheduled run. */ }
  }
}
export default {
  async fetch(req:Request,env:Env):Promise<Response> {
    try { return cors(req,env,await route(req,env)); }
    catch(e) { return cors(req,env,fail(e instanceof Error?e.message:"Internal server error",500)); }
  },
  async scheduled(_event:ScheduledController,env:Env,ctx:ExecutionContext) {
    ctx.waitUntil(refreshPendingScans(env));
  }
};
