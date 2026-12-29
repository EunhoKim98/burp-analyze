// Parse untrusted source as data. Never import, eval, require or run captured code.
import {parse} from 'acorn';
import {parse as babelParse} from '@babel/parser';
import fs from 'node:fs';
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const code=input.code;
if(typeof code!=='string'||Buffer.byteLength(code)>32*1024*1024)throw new Error('input_limit');
let ast,mode,error,parser='acorn',parserVersion='8.15.0';
for(const sourceType of ['module','script']){
  try{ast=parse(code,{ecmaVersion:'latest',sourceType,locations:true,allowHashBang:true});mode=sourceType;break;}
  catch(e){error={type:e.name,line:e.loc?.line,column:e.loc?.column};}
}
if(!ast){
 try{
  const plugins=['estree','jsx'];if(['ts','tsx'].includes(input.language))plugins.push('typescript');
  ast=babelParse(code,{sourceType:'unambiguous',plugins,errorRecovery:false}).program;mode=ast.sourceType;parser='@babel/parser';parserVersion='7.28.5';
 }catch(e){error={type:e.name,line:e.loc?.line,column:e.loc?.column};}
}
if(!ast){process.stdout.write(JSON.stringify({parser,version:parserVersion,status:'parse_error',error,items:[]}));process.exit(0);}
const MAX=20000,items=[],modules=[],scopes=new Map(),parents=new WeakMap(),nodeScope=new WeakMap();
let limited=false,visited=0;
const surrogates=[];
for(let i=0;i<code.length-1;i++)if(code.charCodeAt(i)>=0xd800&&code.charCodeAt(i)<=0xdbff&&code.charCodeAt(i+1)>=0xdc00&&code.charCodeAt(i+1)<=0xdfff){surrogates.push(i);i++;}
function point(x){let lo=0,hi=surrogates.length;while(lo<hi){let mid=(lo+hi)>>1;if(surrogates[mid]<x)lo=mid+1;else hi=mid;}return x-lo;}
function loc(n){return {offset:point(n.start),end_offset:point(n.end),line:n.loc.start.line,column:n.loc.start.column,end_line:n.loc.end.line,end_column:n.loc.end.column};}
function name(n){if(!n)return '';if(n.type==='Identifier')return n.name;if(n.type==='Literal')return String(n.value);if(n.type==='ThisExpression')return 'this';if(n.type==='ChainExpression')return name(n.expression);if(n.type==='MemberExpression')return name(n.object)+(n.computed?(n.property.type==='Literal'?'['+JSON.stringify(n.property.value)+']':'[]'):'.'+name(n.property));return '';}
function literal(n){if(!n)return null;if(n.type==='Literal'&&typeof n.value==='string')return n.value;if(n.type==='TemplateLiteral'&&!n.expressions.length)return n.quasis[0].value.cooked;if(n.type==='BinaryExpression'&&n.operator==='+'){const a=literal(n.left),b=literal(n.right);if(a!==null&&b!==null&&a.length+b.length<8192)return a+b;}return null;}
function children(n){const out=[];for(const [k,v]of Object.entries(n)){if(['loc','start','end'].includes(k))continue;if(Array.isArray(v)){for(const c of v)if(c&&typeof c.type==='string')out.push(c);}else if(v&&typeof v.type==='string')out.push(v);}return out;}
function prop(n,key){return n?.type==='ObjectExpression'?n.properties.find(p=>p.type==='Property'&&name(p.key)===key)?.value:null;}
function add(kind,n,data={}){if(items.length>=MAX){limited=true;return;}items.push({kind,...loc(n),...data});}
function bind(scope,id,init,node){
 if(!id)return;
 if(id.type==='AssignmentPattern')return bind(scope,id.left,{type:'DefaultBinding'},node);
 if(id.type==='RestElement')return bind(scope,id.argument,{type:'RestBinding'},node);
 if(id.type==='ObjectPattern'){for(const p of id.properties)bind(scope,p.value||p.argument,{type:'DestructuredBinding'},node);return;}
 if(id.type==='ArrayPattern'){for(const p of id.elements)bind(scope,p,{type:'DestructuredBinding'},node);return;}
 if(id.type!=='Identifier')return;
 const defs=scopes.get(scope).bindings.get(id.name)||[];defs.push({init:init||{type:'UninitializedBinding'},node});scopes.get(scope).bindings.set(id.name,defs);
}
// Scope-aware structural definitions. These are lexical hints, not control-flow/taint proof.
const root={parent:null,bindings:new Map()};scopes.set(ast,root);
let stack=[{n:ast,p:null,scope:ast}];
while(stack.length){let {n,p,scope}=stack.pop();parents.set(n,p);if(n!==ast&&(['FunctionDeclaration','FunctionExpression','ArrowFunctionExpression','BlockStatement','CatchClause'].includes(n.type))){const old=scope;scope=n;scopes.set(scope,{parent:old,bindings:new Map()});}nodeScope.set(n,scope);
 if(/Function/.test(n.type)||n.type==='ArrowFunctionExpression')for(const p of n.params)bind(scope,p,{type:'ParameterBinding'},p);
 if(n.type==='CatchClause')bind(scope,n.param,{type:'CatchBinding'},n.param);
 if(n.type==='VariableDeclarator'){
  let target=scope;if(p?.kind==='var')while(target!==ast&&!/Function/.test(target.type)&&target.type!=='ArrowFunctionExpression')target=scopes.get(target).parent;
  bind(target,n.id,n.init,n);
 }
 if(n.type==='AssignmentExpression'&&['=','+='].includes(n.operator)&&n.left.type==='Identifier'){
  let target=scope;while(scopes.get(target).parent&&!scopes.get(target).bindings.has(n.left.name))target=scopes.get(target).parent;
  bind(target,n.left,n.right,n);
 }
 for(const c of children(n).reverse())stack.push({n:c,p:n,scope});
}
function lookup(id,n){let s=nodeScope.get(n);while(s){const ds=scopes.get(s).bindings.get(id);if(ds){const earlier=ds.filter(d=>d.node.start<n.start);return earlier.length?earlier.slice(-32):null;}s=scopes.get(s).parent;}return null;}
function reads(n,owner,depth=0,seen=new Set()){
 if(!n||depth>8)return [];
 if(n.type==='Identifier'){
  if(seen.has(n.name))return [];
  const d=lookup(n.name,owner);if(!d)return [{expression:n.name,basis:'unresolved_identifier'}];
  const next=new Set(seen);next.add(n.name);
  return d.flatMap(def=>reads(def.init,def.node,depth+1,next).filter(x=>x.basis!=='literal').map(x=>({...x,via:[n.name,...(x.via||[])],definition:loc(def.node)}))).slice(0,32);
 }
 if(n.type==='MemberExpression')return [{expression:name(n),basis:/^(?:window\.)?(?:location|document\.URL)|(?:localStorage|sessionStorage)/.test(name(n))?'browser_input':'member_read'}];
 if(n.type==='CallExpression')return [{expression:name(n.callee),basis:'call_result_not_proven_safe'}];
 if(['TSAsExpression','TSNonNullExpression','TypeCastExpression','TSSatisfiesExpression'].includes(n.type))return reads(n.expression,owner,depth+1,seen);
 if(n.type==='Literal')return [{expression:typeof n.value==='string'?'string_literal':'literal',basis:'literal'}];
 if(n.type==='BinaryExpression'||n.type==='LogicalExpression'){
  const pending=[n],out=[];let count=0;
  while(pending.length&&count++<1024){const v=pending.pop();if(['BinaryExpression','LogicalExpression'].includes(v.type)){pending.push(v.right,v.left);}else out.push(...reads(v,owner,depth+1,seen).filter(x=>x.basis!=='literal'));}
  return out.slice(0,32);
 }
 if(n.type==='TemplateLiteral')return n.expressions.flatMap(x=>reads(x,owner,depth+1,seen)).slice(0,16);
 return [{expression:n.type,basis:'unresolved_expression'}];
}
const bundlerSignals=[['webpack',/webpackChunk|webpackJsonp|__webpack_require__|webpackBootstrap/.test(code)],['browserify',/function\s*\(\s*require\s*,\s*module\s*,\s*exports/.test(code)],['parcel',/parcelRequire/.test(code)],['vite',/__vite__|import\.meta\.url|modulepreload/.test(code)]].filter(x=>x[1]).map(x=>x[0]);
stack=[ast];while(stack.length){const n=stack.pop();visited++;const parent=parents.get(n);
 if(n.type==='Property'&&parent?.type==='ObjectExpression'){
  const key=name(n.key),v=n.value;let fn=null,type=null;
  if(v?.type==='ArrayExpression'&&v.elements[0]?.type==='FunctionExpression'&&v.elements[1]?.type==='ObjectExpression'){fn=v.elements[0];type='browserify_wrapper';}
  else if(['FunctionExpression','ArrowFunctionExpression'].includes(v?.type)&&v.params.length>=2&&(/^\d+$/.test(key)||bundlerSignals.includes('webpack'))){fn=v;type='possible_webpack_wrapper';}
  if(fn){modules.push({id:key,start:fn.start,end:fn.end,require_param:name(fn.params[type==='browserify_wrapper'?0:2])});add('module',n,{module_name:key,module_type:type,function_range:loc(fn)});}
 }
 for(const c of children(n))stack.push(c);
}
modules.sort((a,b)=>a.start-b.start);const maxEnds=[];for(const m of modules)maxEnds.push(Math.max(maxEnds.at(-1)||0,m.end));
function moduleAt(n){
 let lo=0,hi=modules.length;while(lo<hi){const mid=(lo+hi)>>1;if(modules[mid].start<=n.start)lo=mid+1;else hi=mid;}
 for(let i=lo-1;i>=0&&maxEnds[i]>=n.end;i--)if(modules[i].end>=n.end)return modules[i];return undefined;
}
function endpoint(n,urlNode,method,transport){const value=literal(urlNode);add('endpoint',n,{value:value?.slice(0,8192)??null,expression:value===null?code.slice(urlNode?.start||n.start,Math.min(urlNode?.end||n.end,(urlNode?.start||n.start)+160)):null,method,transport,basis:'syntactic_call_not_execution'});}
stack=[ast];while(stack.length){const n=stack.pop(),callee=name(n.callee),mod=moduleAt(n);
 if(['ImportDeclaration','ExportNamedDeclaration','ExportAllDeclaration'].includes(n.type)&&n.source){add('dependency',n,{value:literal(n.source),dependency_type:'esm',module_name:mod?.id??null});}
 if(n.type==='ImportExpression')add('dependency',n,{value:literal(n.source),dependency_type:'dynamic_import',module_name:mod?.id??null,unresolved:literal(n.source)===null});
 if(n.type==='CallExpression'){
  if((/^(?:require|__webpack_require__)$/.test(callee)||mod?.require_param&&callee===mod.require_param)&&n.arguments[0]){const arg=n.arguments[0];add('dependency',n,{value:arg.type==='Literal'?String(arg.value):null,dependency_type:'require',module_name:mod?.id??null});}
  if(callee==='fetch'||callee==='window.fetch')endpoint(n,n.arguments[0],(literal(prop(n.arguments[1],'method'))||'GET').toUpperCase(),'fetch');
  else if(/(?:^|\.)(?:ajax)$/.test(callee)){const o=n.arguments[0];if(prop(o,'url'))endpoint(n,prop(o,'url'),(literal(prop(o,'method'))||literal(prop(o,'type'))||'GET').toUpperCase(),'ajax');}
  else if(/\.(get|post|put|patch|delete|head|options)$/.test(callee)&&n.arguments[0]){endpoint(n,n.arguments[0],callee.split('.').at(-1).toUpperCase(),'method_call_receiver_unverified');}
  else if(callee.endsWith('.open')&&literal(n.arguments[0])&&n.arguments[1])endpoint(n,n.arguments[1],literal(n.arguments[0]).toUpperCase(),'possible_xhr_open');
  if(/\.(?:html|append|prepend|before|after|replaceWith|insertAdjacentHTML|write|writeln)$/.test(callee)&&n.arguments.length){const arg=n.arguments[callee.endsWith('insertAdjacentHTML')?1:0];add('sink',n,{sink:callee.slice(-200),context:'html_parser',argument_reads:reads(arg,n),module_name:mod?.id??null,basis:'structural_hint_not_taint_proof'});}
  if(/^(?:eval|Function|window\.eval)$/.test(callee))add('sink',n,{sink:callee,context:'code_interpretation',argument_reads:reads(n.arguments[0],n),module_name:mod?.id??null});
  if(/\.(?:val|text)$/.test(callee)&&n.arguments.length)add('text_assignment',n,{operation:callee.slice(-200),argument_reads:reads(n.arguments[0],n),basis:'counterexample_context_only'});
 }
 if(n.type==='AssignmentExpression'&&n.left.type==='MemberExpression'&&/\.(?:innerHTML|outerHTML|srcdoc)$/.test(name(n.left)))add('sink',n,{sink:name(n.left).slice(-200),context:'html_parser',argument_reads:reads(n.right,n),module_name:mod?.id??null,basis:'structural_hint_not_taint_proof'});
 if(n.type==='MemberExpression'&&/^(?:(?:window|document)\.)?(?:location)(?:\.|\[)|^(?:localStorage|sessionStorage)\./.test(name(n)))add('input',n,{expression:name(n).slice(0,200),input_type:'browser_state'});
 if(n.type==='Property'&&name(n.key)==='__html')add('sink',n,{sink:'__html',context:'possible_react_html',argument_reads:reads(n.value,n),basis:'structural_hint_not_taint_proof'});
 if(n.type==='Property'&&['path','route'].includes(name(n.key))&&literal(n.value)!==null)add('route',n,{value:literal(n.value).slice(0,1000),basis:'literal_frontend_route_not_server_endpoint'});
 for(const c of children(n))stack.push(c);
}
items.sort((a,b)=>a.offset-b.offset||a.kind.localeCompare(b.kind));
process.stdout.write(JSON.stringify({parser,version:parserVersion,status:'parsed',source_type:mode,bundler_signals:bundlerSignals,visited_nodes:visited,items_limited:limited,items,limitations:['No captured JavaScript was executed.','Structural references and local definitions are not interprocedural taint/control-flow or security-impact proof.','Computed URLs, generated chunk tables, dynamic property names and wrapper detection can be incomplete.']}));
