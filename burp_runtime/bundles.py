"""Offline bundle/source-map indexing. Captured code and paths are always data."""
from __future__ import annotations

import base64
import bisect
import collections
import json
import re
import shutil
import subprocess
import uuid
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote_to_bytes, urljoin, urlsplit, urlunsplit

from . import evidence, __version__, knowledge_content
from .policy import PolicyError, canonical_url, scope_matches
from .store import digest, dump, now

ROOT = Path(__file__).resolve().parents[1]
MAX_BODY = 16 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
MAX_ITEMS = 100000
MAX_SOURCES = 2000
KINDS = {'asset', 'module', 'dependency', 'endpoint', 'sink', 'input', 'text_assignment', 'route', 'asset_reference', 'map', 'limitation'}
IDENT = re.compile(r'b-[0-9a-f]{12}\Z')
SOURCE = re.compile(r's-[0-9a-f]{24}\Z')
MAP_COMMENT = re.compile(r'(?://[#@]\s*sourceMappingURL\s*=\s*([^\s]+)|/\*[#@]\s*sourceMappingURL\s*=\s*(.*?)\s*\*/)', re.S)
B64 = {c:i for i,c in enumerate('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/')}


def _url(value, base):
    try:
        p = urlsplit(urljoin(base, value))
        if p.scheme not in {'http','https'} or p.username or p.password:
            return None
        return canonical_url(urlunsplit((p.scheme,p.netloc,p.path,p.query,'')))
    except (ValueError, PolicyError):
        return None


class Scripts(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.inline, self.refs, self.current = [], [], None
        self.base_href = None
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'base' and self.base_href is None:
            self.base_href = attrs.get('href')
        if tag != 'script':
            return
        typ = attrs.get('type','').lower().strip()
        if typ not in {'','module','text/javascript','application/javascript','text/ecmascript','application/ecmascript'}:
            return
        if attrs.get('src'):
            self.refs.append({'value':attrs['src'],'line':self.getpos()[0],'column':self.getpos()[1]})
        else:
            self.current = {'chunks':[], 'line':self.getpos()[0], 'column':self.getpos()[1]}
    def handle_data(self, data):
        if self.current is not None:
            self.current['chunks'].append(data)
    def handle_endtag(self, tag):
        if tag == 'script' and self.current is not None:
            item=self.current;self.current=None;item['code']=''.join(item.pop('chunks'));self.inline.append(item)


def _scan(code, language="js"):
    if not shutil.which('node') or not all((ROOT/('analysis/node_modules/'+name+'/package.json')).is_file() for name in ['acorn','@babel/parser']):
        return {'status':'dependency_missing','items':[], 'limitations':['Install pinned analysis dependencies with npm ci --ignore-scripts in analysis/.']}
    try:
        proc=subprocess.run([shutil.which('node'),'--max-old-space-size=512',str(ROOT/'analysis/scan.mjs')],
                            input=json.dumps({'code':code,'language':language}),capture_output=True,text=True,timeout=25,cwd=ROOT/'analysis')
        if proc.returncode or len(proc.stdout)>32*1024*1024:
            return {'status':'parser_process_failed','items':[]}
        return json.loads(proc.stdout)
    except subprocess.TimeoutExpired:
        return {'status':'parser_timeout','items':[]}
    except (ValueError,OSError):
        return {'status':'parser_process_failed','items':[]}


def _segments(mapping, source_count):
    """Source-map v3 base64-VLQ positions; bounded and never interpreted as code."""
    if not isinstance(mapping,str) or len(mapping)>MAX_BODY or mapping.count(';')>500000 or mapping.count(',')>500000:
        raise ValueError('mapping_limit')
    source=original_line=original_column=0
    lines=[];count=0
    for line in mapping.split(';'):
        column=0;out=[]
        for segment in line.split(','):
            if not segment:continue
            values=[];value=shift=0
            for char in segment:
                digit=B64.get(char)
                if digit is None or shift>35:raise ValueError('invalid_vlq')
                value|=(digit&31)<<shift
                if digit&32:shift+=5
                else:
                    values.append(-(value>>1) if value&1 else value>>1);value=shift=0
            if shift or len(values) not in {1,4,5}:raise ValueError('invalid_segment')
            column+=values[0]
            if column<0 or out and column<out[-1][0]:raise ValueError('invalid_generated_column')
            # Unmapped segments reset GLB mapping at this column.
            if len(values)==1:out.append((column,None,None,None))
            else:
                source+=values[1];original_line+=values[2];original_column+=values[3]
                if not 0<=source<source_count or original_line<0 or original_column<0:raise ValueError('invalid_original_position')
                out.append((column,source,original_line+1,original_column))
            count+=1
            if count>500000:raise ValueError('mapping_segment_limit')
        lines.append(out)
    return lines


def analyze(store, max_asset_bytes=MAX_BODY, max_total_bytes=MAX_TOTAL):
    if isinstance(max_asset_bytes,bool) or isinstance(max_total_bytes,bool) or not isinstance(max_asset_bytes,int) or not isinstance(max_total_bytes,int) or not 1024<=max_asset_bytes<=32*1024*1024 or not max_asset_bytes<=max_total_bytes<=256*1024*1024:
        raise PolicyError('Bundle limits: asset 1 KiB..32 MiB; total >= asset and <=256 MiB')
    analysis_id='b-'+uuid.uuid4().hex[:12]
    directory=store.root/'bundle-analysis'/analysis_id;directory.mkdir(parents=True,mode=0o700)
    assets={};maps={};items=[];sources={};total=0;limitations=[];limits_hit=set();inventory=collections.defaultdict(list);unverified_pairs=set()
    def add(kind, **data):
        if len(items)>=MAX_ITEMS:
            limits_hit.add('global_item_limit');return
        items.append({'kind':kind,**data})
    def source(code, **metadata):
        nonlocal total
        raw=code.encode();key='s-'+digest(dump([metadata, digest(raw)]).encode())[:24]
        if key in sources:return key
        if len(sources)>=MAX_SOURCES or total+len(raw)>max_total_bytes:
            limits_hit.add('source_or_total_byte_limit');return None
        if len(raw)>max_asset_bytes:
            limits_hit.add('source_byte_limit');return None
        total+=len(raw)
        (directory/(key+'.txt')).write_text(code,encoding='utf-8');(directory/(key+'.txt')).chmod(0o600)
        sources[key]={'source_id':key,'body_sha256':digest(raw),'characters':len(code),'utf8_bytes':len(raw),**metadata}
        return key
    # Enumerate every in-scope record; per-asset caps are explicit, never silent truncation.
    for row in store.db.execute('SELECT id,url,method,status,response,metadata FROM traffic ORDER BY source,ordinal'):
        if not any(scope_matches(row['url'],rule) for rule in store.config['scope']):continue
        path=urlsplit(row['url']).path
        provenance=json.loads(row['metadata'])
        if provenance.get('format')=='burp_binary_v2' and provenance.get('transaction_pairing_verified') is not True:
            unverified_pairs.add(row['id']);limits_hit.add('unverified_transaction_pairing')
        else:inventory[(row['method'],path)].append(row['id'])
        head=row['response'].split(b'\r\n\r\n',1)[0].decode('latin-1').lower()
        isjs=bool(re.search(r'\.(?:m?js|cjs)$',path,re.I)) or 'javascript' in head or 'ecmascript' in head
        ismap=path.lower().endswith('.map')
        ishtml='text/html' in head or path.lower().endswith(('.html','.htm'))
        parsed=None
        if not (isjs or ismap or ishtml):
            if 'application/json' not in head:continue
            parsed=evidence.parse_http(row['response'],max_body=max_asset_bytes)
            try:
                candidate=json.loads(parsed['body'])
                ismap=isinstance(candidate,dict) and candidate.get('version')==3 and ('sources' in candidate or 'sections' in candidate)
            except (ValueError,RecursionError):continue
            if not ismap:continue
        parsed=parsed or evidence.parse_http(row['response'],max_body=max_asset_bytes)
        code=parsed['body']
        if '\ufffd' in code:limits_hit.add('decoded_replacement_character')
        kind='map' if ismap else 'javascript' if isjs else 'html'
        key=(row['url'],digest(code.encode()),kind,row['status'],parsed['body_truncated'],parsed['headers'].get('content-encoding',''))
        if key in assets:
            assets[key]['evidence_ids'].append(row['id']);continue
        asset={'url':row['url'],'body_sha256':digest(code.encode()),'asset_type':kind,'status':row['status'],'evidence_ids':[row['id']],'source_id':None,'vendor_path_hint':bool(re.search(r'(?:/lib/|/vendor/|node_modules|jquery|bootstrap|react(?:[-.]|$))',path,re.I))}
        assets[key]=asset
        if not 200<=row['status']<300:
            asset['analysis_status']='non_success_response';continue
        if parsed['body_truncated'] or parsed['headers'].get('content-encoding','').lower() not in {'','gzip','deflate'}:
            asset['analysis_status']='truncated_or_unsupported_encoding';limits_hit.add('unread_asset');continue
        if ismap:
            sid=source(code,origin_kind='captured_map',asset_url=row['url'],evidence_ids=asset['evidence_ids'])
            asset.update(source_id=sid,analysis_status='map_pending' if sid else 'budget_excluded')
            if sid:maps.setdefault(row['url'],[]).append((asset,code))
        elif isjs:
            sid=source(code,origin_kind='captured_javascript',asset_url=row['url'],evidence_ids=asset['evidence_ids'])
            asset.update(source_id=sid,analysis_status='pending' if sid else 'budget_excluded')
            refs=[m.group(1) or m.group(2) for m in MAP_COMMENT.finditer(code)]
            refs += [parsed['headers'][k] for k in ['sourcemap','x-sourcemap'] if k in parsed['headers']]
            asset['_map_refs']=refs
        else:
            parser=Scripts()
            try:parser.feed(code);parser.close()
            except Exception:asset['analysis_status']='html_parse_error';limits_hit.add('html_parse_error');continue
            if parser.current is not None:limits_hit.add('unterminated_inline_script')
            base=_url(parser.base_href,row['url']) if parser.base_href else row['url']
            for ref in parser.refs:add('asset_reference',asset_url=row['url'],value=evidence.public_url(_url(ref['value'],base or row['url']) or ref['value']),reference_type='script_src',line=ref['line'],evidence_ids=asset['evidence_ids'],source_id=None)
            inline=[]
            for index,part in enumerate(parser.inline):
                if not part['code'].strip():continue
                sid=source(part['code'],origin_kind='inline_script',asset_url=row['url'],script_index=index,html_start_line=part['line'],document_base_url=base or row['url'],evidence_ids=asset['evidence_ids'])
                if sid:inline.append(sid)
            asset.update(analysis_status='html_indexed',inline_sources=inline)
    # Bind script references to all captured variants; never auto-fetch missing chunks.
    url_assets=collections.defaultdict(list)
    for asset in assets.values():url_assets[asset['url']].append(asset)
    for item in items:
        if item['kind']=='asset_reference':
            matched=url_assets.get(item['value'],[])
            item['captured_evidence_ids']=sorted({i for a in matched for i in a['evidence_ids']})
            item['captured']=bool(matched)
            item['in_scope']=any(scope_matches(item['value'],r) for r in store.config['scope']) if _url(item['value'],item['asset_url']) else False
    # A map may be captured externally or embedded as data. Neither sources nor sourceRoot are opened.
    def decode_map(asset,text):
        try:
            data=json.loads(text)
            if data.get('version')!=3:raise ValueError('unsupported_version')
            if 'sections' in data:raise ValueError('indexed_map_unsupported')
            names=data.get('sources');contents=data.get('sourcesContent',[])
            if not isinstance(names,list) or len(names)>MAX_SOURCES or not isinstance(contents,list):raise ValueError('invalid_sources')
            sourceids=[]
            for index,label in enumerate(names):
                value=contents[index] if index<len(contents) else None
                sid=source(value,origin_kind='sources_content',asset_url=asset['url'],source_label=str(label)[:2000],source_index=index,map_source_id=asset['source_id'],evidence_ids=asset['evidence_ids']) if isinstance(value,str) else None
                sourceids.append(sid)
            positions=_segments(data.get('mappings',''),len(names))
            asset.update(analysis_status='map_indexed',original_sources=len(names),embedded_sources=sum(bool(x) for x in sourceids),missing_sources=sum(x is None for x in sourceids))
            if asset.get('source_id') in sources:sources[asset['source_id']].update({k:asset[k] for k in ['original_sources','embedded_sources','missing_sources']})
            return {'positions':positions,'sourceids':sourceids,'names':[str(n)[:2000] for n in names],'map_source_id':asset['source_id'],'evidence_ids':asset['evidence_ids']}
        except (ValueError,TypeError,AttributeError,RecursionError):
            asset['analysis_status']='invalid_or_unsupported_map';limits_hit.add('unread_map');return None
    decoded_maps={}
    for url,variants in maps.items():
        for asset,text in variants:
            decoded=decode_map(asset,text)
            if decoded:decoded_maps.setdefault(url,[]).append(decoded)
    source_maps={}
    map_candidates=collections.defaultdict(list)
    for asset in list(assets.values()):
        for ref in asset.pop('_map_refs',[]):
            candidates=[];value=None
            if ref.startswith('data:'):
                try:
                    header,encoded=ref.split(',',1)
                    if len(encoded)>max_asset_bytes*2:raise ValueError('inline_map_limit')
                    raw=base64.b64decode(encoded,validate=True) if ';base64' in header else unquote_to_bytes(encoded)
                    if len(raw)>max_asset_bytes:raise ValueError('inline_map_limit')
                    text=raw.decode('utf-8');sid=source(text,origin_kind='inline_map',asset_url=asset['url'],evidence_ids=asset['evidence_ids'])
                    if sid:
                        virtual={'url':asset['url'],'source_id':sid,'evidence_ids':asset['evidence_ids']};decoded=decode_map(virtual,text)
                        if decoded:candidates=[decoded]
                except (ValueError,UnicodeError):limits_hit.add('invalid_inline_map')
                value='embedded_data_map'
            else:
                value=_url(ref,asset['url']);candidates=decoded_maps.get(value,[])
            add('asset_reference',source_id=asset['source_id'],asset_url=asset['url'],reference_type='source_map',value=evidence.public_url(value) if value else 'unsupported_reference',captured=bool(candidates),variant_count=len(candidates),evidence_ids=asset['evidence_ids'],note='Multiple captured variants are ambiguous; capture order is not chronological.')
            if len(candidates)==1 and asset['source_id']:map_candidates[asset['source_id']].append(candidates[0])
            elif len(candidates)>1:limitations.append('Ambiguous map variants were not chosen automatically.')
    for sid,candidates in map_candidates.items():
        unique={c['map_source_id']:c for c in candidates}
        if len(unique)==1:source_maps[sid]=next(iter(unique.values()))
        else:limitations.append('Conflicting source-map references were not chosen automatically.')
    # Parse captured scripts, inline scripts and embedded original modules; map JSON itself is not JS.
    scan_cache={}
    for sid,meta in sources.items():
        if meta['origin_kind'] not in {'captured_javascript','inline_script','sources_content'}:continue
        label=meta.get('source_label',meta['asset_url'])
        suffix=Path(urlsplit(label).path).suffix.lower()
        if suffix in {'.css','.scss','.sass','.less','.html','.htm','.json','.md','.txt','.svg'}:
            meta['analysis_status']='non_javascript_source';continue
        if len(items)>=MAX_ITEMS:
            meta['analysis_status']='item_budget_excluded';limits_hit.add('global_item_limit');continue
        code=(directory/(sid+'.txt')).read_text(encoding='utf-8')
        language=suffix.lstrip('.') if suffix in {'.ts','.tsx'} else 'js'
        cache_key=(meta['body_sha256'],language)
        if cache_key not in scan_cache:scan_cache[cache_key]=_scan(code,language)
        result=scan_cache[cache_key]
        meta.update(analysis_status=result['status'],parser=result.get('parser'),parser_version=result.get('version'),bundler_signals=result.get('bundler_signals',[]),items_limited=result.get('items_limited',False))
        if result['status']!='parsed' or result.get('items_limited'):limits_hit.add('parser_incomplete')
        if result.get('error'):meta['parse_error']=result['error']
        if meta['origin_kind']=='sources_content':
            add('module',source_id=sid,module_name=meta['source_label'],module_type='source_map_original_unit',evidence_ids=meta['evidence_ids'],offset=0,end_offset=len(code),line=1,column=0,basis='embedded_original_not_runtime_module_proof')
        for parsed_item in result.get('items',[]):
            item=dict(parsed_item)
            kind=item.pop('kind');item.update(source_id=sid,evidence_ids=meta['evidence_ids'],asset_url=meta['asset_url'])
            if meta.get('source_label'):item['source_label']=meta['source_label']
            if kind=='endpoint' and item.get('value'):
                resolved=_url(item['value'],meta['asset_url']);item['resolved_url']=evidence.public_url(resolved) if resolved else None
                item['resolution_basis']='root_or_absolute' if item['value'].startswith(('/','http:','https:')) else 'relative_to_asset_heuristic_document_base_unknown'
                item['matched_traffic_evidence_ids']=inventory.get((item['method'],urlsplit(resolved).path),[]) if resolved and item['value'].startswith(('/','http:','https:')) and any(scope_matches(resolved,r) for r in store.config['scope']) else []
                # Exact origin still matters even when two allowed origins share a path.
                item['matched_traffic_evidence_ids']=[i for i in item['matched_traffic_evidence_ids'] if urlsplit(store.traffic(i)['url']).netloc==urlsplit(resolved).netloc and urlsplit(store.traffic(i)['url']).scheme==urlsplit(resolved).scheme]
                item['value']=evidence.public_url(item['value'])
            if kind=='dependency' and item.get('dependency_type') in {'dynamic_import','esm'} and item.get('value'):
                resolved=_url(item['value'],meta.get('document_base_url',meta['asset_url'])) if item['value'].startswith(('.','/','http:','https:')) else None
                item['captured_evidence_ids']=sorted({i for a in url_assets.get(resolved,[]) for i in a['evidence_ids']})
                item['resolved_url']=evidence.public_url(resolved) if resolved else None
            mapped=source_maps.get(sid)
            if mapped and item.get('line') and item['line']<=len(mapped['positions']):
                line=mapped['positions'][item['line']-1];ix=bisect.bisect_right([v[0] for v in line],item['column'])-1
                if ix>=0 and line[ix][1] is not None:
                    _,src,ln,col=line[ix];item['original_location']={'source_id':mapped['sourceids'][src],'source_label':mapped['names'][src],'line':ln,'column':col,'map_source_id':mapped['map_source_id'],'basis':'source_map_segment_glb_not_exact_token_proof'}
            add(kind,**item)
    for asset in assets.values():
        if asset['analysis_status']=='pending':asset['analysis_status']=sources[asset['source_id']]['analysis_status']
        add('asset',**{k:v for k,v in asset.items() if not k.startswith('_')})
    for meta in sources.values():
        affected=sorted(set(meta.get('evidence_ids',[])) & unverified_pairs)
        if affected:meta['unverified_pairing_evidence_ids']=affected
        if meta['origin_kind'] in {'captured_map','inline_map','sources_content'}:add('map',**meta)
    for item in items:
        affected=sorted(set(item.get('evidence_ids',[])) & unverified_pairs)
        if affected:item['unverified_pairing_evidence_ids']=affected
    if unverified_pairs:
        limitations.append('Native physical adjacency does not verify request/response pairing. Recovered code may be associated with the wrong URL; import authoritative XML before endpoint attribution or active validation.')
    counts=dict(collections.Counter(i['kind'] for i in items));manifest=[]
    for asset in assets.values():manifest.append([asset['url'],asset['body_sha256'],asset['status'],sorted(asset['evidence_ids'])])
    complete=not limits_hit and all(s.get('analysis_status','parsed') in {'parsed','non_javascript_source'} for s in sources.values() if s['origin_kind'] in {'captured_javascript','inline_script','sources_content'})
    summary={'id':analysis_id,'created':now(),'runtime_version':__version__,'scanner_sha256':digest((ROOT/'analysis/scan.mjs').read_bytes()),'parser_versions':sorted({s.get('parser','')+'@'+s.get('parser_version','') for s in sources.values() if s.get('parser')}),'analysis_type':'offline_ast_and_source_maps','counts':counts,'captured_asset_variants':len(assets),'source_count':len(sources),'source_origin_counts':dict(collections.Counter(s['origin_kind'] for s in sources.values())),'parser_status_counts':dict(collections.Counter(s.get('analysis_status','not_javascript') for s in sources.values())),'asset_status_counts':dict(collections.Counter(a['analysis_status'] for a in assets.values())),'uncaptured_asset_references':sum(x['kind']=='asset_reference' and x.get('captured') is False for x in items),'unavailable_embedded_sources':sum(s.get('missing_sources',0) for s in sources.values() if s['origin_kind'] in {'captured_map','inline_map'}),'analyzed_utf8_bytes':total,'manifest_sha256':digest(dump(manifest).encode()),'scope_sha256':digest(dump(store.config['scope']).encode()),'input_traffic_records':store.db.execute('SELECT count(*) FROM traffic').fetchone()[0],'offline_index_complete_within_limits':complete,'limits_hit':sorted(limits_hit),'limits':{'max_asset_bytes':max_asset_bytes,'max_total_bytes':max_total_bytes,'max_sources':MAX_SOURCES,'max_items':MAX_ITEMS},'limitations':sorted(set(limitations+['Index completeness is not complete Burp recovery, full application coverage, taint proof, or a confirmed vulnerability.','No code, source-map path or sourceURL was executed/opened; missing references were not fetched.','Source-map locations and wrapper/module detection are hints requiring original-code review.','Relative request URLs are document-base-dependent and not automatically linked to captured traffic.','A strict parse error, unsupported map/encoding, timeout or budget exclusion is uncovered analysis, not a clean result.','Absent chunks, runtime-generated URLs and sources without embedded content remain unexamined.']))}
    summary['knowledge']=knowledge_content.for_bundle(store,analysis_id,directory,sources)
    summary['unverified_transaction_records']=len(unverified_pairs)
    payload={'summary':summary,'sources':sources,'items':items}
    target=directory/'index.json';target.write_text(dump(payload),encoding='utf-8');target.chmod(0o600)
    store.put('bundle_analysis',analysis_id,summary);store.audit('bundle_analyzed',{'id':analysis_id,'source_count':len(sources),'network_requests':0})
    return evidence.redact(summary)


def _load(store, analysis_id):
    if not isinstance(analysis_id,str) or not IDENT.fullmatch(analysis_id):raise PolicyError('Invalid bundle analysis ID')
    store.get('bundle_analysis',analysis_id)
    return json.loads((store.root/'bundle-analysis'/analysis_id/'index.json').read_text(encoding='utf-8'))


def search(store, analysis_id, query='', kind=None, limit=30, offset=0):
    if kind is not None and kind not in KINDS:raise PolicyError('Invalid bundle item kind')
    if not isinstance(query,str) or isinstance(limit,bool) or isinstance(offset,bool) or not isinstance(limit,int) or not isinstance(offset,int) or not 1<=limit<=100 or offset<0:raise PolicyError('Invalid bundle search parameters')
    data=_load(store,analysis_id);matches=[x for x in data['items'] if (kind is None or x['kind']==kind) and query.lower() in dump(x).lower()]
    page=matches[offset:offset+limit]
    hints=knowledge_content.bundle_sources(store,analysis_id,store.root/'bundle-analysis'/analysis_id,data['sources'],[x['source_id'] for x in page if x.get('source_id')])
    return evidence.redact({'knowledge':hints,'analysis_id':analysis_id,'items':page,'total_matches':len(matches),'next_offset':offset+limit if len(matches)>offset+limit else None})


def read(store, analysis_id, source_id, offset=0, limit=8000):
    if not isinstance(source_id,str) or not SOURCE.fullmatch(source_id):raise PolicyError('Invalid bundle source ID')
    if isinstance(offset,bool) or isinstance(limit,bool) or not isinstance(offset,int) or not isinstance(limit,int) or offset<0 or not 1<=limit<=20000:raise PolicyError('Invalid source page bounds')
    data=_load(store,analysis_id);meta=data['sources'].get(source_id)
    if meta is None:raise PolicyError('Source not in this bundle analysis')
    body=(store.root/'bundle-analysis'/analysis_id/(source_id+'.txt')).read_text(encoding='utf-8')
    before=body[:offset];line=before.count('\n')+1;column=len(before.rsplit('\n',1)[-1]);view=evidence.redact(body[offset:offset+limit])
    return {'knowledge':knowledge_content.bundle_sources(store,analysis_id,store.root/'bundle-analysis'/analysis_id,data['sources'],[source_id]),'analysis_id':analysis_id,'source':evidence.redact(meta),'offset':offset,'line':line,'column_codepoints':column,'coordinate_note':'offsets use Unicode code points; AST/source-map columns use UTF-16 code units. Inline locations are relative to script, not HTML.','text':view,'next_offset':offset+limit if len(body)>offset+limit else None}
