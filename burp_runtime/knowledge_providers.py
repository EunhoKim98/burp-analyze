"""Explicit, bounded public metadata sync. Never downloads or executes PoC source."""
from __future__ import annotations
import json
import re
import time
import uuid
from urllib.error import HTTPError
from urllib.request import Request,build_opener,ProxyHandler,HTTPRedirectHandler
from .knowledge_db import Catalog,reference_url
from .policy import PolicyError
from .store import digest,dump,now

CVE_RE=re.compile(r'CVE-(20\d{2}|1999)-\d{4,}')
MAX_BYTES=8*1024*1024
TERMS='https://www.cve.org/Legal/TermsOfUse'

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        raise PolicyError('Knowledge provider redirects are disabled')


def provider_url(provider,cve_id):
    if not isinstance(cve_id,str) or not CVE_RE.fullmatch(cve_id):raise PolicyError('Use canonical CVE-YYYY-NNNN identifiers')
    if provider=='cve':return 'https://cveawg.mitre.org/api/cve/'+cve_id
    if provider=='poc_index':return 'https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/'+cve_id.split('-')[1]+'/'+cve_id+'.json'
    raise PolicyError('Unknown knowledge provider')


def fetch(store,provider,cve_id,offline=False,opener=None):
    url=provider_url(provider,cve_id)
    row=store.db.execute('SELECT * FROM knowledge_fetches WHERE provider=? AND cve_id=? ORDER BY fetched_at DESC LIMIT 1',(provider,cve_id)).fetchone()
    if offline:
        if not row:raise PolicyError('No cached metadata for '+provider+' / '+cve_id)
        return json.loads(row['body_json']),{'source_url':url,'body_sha256':row['body_sha256'],'retrieved_at':row['fetched_at'],'cache':'offline'}
    headers={'Accept':'application/json','User-Agent':'burp-analyze-knowledge/2.4','Accept-Encoding':'identity'}
    if row:
        if row['etag']:headers['If-None-Match']=row['etag']
        if row['last_modified']:headers['If-Modified-Since']=row['last_modified']
    # Reference data only: no target credentials, cookie jar, environment proxy or redirects.
    client=opener or build_opener(ProxyHandler({}),NoRedirect())
    try:
        with client.open(Request(url,headers=headers),timeout=12) as response:
            body=response.read(MAX_BYTES+1)
            if len(body)>MAX_BYTES:raise PolicyError('Knowledge provider response exceeds 8 MiB')
            etag=response.headers.get('ETag');modified=response.headers.get('Last-Modified')
    except HTTPError as exc:
        if exc.code==304 and row:
            return json.loads(row['body_json']),{'source_url':url,'body_sha256':row['body_sha256'],'retrieved_at':row['fetched_at'],'cache':'not_modified'}
        if exc.code==404 and provider=='poc_index':return [],{'source_url':url,'cache':'not_found','retrieved_at':now()}
        raise PolicyError('Knowledge provider HTTP '+str(exc.code)) from None
    try:data=json.loads(body)
    except (ValueError,UnicodeError):raise PolicyError('Knowledge provider returned invalid JSON') from None
    if provider=='cve':
        if not isinstance(data,dict) or data.get('cveMetadata',{}).get('cveId')!=cve_id:raise PolicyError('CVE record identity mismatch')
    elif not isinstance(data,list) or len(data)>20000:raise PolicyError('Invalid public PoC index')
    sha=digest(body);at=now()
    store.db.execute('INSERT OR REPLACE INTO knowledge_fetches VALUES(?,?,?,?,?,?,?,?)',(provider,cve_id,url,sha,body.decode('utf-8'),etag,modified,at))
    return data,{'source_url':url,'body_sha256':sha,'retrieved_at':at,'cache':'downloaded'}


def infer_family(cna):
    cwes=set(re.findall(r'\bcwe-\d+\b',dump(cna.get('problemTypes',[])).lower()))
    groups=[('sqli',[89]),('xxe',[611]),('xss',[79]),('ssrf',[918]),
            ('file-access',[22,23,36,73]),('deserialization',[502]),('ssti',[1336]),
            ('idor',[639]),('auth',[284,285,287,288,306,862,863]),
            ('rce',[77,78,94]),('secret',[200,209]),('redirect',[601]),
            ('csrf',[352]),('cors',[942])]
    for family,ids in groups:
        if cwes.intersection('cwe-'+str(n) for n in ids):return family
    return 'unclassified'


def record_entry(record,origin):
    meta=record['cveMetadata'];ident=meta['cveId'];cna=record.get('containers',{}).get('cna',{})
    affected=cna.get('affected',[])
    products=[{'vendor':str(p.get('vendor','')),'product':str(p.get('product','')),'versions':p.get('versions',[]),'defaultStatus':p.get('defaultStatus','unknown')} for p in affected if isinstance(p,dict)]
    descriptions=[d.get('value','') for d in cna.get('descriptions',[]) if d.get('lang','').startswith('en')]
    title=cna.get('title') or ident+' — '+', '.join(dict.fromkeys(p['product'] for p in products))[:250]
    sources=[origin['source_url']];refs=[]
    containers=[cna]+record.get('containers',{}).get('adp',[])
    for container in containers:
        for ref in container.get('references',[]):
            try:url=reference_url(ref.get('url'))
            except PolicyError:continue
            if url not in sources:sources.append(url)
            if 'exploit' in [str(t).lower() for t in ref.get('tags',[])]:
                refs.append({'url':url,'relation':'poc_candidate','provider':'cve','license':'Link metadata only; upstream terms apply',**origin})
    return {'id':ident,'kind':'cve_reference','family':infer_family(cna),'title':title[:1000],
        'signals':list(dict.fromkeys(p['product'] for p in products if p['product'].lower() not in {'n/a','unknown',''})),
        'prerequisites':['Confirm the exact affected product, release branch, patch/backport status, configuration and reachable input path from target evidence.'],
        'proof':['Establish the security property with a working baseline, a discriminating control and permitted response-visible evidence; a public PoC claim is not proof.'],
        'refutations':['Exclude a different product, fixed/backported build, unreachable feature, ordinary error/reflection, or missing exploit prerequisite.'],
        'affected':products,'publication_state':meta.get('state','UNKNOWN'),'record_date_updated':meta.get('dateUpdated'),
        'upstream_description':'\n'.join(descriptions),'sources':sources[:1000],'poc_references':refs[:1000],
        'license':'Project-authored conditions; CVE metadata: '+TERMS+'; linked repositories retain their own terms',
        'review_status':'unreviewed','editorial_reviewed':False,'verified_exploit':False,
        'classification_status':'inferred_from_cwe' if infer_family(cna)!='unclassified' else 'unclassified',
        'source_provenance':{'provider':'cve',**origin},'problem_types':cna.get('problemTypes',[])}


def index_refs(rows,origin,limit):
    result={}
    for row in rows:
        if not isinstance(row,dict):continue
        try:url=reference_url(row.get('html_url'))
        except PolicyError:continue
        # Index entries may be scanners, demonstrations or negative tests, not exploits.
        if not url.startswith('https://github.com/'):continue
        result[url]={'url':url,'relation':'poc_candidate','provider':'nomi-sec/PoC-in-GitHub',
            'review_status':'unreviewed','license':'Unknown repository license; URL metadata only; source code not copied',
            'repository':str(row.get('full_name',''))[:300],'stars':row.get('stargazers_count'),
            'repository_updated_at':row.get('updated_at'),'repository_pushed_at':row.get('pushed_at'),**origin}
    return [result[url] for url in sorted(result)[:limit]],len(result)


def sync(store,cve_ids,include_poc=True,offline=False,max_poc_refs=100):
    if not isinstance(cve_ids,list) or not 1<=len(cve_ids)<=50:raise PolicyError('Sync accepts 1 to 50 explicit CVE IDs')
    for ident in cve_ids:provider_url('cve',ident)
    if not isinstance(include_poc,bool) or not isinstance(offline,bool) or isinstance(max_poc_refs,bool) or not isinstance(max_poc_refs,int) or not 1<=max_poc_refs<=1000:raise PolicyError('Invalid knowledge sync limits')
    catalog=Catalog(store);ident='ks-'+uuid.uuid4().hex[:16];started=now();deadline=time.monotonic()+120;items=[]
    store.db.execute('INSERT INTO knowledge_sync_runs VALUES(?,?,?,?,?)',(ident,started,None,'running','{}'))
    try:
        for cve_id in dict.fromkeys(cve_ids):
            if time.monotonic()>deadline:
                items.append({'id':cve_id,'status':'not_attempted','error':'120-second sync budget exhausted; resume with remaining IDs'});continue
            item={'id':cve_id}
            try:
                record,origin=fetch(store,'cve',cve_id,offline);entry=record_entry(record,origin)
                if entry['publication_state']!='REJECTED' and include_poc:
                    try:
                        rows,poc_origin=fetch(store,'poc_index',cve_id,offline)
                        refs,total=index_refs(rows,poc_origin,max_poc_refs);entry['poc_references']+=refs
                        item.update(poc_index_total=total,poc_index_selected=len(refs),poc_index_truncated=total>len(refs),poc_cache=poc_origin['cache'])
                    except Exception as exc:item['poc_error']=str(exc)[:300]
                catalog.upsert(entry,source='cve',preserve_editorial=True)
                item.update(status='partial' if 'poc_error' in item else 'synced',cve_cache=origin['cache'])
            except Exception as exc:item.update(status='error',error=str(exc)[:300])
            items.append(item)
            if not offline:time.sleep(.2)
    finally:
        status='completed' if items and all(i['status']=='synced' for i in items) else 'partial'
        result={'id':ident,'status':status,'items':items,'source_code_downloaded':False,'pocs_executed':False}
        store.db.execute('UPDATE knowledge_sync_runs SET finished_at=?,status=?,data=? WHERE id=?',(now(),status,dump(result),ident))
        store.audit('knowledge_synced',{'id':ident,'status':status,'requested':len(cve_ids)})
    return result
