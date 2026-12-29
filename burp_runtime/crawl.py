"""Bounded rendered-navigation discovery. Unknown routes stay pending until planned."""
from __future__ import annotations
import collections
import base64
import re
import time
import uuid
from urllib.parse import urljoin, urlsplit
from . import evidence
from .policy import PolicyError, canonical_url, origin, decoded, scope_matches, check_request
from .store import now, digest, dump
from .response_state import classify, INVALID_BASELINE_STATES

# Additional navigation-only exclusions supplement the shared semantic read rules.
ACTION = re.compile(r'(?:login|log-in|signin|sign-in|oauth|assertionconsumerservice|logout|logoff|signout|delete|remove|drop|edit|update|save|create|insert|approve|reject|send|submit|reset|upload|import|execute|cancel|purchase|payment|checkout)',re.I)


def navigation_allowed(config,url,seed):
    url=canonical_url(url)
    if origin(url)!=origin(seed):raise PolicyError('Crawl navigation must remain at the seed origin')
    if not any(scope_matches(url,r) for r in config['scope']):raise PolicyError('Crawl navigation outside scope')
    if ACTION.search(decoded(urlsplit(url).path+'?'+urlsplit(url).query)):
        raise PolicyError('Potential state-changing navigation is excluded')
    return url


def crawl(engine,plan_ids,max_depth=3,max_pages=10,max_seconds=60,settle_ms=500):
    from .browser import render
    for value,lower,upper in [(max_depth,0,3),(max_pages,1,20),(max_seconds,1,120),(settle_ms,0,2000)]:
        if isinstance(value,bool) or not isinstance(value,int) or not lower<=value<=upper:raise PolicyError('Invalid crawl limits')
    if not isinstance(plan_ids,list) or not 1<=len(plan_ids)<=100 or len(set(plan_ids))!=len(plan_ids):raise PolicyError('Use 1..100 unique saved plan IDs, seed first')
    plans=[engine.store.get('plan',p) for p in plan_ids];seed=plans[0]
    if seed['method']!='GET' or seed['body']:raise PolicyError('Crawl seed must be an empty-body GET plan')
    if len({p['identity_ref'] for p in plans})!=1:raise PolicyError('Crawl plans must use one captured identity')
    cfg=engine.store.config;policy_sha=digest(dump(cfg).encode())
    cached_plans={r['plan_id'] for r in engine.store.all('run') if 'response' in r and not r['response']['truncated']}
    for p in plans:
        if origin(p['url'])!=origin(seed['url']):raise PolicyError('All crawl resource plans must remain at the seed origin')
        if p['policy_sha256']!=policy_sha and p['id'] not in cached_plans:raise PolicyError('Unexecuted crawl plan predates current project settings')
        check_request(cfg,p['method'],p['url'],p['headers'],p['body'])
    navigation_allowed(cfg,seed['url'],seed['url'])
    by_url={}
    for p in plans:
        if p['method']=='GET' and not p['body']:
            if p['url'] in by_url:raise PolicyError('Ambiguous GET plans for the same crawl URL')
            by_url[p['url']]=p
    ident='cr-'+uuid.uuid4().hex[:12];queue=collections.deque([(seed['url'],0)]);seen=set();pages=[];pending={};blocked=[];forms=[];stop=None;deadline=time.monotonic()+max_seconds;link_limit=3000
    while queue:
        if time.monotonic()>=deadline:stop='time_limit';break
        if len(pages)>=max_pages:stop='page_limit';break
        url,depth=queue.popleft()
        if url in seen:continue
        seen.add(url);plan=by_url[url]
        try:
            navigation_allowed(cfg,url,seed['url'])
            rendered=render(engine,[plan['id']]+[i for i in plan_ids if i!=plan['id']],settle_ms=settle_ms,time_budget_seconds=deadline-time.monotonic())
        except PolicyError as exc:
            stop='execution_stopped: '+str(exc);break
        used=[engine.store.get('run',i) for i in rendered['run_ids']]
        docruns=[r for r in used if r['plan_id']==plan['id']]
        page={'url':evidence.public_url(url),'depth':depth,'plan_id':plan['id'],'browser_id':rendered['id'],'run_ids':rendered['run_ids'],'validated':False,'links_truncated':rendered['result'].get('links_truncated',False),'forms_truncated':rendered['result'].get('forms_truncated',False)};pages.append(page)
        states=[classify(r.get('response',{}).get('status',0),base64.b64decode(r.get('response',{}).get('body_base64','')),r.get('response',{}).get('headers',[])) for r in docruns]
        if 'proxy_error' in states:stop='proxy_error';break
        if not docruns or any(state in INVALID_BASELINE_STATES for state in states):stop='document_or_session_not_validated';break
        if any(not any(v.lower().split(';',1)[0].strip() in {'text/html','application/xhtml+xml'} for k,v in r.get('response',{}).get('headers',[]) if k.lower()=='content-type') for r in docruns):stop='non_html_document';break
        if any(not 200<=r.get('response',{}).get('status',0)<300 for r in docruns):stop='non_success_document';break
        if canonical_url(rendered['result']['url'])!=url:stop='redirected_document';break
        page['validated']=True
        for f in rendered['result'].get('forms',[]):
            forms.append({'page_browser_id':rendered['id'],'url':evidence.public_url(f.get('url','')),'method':f.get('method'),'status':'discovered_not_submitted'})
        for request in rendered.get('blocked_requests',[]):
            blocked.append({**request,'parent_browser_id':rendered['id'],'status':'unplanned_request_not_sent'})
        if depth>=max_depth:continue
        for link in rendered['result'].get('links',[]):
            if len(pending)+len(blocked)>=link_limit:stop='discovery_limit';break
            try:
                dest=canonical_url(urljoin(url,link['url']))
                navigation_allowed(cfg,dest,seed['url'])
            except (PolicyError,KeyError,ValueError):
                blocked.append({'url':evidence.public_url(str(link.get('url',''))),'parent_browser_id':rendered['id'],'reason':'invalid_out_of_scope_or_state_changing_navigation'});continue
            if dest in seen:continue
            if dest in by_url:
                queue.append((dest,depth+1));continue
            previous=pending.get(dest)
            if previous and previous['depth']<=depth+1:continue
            discovery={'id':'d-'+uuid.uuid4().hex[:12],'created':now(),'source':'rendered_anchor','url':dest,'depth':depth+1,'parent_browser_id':rendered['id'],'parent_evidence_id':plan['evidence_id'],'parent_plan_id':plan['id'],'parent_run_ids':[r['id'] for r in docruns],'crawl_id':ident,'status':'pending_reviewed_rule_and_plan','note':'Rendered URL discovery, not a captured request/response or proof of read-only behavior.'}
            engine.store.put('discovery',discovery['id'],discovery);pending[dest]=discovery
        if stop:break
    limits=['Only supplied saved navigation/resource plans are executed; pending discoveries require caller review and a new exact read rule/plan.','Root depth is 0. A depth ceiling does not prove every page at that depth was covered.','Only rendered anchors are followed; forms, clicks, client routes without links and unplanned JS requests are not executed.','Link loops/fragments are deduplicated; same-origin URLs with different queries remain distinct and consume existing budgets.','Resource requests consume the same project budgets but do not increase navigation depth.','Derived navigation remains in the parent hypothesis budget group; new names do not reset limits.']
    if len(forms)>1000:limits.append('Form candidate output was capped at 1000 records.')
    if any(p['links_truncated'] or p['forms_truncated'] for p in pages):limits.append('DOM discovery limits truncated at least one page.')
    result={'id':ident,'created':now(),'seed_plan_id':seed['id'],'max_depth':max_depth,'max_pages':max_pages,'max_seconds':max_seconds,'pages_visited':len(pages),'pages_validated':sum(p['validated'] for p in pages),'pages':pages,'pending_discoveries':len(pending),'discoveries':[{'id':d['id'],'url':evidence.public_url(d['url']),'depth':d['depth'],'parent_evidence_id':d['parent_evidence_id'],'parent_browser_id':d['parent_browser_id']} for d in pending.values()],'blocked':blocked[:link_limit],'forms':forms[:1000],'status':'stopped' if stop else 'frontier_pending' if pending else 'resources_pending' if any(b.get('status')=='unplanned_request_not_sent' for b in blocked) else 'planned_frontier_exhausted','stop_reason':stop,'limitations':limits,'proxy':cfg['proxy']}
    engine.store.put('crawl',ident,result);engine.store.audit('browser_crawled',{'id':ident,'pages_visited':len(pages),'pending':len(pending),'stop_reason':stop})
    return evidence.redact(result)
