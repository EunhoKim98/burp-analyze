from __future__ import annotations
import json
import tempfile
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from burp_runtime.engine import Engine
from burp_runtime.browser import binary_path
from burp_runtime.evidence import ingest
from burp_runtime.policy import PolicyError
from burp_runtime.store import initialize
from test_runtime import raw_request,xml_file,response


class CrawlCase(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.paths=['/api/read','/api/one','/api/two','/api/three','/api/four']
        self.config={'scope':['https://app.invalid'],'read_rules':[{'url':'https://app.invalid'+p,'method':'GET','reason':'Fixture navigation read'} for p in self.paths],'limits':{'min_interval_seconds':.000001,'max_per_hypothesis':20}}
        initialize(self.root/'project',self.config);self.e=Engine(self.root/'project');source=self.root/'fixture.xml'
        xml_file(source,[('https://app.invalid'+p,raw_request(path=p),b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>fixture</html>') for p in self.paths]);ingest(self.e.store,source)
        self.plans={};self.ids={};self.hs={}
        for p in self.paths:
            eid=self.e.store.db.execute('select id from traffic where url=?',('https://app.invalid'+p,)).fetchone()[0];self.ids[p]=eid
            h=self.e.hypothesize({'family':'auth','title':'Fixture navigation collection','evidence_ids':[eid],'prerequisites':['read-only fixture'],'expected_observation':'HTML','counterexample':'session failure','stop_conditions':['errors']});self.hs[p]=h
            self.plans[p]=self.e.plan({'hypothesis_id':h['id'],'evidence_id':eid,'effect':'read_only','role':'baseline','purpose':'fixture navigation','expected_observation':'HTML','stop_condition':'failure'})['id']
        self.graph={}
    def tearDown(self):self.e.close();self.tmp.cleanup()
    def fake_render(self,engine,ids,**kwargs):
        plan=engine.store.get('plan',ids[0]);runs=[r for r in engine.store.all('run') if r['plan_id']==ids[0]]
        if runs:r=runs[-1]
        else:r=engine.execute(ids[0])
        path=plan['url'].replace('https://app.invalid','');bid='browser-'+str(len(engine.store.all('browser')))
        obj={'id':bid,'run_ids':[r['id']],'blocked_requests':[],'result':{'url':plan['url'],'links':[{'url':u} for u in self.graph.get(path,[])],'forms':[{'url':'https://app.invalid/submit','method':'POST'}]}}
        engine.store.put('browser',bid,obj);return obj
    def run_crawl(self,paths=None,**kwargs):
        with patch('burp_runtime.browser.render',side_effect=self.fake_render),patch('burp_runtime.transport.request',return_value=response(b'<html>fixture</html>',headers=[('Content-Type','text/html')])) as network:
            r=self.e.call('browser_crawl',{'plan_ids':paths or list(self.plans.values()),**kwargs})
        return r,network.call_count
    def test_depth_three_and_fragment_loop_dedup(self):
        self.graph={'/api/read':['/api/one','/api/read#loop'],'/api/one':['/api/two'],'/api/two':['/api/three'],'/api/three':['/api/four']}
        r,n=self.run_crawl();self.assertEqual(n,4);self.assertEqual([p['depth'] for p in r['pages']],[0,1,2,3]);self.assertEqual(r['pages_visited'],4);self.assertEqual(r['pending_discoveries'],0)
        self.assertEqual(self.e.work_read('crawl',r['id'])['max_depth'],3)
        self.assertNotIn('body',r['forms'][0]);self.assertEqual(r['forms'][0]['status'],'discovered_not_submitted')
    def test_unknown_anchor_stays_pending_and_can_derive_reviewed_plan(self):
        self.graph={'/api/read':['/new/page']};r,n=self.run_crawl(paths=[self.plans['/api/read']]);self.assertEqual(n,1);self.assertEqual(r['pending_discoveries'],1);d=self.e.store.get('discovery',r['discoveries'][0]['id']);eid=self.ids['/api/read'];hid=self.hs['/api/read']['id']
        data={'hypothesis_id':hid,'evidence_id':eid,'discovery_id':d['id'],'effect':'read_only','role':'baseline','purpose':'Reviewed derived navigation','expected_observation':'HTML','stop_condition':'failure','changes':{'url':'https://app.invalid/new/page'}}
        with self.assertRaisesRegex(PolicyError,'read-only rule'):self.e.plan(data)
        cfg=self.e.store.config;cfg['read_rules'].append({'method':'GET','url':'https://app.invalid/new/page','reason':'Fixture page link manually reviewed as navigation only'});(self.root/'project/project.json').write_text(json.dumps(cfg));self.e.store.config=cfg
        derived=self.e.call('plan_create',{'plan':data});self.assertIn('not_original_captured',derived['request_basis']);self.assertEqual(derived['evidence_id'],eid)
        r2,n2=self.run_crawl(paths=[self.plans['/api/read'],derived['id']]);self.assertEqual(n2,1);self.assertEqual(r2['pages_visited'],2)
        altered={**data,'changes':{'url':'https://app.invalid/other'}}
        with self.assertRaisesRegex(PolicyError,'exact destination'):self.e.plan(altered)
        with self.assertRaises(PolicyError):self.e.plan({**data,'changes':{'url':d['url'],'headers':{'X-Extra':'1'}}})
    def test_discovery_url_secrets_stay_private(self):
        self.graph={'/api/read':['/new/page?auth=private-fixture-value']}
        result,_=self.run_crawl(paths=[self.plans['/api/read']])
        self.assertNotIn('private-fixture-value',json.dumps(result))
        ref=result['discoveries'][0]['id']
        self.assertNotIn('private-fixture-value',json.dumps(self.e.work_read('discovery',ref)))
        self.assertIn('private-fixture-value',self.e.store.get('discovery',ref)['url'])

    def test_external_and_state_changing_links_not_sent(self):
        self.graph={'/api/read':['https://outside.invalid/read','/Admin/LogOut','/api/read?op=delete','javascript:alert(1)','/unplanned']}
        r,n=self.run_crawl(paths=[self.plans['/api/read']]);self.assertEqual(n,1);self.assertEqual(len(r['blocked']),4);self.assertEqual(r['pending_discoveries'],1)
    def test_page_limit_and_bad_limits(self):
        self.graph={'/api/read':['/api/one'],'/api/one':['/api/two']};r,n=self.run_crawl(max_pages=1);self.assertEqual(n,1);self.assertEqual(r['stop_reason'],'page_limit')
        for args in [{'max_depth':4},{'max_depth':True},{'max_pages':0},{'max_seconds':121}]:
            with self.assertRaises(PolicyError):self.e.call('browser_crawl',{'plan_ids':list(self.plans.values()),**args})
    def test_expired_document_stops_navigation(self):
        self.graph={'/api/read':['/api/one']}
        with patch('burp_runtime.browser.render',side_effect=self.fake_render),patch('burp_runtime.transport.request',return_value=response(b'"SessionExpired"')) as net:
            r=self.e.call('browser_crawl',{'plan_ids':list(self.plans.values())})
        self.assertEqual(net.call_count,1);self.assertEqual(r['stop_reason'],'document_or_session_not_validated')
    @unittest.skipUnless(sys.platform=='darwin' and binary_path(), 'Installed Obscura/macOS required')
    def test_actual_obscura_dynamic_anchor_depth_three(self):
        html={
            '/api/read':'''<html><body><div id="links"></div><script>document.getElementById("links").innerHTML='<a href="/api/one">dynamic next</a>';fetch("https://outside.invalid/blocked").catch(()=>{});</script><form action="/submit" method="post"></form></body></html>''',
            '/api/one':'<html><body><a href="/api/two">next</a><a href="/api/read#loop">back</a></body></html>',
            '/api/two':'<html><body><a href="/api/three">next</a></body></html>',
            '/api/three':'<html><body><a href="/api/four">beyond depth</a></body></html>'}
        def network(method,url,*args,**kwargs):
            return response(html[url.replace('https://app.invalid','')].encode(),headers=[('Content-Type','text/html')])
        with patch('burp_runtime.transport.request',side_effect=network) as net:
            result=self.e.call('browser_crawl',{'plan_ids':list(self.plans.values()),'max_depth':3,'settle_ms':50})
        self.assertEqual(result['pages_visited'],4,result.get('stop_reason'))
        self.assertEqual(net.call_count,4)
        self.assertEqual([p['depth'] for p in result['pages']],[0,1,2,3])
        self.assertTrue(any('outside.invalid' in b['url'] for b in result['blocked']))
        self.assertEqual(result['forms'][0]['status'],'discovered_not_submitted')

    def test_stale_unused_plan_rejected_and_no_direct_fallback(self):
        cfg=self.e.store.config;cfg['read_rules'].append({'method':'GET','url':'https://app.invalid/extra','reason':'fixture read'});(self.root/'project/project.json').write_text(json.dumps(cfg))
        with self.assertRaisesRegex(PolicyError,'predates'):self.e.call('browser_crawl',{'plan_ids':list(self.plans.values())})
    def test_http_200_proxy_error_is_not_a_crawl_document(self):
        error=b'<html><title>Burp Suite</title><h1>Error</h1><p>Unknown&#32;host: app.invalid</p></html>'
        with patch('burp_runtime.browser.render',side_effect=self.fake_render),patch('burp_runtime.transport.request',return_value=response(error,headers=[('Content-Type','text/html')])) as net:
            result=self.e.call('browser_crawl',{'plan_ids':list(self.plans.values())})
        self.assertEqual(net.call_count,1);self.assertEqual(result['stop_reason'],'proxy_error');self.assertEqual(result['pages_validated'],0)
        self.assertEqual(self.e.store.all('run')[-1]['application_state'],'proxy_error')
        self.assertEqual(self.e.store.db.execute('select bad from attempts').fetchone()[0],1)
        control=self.e.plan({'hypothesis_id':self.hs['/api/read']['id'],'evidence_id':self.ids['/api/read'],'role':'control','effect':'read_only','purpose':'negative control','expected_observation':'auth failure','stop_condition':'baseline failure','changes':{'auth':'anonymous'}})
        with patch('burp_runtime.transport.request') as net, self.assertRaisesRegex(PolicyError,'Baseline failed'):
            self.e.execute(control['id'])
        net.assert_not_called()

    def test_proxy_failure_preserves_stop_and_report(self):
        with patch('burp_runtime.browser.render',side_effect=PolicyError('sandbox unavailable')):
            r=self.e.call('browser_crawl',{'plan_ids':[self.plans['/api/read']]})
        self.assertEqual(self.e.status()['attempts'],0);self.assertIn('sandbox unavailable',r['stop_reason']);self.assertIn('Rendered crawl discovery',Path(self.e.report()['path']).read_text())

if __name__=='__main__':unittest.main()
