from __future__ import annotations
import base64
import gzip
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.sax.saxutils import escape

from burp_runtime import bundles
from burp_runtime.engine import Engine
from burp_runtime.evidence import ingest
from burp_runtime.policy import PolicyError
from burp_runtime.protocol import tools_list, validate_call
from burp_runtime.store import initialize


class BundlesCase(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        initialize(self.root/'project',{'scope':['https://app.invalid'],'read_rules':[]})
        self.e=Engine(self.root/'project')
    def tearDown(self):
        self.e.close();self.tmp.cleanup()
    def import_rows(self,rows):
        xml=['<items>']
        for path,body,typ in rows:
            req=f'GET {path} HTTP/1.1\r\nHost: app.invalid\r\n\r\n'.encode()
            raw=f'HTTP/1.1 200 OK\r\nContent-Type: {typ}\r\n\r\n'.encode()+body.encode()
            xml.append(f'<item><url>{escape("https://app.invalid"+path)}</url><request base64="true">{base64.b64encode(req).decode()}</request><response base64="true">{base64.b64encode(raw).decode()}</response></item>')
        xml.append('</items>');source=self.root/(str(len(list(self.root.glob('*.xml'))))+'.xml');source.write_text('\n'.join(xml));ingest(self.e.store,source)
    def analyze(self,**args):
        with patch('burp_runtime.transport.request',side_effect=AssertionError('network forbidden')),patch.object(socket,'create_connection',side_effect=AssertionError('network forbidden')):
            self.summary=self.e.call('bundle_analyze',args)
        self.id=self.summary['id'];return self.summary
    def search(self,**args):return self.e.call('bundle_search',dict(analysis_id=self.id,**args))

    def test_minified_modules_endpoints_scope_aware_definitions_and_no_execution(self):
        sentinel=self.root/'executed'
        code=f"require('node:fs').writeFileSync({json.dumps(str(sentinel))},'unsafe');(self.webpackChunk=self.webpackChunk||[]).push([[1],{{42:function(m,e,r){{var value=location.hash;document.getElementById('x').innerHTML=value;fetch('/api/read');r(7)}}}}]);"
        self.import_rows([('/bundle.js',code,'text/javascript'),('/api/read','{}','application/json')]);s=self.analyze()
        self.assertFalse(sentinel.exists());self.assertEqual(self.e.status()['attempts'],0)
        self.assertTrue(s['offline_index_complete_within_limits']);self.assertEqual(self.search(kind='module')['items'][0]['module_name'],'42')
        api=self.search(kind='endpoint')['items'][0];self.assertEqual(len(api['matched_traffic_evidence_ids']),1)
        sink=self.search(kind='sink')['items'][0];self.assertEqual(sink['argument_reads'][0]['expression'],'location.hash');self.assertEqual(sink['module_name'],'42')
        self.assertIn('bundle_analysis', [x['kind'] for x in self.e.store.db.execute('select kind from objects')])

    def test_inline_external_and_dynamic_chunk_references_do_not_fetch(self):
        self.import_rows([('/page','<script src="/app.js"></script><script src="https://outside.invalid/x.js"></script><script type="application/json">not javascript</script><script>import("./lazy.js");document.write(location.search)</script>','text/html'),('/app.js','export const value=1;','text/javascript')]);self.analyze()
        refs=self.search(kind='asset_reference')['items'];self.assertTrue(any(x.get('captured') for x in refs));self.assertTrue(any(x.get('in_scope') is False for x in refs))
        dep=self.search(kind='dependency')['items'][0];self.assertEqual(dep['value'],'./lazy.js');self.assertFalse(dep['captured_evidence_ids']);self.assertEqual(self.e.status()['attempts'],0)
        sid=dep['source_id'];r=self.e.call('bundle_read',{'analysis_id':self.id,'source_id':sid,'limit':10});self.assertEqual(r['next_offset'],10)
        r2=self.e.call('bundle_read',{'analysis_id':self.id,'source_id':sid,'offset':10});self.assertTrue(r2['text'])

    def test_unverified_native_pairing_is_not_reported_as_observed_endpoint_match(self):
        self.import_rows([('/app.js','fetch("/api/read");','text/javascript'),('/api/read','{}','application/json')])
        for row in self.e.store.db.execute('SELECT id,metadata FROM traffic').fetchall():
            metadata=json.loads(row['metadata']);metadata.update(format='burp_binary_v2',transport_scheme_verified=True)
            self.e.store.db.execute('UPDATE traffic SET metadata=? WHERE id=?',(json.dumps(metadata),row['id']))
        result=self.analyze()
        self.assertFalse(result['offline_index_complete_within_limits'])
        self.assertEqual(result['unverified_transaction_records'],2)
        self.assertIn('unverified_transaction_pairing',result['limits_hit'])
        endpoint=self.search(kind='endpoint')['items'][0]
        self.assertEqual(endpoint['matched_traffic_evidence_ids'],[])
        self.assertTrue(endpoint['unverified_pairing_evidence_ids'])

    def test_map_segments_embedded_sources_untrusted_paths_and_location(self):
        original='document.body.innerHTML=location.hash;'
        sm={'version':3,'sources':['../../../../do-not-open.ts'],'sourcesContent':[original],'names':[],'mappings':'AAAA'}
        self.import_rows([('/bundle.js',original+'\n//# sourceMappingURL=bundle.js.map','text/javascript'),('/bundle.js.map',json.dumps(sm),'application/json')]);self.analyze()
        sinks=self.search(kind='sink')['items'];mapped=next(x for x in sinks if 'original_location' in x)
        self.assertEqual(mapped['original_location']['line'],1)
        sid=mapped['original_location']['source_id'];read=self.e.call('bundle_read',{'analysis_id':self.id,'source_id':sid});self.assertEqual(read['text'],original);self.assertEqual(read['source']['source_label'],'../../../../do-not-open.ts')
        self.assertEqual(self.e.status()['attempts'],0)

    def test_inline_map_and_missing_sources_are_explicit(self):
        sm={'version':3,'sources':['original.ts','missing.ts'],'sourcesContent':['export const x=1;',None],'mappings':'AAAA'}
        data=base64.b64encode(json.dumps(sm).encode()).decode()
        self.import_rows([('/app.js','document.body.innerHTML=location.hash;\n//# sourceMappingURL=data:application/json;base64,'+data,'text/javascript')]);self.analyze()
        maps=self.search(kind='map')['items'];self.assertTrue(any(x.get('source_label')=='original.ts' for x in maps))
        refs=self.search(kind='asset_reference')['items'];self.assertTrue(any(x['value']=='embedded_data_map' and x['captured'] for x in refs))
        missing={'version':3,'sources':['unavailable.ts'],'sourcesContent':[],'mappings':'AAAA'}
        self.import_rows([('/other.js','fetch("/api/read");\n//# sourceMappingURL=other.map','text/javascript'),('/other.map',json.dumps(missing),'application/json')]);self.analyze()
        assets=self.search(kind='asset',query='other.map')['items'];self.assertEqual(assets[0]['missing_sources'],1)

    def test_parse_error_map_errors_and_budget_not_clean(self):
        self.import_rows([('/bad.js','function {','text/javascript'),('/bad.map','{"version":3,"sources":["x"],"mappings":"?"}','application/json'),('/big.js','var x=1;'+(' '*1800),'text/javascript')]);s=self.analyze(max_asset_bytes=1024,max_total_bytes=4096)
        self.assertFalse(s['offline_index_complete_within_limits']);statuses={x['analysis_status'] for x in self.search(kind='asset')['items']};self.assertIn('parse_error',statuses);self.assertIn('truncated_or_unsupported_encoding',statuses);self.assertIn('invalid_or_unsupported_map',statuses)
        with self.assertRaises(ValueError):bundles._segments('g',1)
        with self.assertRaises(ValueError):bundles._segments('ACAA',1)
        self.assertEqual(bundles._segments('AAAA,C',1)[0][-1][1],None)

    def test_utf16_offsets_and_redaction_and_scope_shadowing(self):
        self.import_rows([('/x.js','const emoji="😀";const value=location.hash;function f(){let value="safe";document.body.innerHTML=value}document.body.innerHTML=value;fetch("/api/read?access_token=should-not-leak-12345");','text/javascript')]);self.analyze()
        sinks=self.search(kind='sink')['items'];outer=sinks[-1];read=self.e.call('bundle_read',{'analysis_id':self.id,'source_id':outer['source_id'],'offset':outer['offset'],'limit':40});self.assertTrue(read['text'].startswith('document.body.innerHTML'))
        self.assertEqual(outer['argument_reads'][0]['expression'],'location.hash');self.assertNotIn('location.hash',json.dumps(sinks[0]['argument_reads']))
        self.assertNotIn('should-not-leak-12345',json.dumps(self.search(kind='endpoint')))
        full=self.e.call('bundle_read',{'analysis_id':self.id,'source_id':outer['source_id']});self.assertNotIn('should-not-leak-12345',full['text'])
        for aid,sid in [('../escape',outer['source_id']),(self.id,'../../escape')]:
            with self.assertRaises(PolicyError):self.e.call('bundle_read',{'analysis_id':aid,'source_id':sid})

    def test_variants_pagination_and_report_staleness(self):
        self.import_rows([('/app.js','fetch("/a");fetch("/b");','text/javascript'),('/app.js','fetch("/c");','text/javascript')]);self.analyze();self.assertEqual(self.summary['captured_asset_variants'],2)
        page=self.search(kind='endpoint',limit=1);self.assertEqual(page['next_offset'],1);self.assertEqual(self.search(kind='endpoint',limit=1,offset=1)['next_offset'],2)
        self.import_rows([('/new.js','fetch("/new");','text/javascript')]);report=Path(self.e.report()['path']).read_text();self.assertIn('evidence changed after bundle analysis',report)
        names={x['name'] for x in tools_list()};self.assertTrue({'bundle_analyze','bundle_search','bundle_read'}<=names)
        validate_call('bundle_read',{'analysis_id':self.id,'source_id':'x'})
        with self.assertRaises(PolicyError):validate_call('bundle_analyze',{'fetch':True})

    def test_jsx_typescript_originals_and_non_js_map_sources(self):
        jsx='const value=location.hash;export const View=()=> <div dangerouslySetInnerHTML={{__html:value}} />;'
        ts='const value: string=location.hash;document.body.innerHTML=value as string;'
        sm={'version':3,'sources':['View.jsx','view.ts','style.scss'],'sourcesContent':[jsx,ts,'$color: red;'],'mappings':'AAAA'}
        self.import_rows([('/app.js.map',json.dumps(sm),'application/json')]);self.analyze()
        self.assertTrue(self.summary['offline_index_complete_within_limits']);self.assertEqual(self.summary['parser_status_counts']['non_javascript_source'],1)
        sinks=self.search(kind='sink')['items'];self.assertEqual(len(sinks),2);self.assertTrue(all(any(x.get('expression')=='location.hash' for x in y['argument_reads']) for y in sinks))
        self.assertEqual(self.search(kind='sink',query='View.jsx')['total_matches'],1)
        self.assertIn('@babel/parser@7.28.5',self.summary['parser_versions']);self.assertEqual(self.search(kind='module')['total_matches'],2)

    def test_shadowed_parameters_and_destructured_bindings_not_linked_to_outer_value(self):
        code='const value=location.hash;function a(value){document.body.innerHTML=value}function b(){let {value}=safe;document.body.innerHTML=value}document.body.innerHTML=value;'
        self.import_rows([('/app.js',code,'text/javascript')]);self.analyze();sinks=self.search(kind='sink')['items'];self.assertEqual(len(sinks),3)
        self.assertTrue(all('location.hash' not in json.dumps(x['argument_reads']) for x in sinks[:2]));self.assertIn('location.hash',json.dumps(sinks[2]['argument_reads']))

    def test_conflicting_map_variants_are_not_guessed(self):
        code='document.body.innerHTML=location.hash;'
        a={'version':3,'sources':['a.js'],'sourcesContent':[code],'mappings':'AAAA'}
        b={**a,'sources':['b.js']}
        self.import_rows([('/app.js',code+'\n//# sourceMappingURL=/map','text/javascript'),('/map',json.dumps(a),'application/json'),('/map',json.dumps(b),'application/json')]);self.analyze()
        captured=[x for x in self.search(kind='sink')['items'] if 'original_location' in x];self.assertFalse(captured)
        self.assertTrue(any('Ambiguous' in x for x in self.summary['limitations']))

    def test_beyond_legacy_two_megabyte_text_view_is_analyzed(self):
        code=' '* (2*1024*1024+100)+'fetch("/deep/read");'
        self.import_rows([('/large.js',code,'text/javascript')]);self.analyze();api=self.search(kind='endpoint')['items'][0];self.assertEqual(api['value'],'/deep/read')
        page=self.e.call('bundle_read',{'analysis_id':self.id,'source_id':api['source_id'],'offset':api['offset'],'limit':100});self.assertTrue(page['text'].startswith('fetch('))

    def test_browserify_minified_require_argument(self):
        code='({1:[function(a,b,c){a(2);fetch("/x")},{"dep":2}]})'
        self.import_rows([('/app.js',code,'text/javascript')]);self.analyze();dep=self.search(kind='dependency')['items'][0];self.assertEqual(dep['value'],'2');self.assertEqual(dep['module_name'],'1')

    def test_missing_parser_is_reported(self):
        self.import_rows([('/app.js','fetch("/api/read");','text/javascript')])
        with patch('burp_runtime.bundles.shutil.which',return_value=None):self.analyze()
        self.assertFalse(self.summary['offline_index_complete_within_limits']);self.assertEqual(self.search(kind='asset')['items'][0]['analysis_status'],'dependency_missing')

if __name__=='__main__':unittest.main()
