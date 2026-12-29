"""Offline catalog, migration and provider contract tests. Never execute PoCs."""
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from burp_runtime import PROXY_URL,knowledge
from burp_runtime.engine import Engine
from burp_runtime.knowledge_db import Catalog,reference_url
from burp_runtime.knowledge_providers import fetch,index_refs,record_entry,provider_url,sync,MAX_BYTES,infer_family,NoRedirect
from burp_runtime.policy import PolicyError
from burp_runtime.store import initialize


def case(ident='case:fixture',**changes):
    data={'id':ident,'kind':'case_reference','title':'Fixture alpha boundary','family':'xxe','signals':['fixturealpha'],
        'prerequisites':['Known harmless canary and reachable XML consumer.'],
        'proof':['Compare authorized response content with a negative control.'],
        'refutations':['An ordinary error or reflection is insufficient.'],
        'sources':['https://advisory.invalid/fixture'],'license':'Project-authored synthetic fixture',
        'affected':[{'vendor':'Fixture_vendor','product':'Parser_100%','versions':[{'version':'1.0','status':'affected'}]}],
        'poc_references':[{'url':'https://github.com/fixture/demo','provider':'fixture-index','review_status':'unreviewed'}]}
    data.update(changes);return data


def record(ident='CVE-2025-99999',state='PUBLISHED'):
    return {'cveMetadata':{'cveId':ident,'state':state,'dateUpdated':'2025-01-01T00:00:00Z'},
        'containers':{'cna':{'title':'Synthetic XML processing issue','descriptions':[{'lang':'en','value':'Fixture only.'}],
        'affected':[{'vendor':'Fixture','product':'Parser','defaultStatus':'unaffected','versions':[{'version':'1','lessThan':'2','status':'affected','versionType':'semver'}]}],
        'problemTypes':[{'descriptions':[{'cweId':'CWE-611','description':'XML external entity'}]}],
        'references':[{'url':'https://advisory.invalid/a'},{'url':'https://github.com/fixture/demo','tags':['exploit']} ]}}}


class FakeResponse(io.BytesIO):
    def __init__(self,body,**headers):super().__init__(body);self.headers=headers


class CatalogCase(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)/'project'
        initialize(self.root,{'proxy':PROXY_URL,'scope':['https://fixture.invalid'],'read_rules':[]})
        self.e=Engine(self.root);self.store=self.e.store;self.c=Catalog(self.store)
    def tearDown(self):self.e.close();self.temp.cleanup()
    def metadata_search(self,*args,**kwargs):return self.c.search(*args,include_unanalyzed=True,**kwargs)

    def test_bootstrap_is_sqlite_and_offline_idempotent(self):
        with patch('burp_runtime.knowledge_providers.build_opener',side_effect=AssertionError('network')):
            before=self.c.status();Catalog(self.store);after=knowledge.status(self.store)
            self.assertEqual(before,after)
            self.assertEqual(after['entry_kinds'],{'case_reference':2,'cve_reference':108})
            self.assertEqual(after['analyzed_cases'],110)
            result=self.e.call('knowledge_search',{'query':'CVE-2025-29927','kind':'cve_reference'})
            self.assertEqual(result['items'][0]['id'],'CVE-2025-29927')
            self.assertNotIn('references',result['items'][0])
            self.assertFalse(result['items'][0]['verified_exploit'])
        self.assertEqual(self.store.config['proxy'],PROXY_URL)

    def test_search_pagination_product_and_literal_fts(self):
        self.c.upsert(case())
        self.c.upsert(case('case:fixture-b'))
        result=self.metadata_search(query='fixturealpha',product='Parser_100%',limit=1)
        self.assertEqual(result['total_matches'],2);self.assertEqual(result['next_offset'],1)
        second=self.metadata_search(query='fixturealpha',product='Parser_100%',limit=1,offset=1)
        self.assertNotEqual(result['items'][0]['id'],second['items'][0]['id']);self.assertIsNone(second['next_offset'])
        self.assertEqual(self.metadata_search(query='fixturealpha" ) NOT / *',kind='case_reference',product='Parser_100%')['total_matches'],2)
        with self.assertRaises(PolicyError):self.metadata_search(offset=-1)
        with self.assertRaises(PolicyError):self.metadata_search(limit=True)

    def test_literal_fallback_and_product_wildcards(self):
        self.c.upsert(case());self.c.fts=False
        self.assertEqual(self.metadata_search('fixturealpha',product='Parser_100%')['total_matches'],1)
        self.assertEqual(self.metadata_search('fixturealpha',product='Parser_100X')['total_matches'],0)
        self.assertEqual(self.metadata_search('fixturealpha',product="' OR 1=1 --")['total_matches'],0)

    def test_references_paged_deduplicated_and_reviews_survive_refresh(self):
        data=case(poc_references=[{'url':'https://github.com/fixture/'+str(i)} for i in range(5)])
        data['poc_references']+=[{'url':'https://github.com/fixture/0#fragment'}]
        self.c.upsert(data);first=self.c.read(data['id'],limit=2)
        self.assertEqual(first['reference_total'],6);self.assertEqual(first['reference_next_offset'],2)
        ref=next(r for r in first['references'] if r['relation']=='poc_candidate')
        self.e.call('knowledge_reference_review',{'reference_id':ref['id'],'status':'rejected','note':'Synthetic unrelated repository.'})
        self.c.upsert(data)
        all_refs=self.c.read(data['id'],include_rejected=True,limit=100)
        saved=next(r for r in all_refs['references'] if r['id']==ref['id'])
        self.assertEqual(saved['review_status'],'rejected');self.assertEqual(saved['review_note'],'Synthetic unrelated repository.')
        self.assertEqual(self.c.read(data['id'],limit=100)['reference_total'],5)

    def test_failed_import_rolls_back_entry_products_and_fts(self):
        before=self.c.status()['entries'];data=case(poc_references=[{'url':'file:///tmp/invalid'}])
        with self.assertRaises(PolicyError):self.c.upsert(data)
        self.assertEqual(self.c.status()['entries'],before)
        self.assertEqual(self.metadata_search('fixturealpha')['total_matches'],0)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM knowledge_products WHERE entry_id=?',(data['id'],)).fetchone()[0],0)

    def test_legacy_project_objects_migrate_once_and_preserve_local_edits(self):
        data=case();data.pop('kind');self.store.put('knowledge',data['id'],data)
        catalog=Catalog(self.store);self.assertEqual(catalog.read(data['id'])['title'],data['title'])
        data['title']='Locally revised title';catalog.upsert(data)
        Catalog(self.store);self.assertEqual(catalog.read(data['id'])['title'],'Locally revised title')

    def test_refresh_keeps_editorial_conditions_and_handles_rejected_records(self):
        ident='CVE-2025-99999';data=case(ident,kind='cve_reference',review_status='metadata_reviewed',editorial_reviewed=True)
        self.c.upsert(data)
        origin={'source_url':provider_url('cve',ident),'body_sha256':'a'*64,'retrieved_at':'2025-01-01'}
        update=record_entry(record(ident),origin);self.c.upsert(update,preserve_editorial=True)
        self.c.upsert(update,preserve_editorial=True)
        self.assertEqual(self.c.read(ident)['prerequisites'],data['prerequisites'])
        rejected=record_entry(record(ident,'REJECTED'),origin);self.c.upsert(rejected,preserve_editorial=True)
        self.assertEqual(self.metadata_search(ident)['total_matches'],0)
        self.assertEqual(self.metadata_search(ident,include_rejected=True)['total_matches'],1)

    def test_import_never_promotes_verified_exploit_and_rejects_bad_provenance(self):
        data=case(verified_exploit=True)
        self.assertFalse(self.e.call('knowledge_import',{'entry':data})['verified_exploit'])
        with self.assertRaises(PolicyError):knowledge.add(self.store,case(sources=[]))
        with self.assertRaises(PolicyError):knowledge.add(self.store,case(family='unknown'))
        with self.assertRaises(PolicyError):reference_url('https://user:password@example.invalid/x')
        with self.assertRaises(PolicyError):reference_url('javascript:alert(1)')

    def test_fixed_provider_urls_and_record_identity(self):
        with self.assertRaises(PolicyError):provider_url('cve','../../record')
        with self.assertRaises(PolicyError):provider_url('arbitrary','CVE-2025-99999')
        with patch('burp_runtime.knowledge_providers.build_opener') as build:
            build.return_value.open.return_value=FakeResponse(json.dumps(record('CVE-2025-88888')).encode())
            with self.assertRaises(PolicyError):fetch(self.store,'cve','CVE-2025-99999')

    def test_conditional_fetch_and_offline_cache(self):
        ident='CVE-2025-99999';body=json.dumps(record(ident)).encode()
        with patch('burp_runtime.knowledge_providers.build_opener') as build:
            client=build.return_value;client.open.return_value=FakeResponse(body,ETag='fixture-etag')
            _,origin=fetch(self.store,'cve',ident)
            req=client.open.call_args.args[0]
            self.assertEqual(req.full_url,provider_url('cve',ident))
            self.assertNotIn('Cookie',req.headers);self.assertNotIn('Authorization',req.headers)
            self.assertIn('body_sha256',origin)
            client.open.side_effect=HTTPError(req.full_url,304,'Not modified',{},None)
            _,again=fetch(self.store,'cve',ident)
            self.assertEqual(again['cache'],'not_modified')
            self.assertEqual(client.open.call_args.args[0].get_header('If-none-match'),'fixture-etag')
        with patch('burp_runtime.knowledge_providers.build_opener',side_effect=AssertionError('network')):
            self.assertEqual(fetch(self.store,'cve',ident,offline=True)[1]['cache'],'offline')
            with self.assertRaises(PolicyError):fetch(self.store,'cve','CVE-2025-88888',offline=True)

    def test_missing_index_oversize_and_bad_json(self):
        with patch('burp_runtime.knowledge_providers.build_opener') as build:
            client=build.return_value;client.open.side_effect=HTTPError('https://example.invalid',404,'Not found',{},None)
            self.assertEqual(fetch(self.store,'poc_index','CVE-2025-99999')[0],[])
            client.open.side_effect=None
            for body in [b'x'*(MAX_BYTES+1),b'not-json']:
                client.open.return_value=FakeResponse(body)
                with self.assertRaises(PolicyError):fetch(self.store,'cve','CVE-2025-99999')
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM knowledge_fetches').fetchone()[0],0)

    def test_index_candidates_are_not_verified_and_are_bounded(self):
        origin={'source_url':provider_url('poc_index','CVE-2025-99999'),'body_sha256':'b'*64,'retrieved_at':'2025-01-01'}
        rows=[{'html_url':'https://github.com/fixture/not-vulnerable','description':'Negative test, not an exploit','stargazers_count':999},
              {'html_url':'https://github.com/fixture/other'},
              {'html_url':'file:///tmp/invalid'}, {'html_url':'https://user:secret@github.com/fixture/x'}]
        refs,total=index_refs(rows,origin,1)
        self.assertEqual(total,2);self.assertEqual(len(refs),1);self.assertEqual(refs[0]['review_status'],'unreviewed')
        self.assertNotIn('description',refs[0]);self.assertNotIn('verified_exploit',refs[0])

    def test_sync_partial_run_is_audited_and_does_not_erase_old_references(self):
        ident='CVE-2025-99999';origin={'source_url':provider_url('cve',ident),'body_sha256':'c'*64,'retrieved_at':'2025-01-01','cache':'offline'}
        self.c.upsert(case(ident,kind='cve_reference'))
        def fake(store,provider,cve_id,offline=False):
            if provider=='poc_index':raise PolicyError('Fixture provider unavailable')
            return record(cve_id),origin
        with patch('burp_runtime.knowledge_providers.fetch',side_effect=fake):
            result=sync(self.store,[ident],offline=True,include_poc=True)
        self.assertEqual(result['status'],'partial');self.assertIn('poc_error',result['items'][0]);self.assertFalse(result['pocs_executed'])
        self.assertGreaterEqual(self.c.read(ident)['reference_total'],2)
        self.assertEqual(self.store.db.execute('SELECT status FROM knowledge_sync_runs').fetchone()[0],'partial')

    def test_sync_honors_budget_and_incomplete_rows_are_recorded(self):
        with patch('burp_runtime.knowledge_providers.time.monotonic',side_effect=[0,121]):
            result=sync(self.store,['CVE-2025-99999'],offline=True)
        self.assertEqual(result['items'][0]['status'],'not_attempted');self.assertEqual(result['status'],'partial')

    def test_exact_cwe_mapping_and_unknown_classification(self):
        self.assertEqual(infer_family({'problemTypes':[{'cweId':'CWE-285'}]}),'auth')
        self.assertEqual(infer_family({'problemTypes':[{'cweId':'CWE-2000'}]}),'unclassified')
        self.assertEqual(infer_family({}),'unclassified')

    def test_provider_redirect_is_blocked(self):
        with self.assertRaises(PolicyError):
            NoRedirect().redirect_request(None,None,302,'redirect',{},'https://untrusted.invalid/poc.py')

    def test_invalid_legacy_entry_does_not_block_catalog_and_is_reported(self):
        self.store.put('knowledge','bad',{'id':'CVE-BAD'})
        catalog=Catalog(self.store)
        self.assertEqual(catalog.status()['legacy_migration_errors'][0]['id'],'CVE-BAD')
        self.assertTrue(catalog.search('jQuery')['items'])

    def test_bootstrap_corrections_and_no_code_or_private_evidence_in_snapshot(self):
        for retired in ['CVE-2024-10914','CVE-2019-0227']:
            self.assertEqual(self.metadata_search(retired)['total_matches'],0)
        snapshot=(Path(__file__).resolve().parents[1]/'knowledge/bootstrap.sql').read_text()
        for forbidden in ['upstream_description','body_json','/Users/','INSERT INTO traffic','INSERT INTO objects','CREATE TRIGGER']:
            self.assertNotIn(forbidden,snapshot)
