"""Source-grounded knowledge and automatic local retrieval integration checks."""
import base64
import json
import re
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from burp_runtime import knowledge_content as content
from burp_runtime.engine import Engine
from burp_runtime.knowledge_db import Catalog
from burp_runtime.policy import PolicyError
from burp_runtime.store import initialize,digest,dump,now
from burp_runtime import evidence


class ContentCase(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        initialize(self.root/'project',{'scope':['https://fixture.invalid'],'read_rules':[]})
        self.e=Engine(self.root/'project');self.s=self.e.store;self.c=Catalog(self.s)
    def tearDown(self):self.e.close();self.tmp.cleanup()

    def fixture(self,ident='case:content-fixture'):
        entry={'id':ident,'kind':'case_reference','family':'xxe','title':'Specific synthetic parser case',
               'prerequisites':['A reachable synthetic parser.'],'proof':['A baseline and discriminating control.'],
               'refutations':['An absent parser refutes applicability.'],'sources':['https://github.com/fixture/parser'],
               'poc_references':[{'url':'https://github.com/fixture/parser'}],'license':'Synthetic project-authored fixture'}
        self.c.upsert(entry);ref=self.s.db.execute('SELECT id FROM knowledge_references WHERE entry_id=?',(ident,)).fetchone()[0]
        body='// Synthetic source, not executable test instructions\nFixtureParser.parseXML(input);\nreturn result;\n'
        docid='kd-'+digest(ident.encode())[:24]
        self.s.db.execute('INSERT INTO knowledge_documents VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(docid,ident,ref,'fixture/parser','a'*40,'src/parser.js','https://raw.githubusercontent.com/fixture/parser/'+'a'*40+'/src/parser.js',digest(body.encode()),body,3,len(body),now()))
        analysis={'entry_id':ident,'mechanism':'Synthetic parser consumes an externally supplied document.','prerequisites':['Untrusted input reaches the synthetic parser.'],'proof':['Distinguish resolved content from reflection.'],'refutations':['Input does not reach the parser or resolution is disabled.'],
                  'match_rules':[{'all':[['FixtureParser'],['parseXML']]}],
                  'source_evidence':[{'document_id':docid,'start_line':1,'end_line':3,'supports':['mechanism','prerequisites','refutations'],'basis':'inferred_condition'}],
                  'limitations':['Synthetic static evidence only.']}
        return entry,ref,docid,analysis

    def ingest(self,body,typ='text/html',request_headers=''):
        raw=('HTTP/1.1 200 OK\r\nContent-Type: '+typ+'\r\n\r\n'+body).encode()
        req=('GET /app.js HTTP/1.1\r\nHost: fixture.invalid\r\n'+request_headers+'\r\n').encode()
        xml='<items><item><url>https://fixture.invalid/app.js</url><request base64="true">'+base64.b64encode(req).decode()+'</request><response base64="true">'+base64.b64encode(raw).decode()+'</response></item></items>'
        path=self.root/'traffic.xml';path.write_text(xml);evidence.ingest(self.s,path)
        return self.s.db.execute('SELECT id FROM traffic').fetchone()[0]

    def test_search_indexes_mechanisms_and_literal_technical_indicators(self):
        result=self.c.search('document.currentScript')
        self.assertTrue(any(item['id']=='CVE-2024-43788' for item in result['items']))
        result=self.c.search('x-middleware-subrequest')
        self.assertTrue(any(item['id']=='CVE-2025-29927' for item in result['items']))

    def test_existing_analysis_index_is_rebuilt_without_upstream_boilerplate(self):
        entry,ref,doc,analysis=self.fixture();content.analysis_record(self.s,analysis)
        self.s.db.execute('UPDATE knowledge_entries SET search_text=? WHERE id=?',('obsolete index',entry['id']))
        self.s.db.execute("DELETE FROM knowledge_meta WHERE key='analysis_index_revision'")
        Catalog(self.s)
        self.assertTrue(self.c.search('FixtureParser')['items'])
        entry['remediation']='Upgrade it.'
        with self.assertRaises(PolicyError):self.c.upsert(entry)

    def test_default_search_hides_metadata_only_cases_and_has_no_remediation(self):
        entry,ref,doc,analysis=self.fixture()
        self.assertFalse(self.c.search('content-fixture')['items'])
        self.assertTrue(self.c.search('content-fixture',include_unanalyzed=True)['items'])
        content.analysis_record(self.s,analysis)
        result=self.c.search('content-fixture');self.assertEqual(result['total_matches'],1)
        self.assertEqual(result['items'][0]['mechanism'],analysis['mechanism'])
        read=self.c.read(entry['id'])
        for forbidden in ['stars','repository_updated_at','upstream_description','remediation','mitigation','recommendations']:
            self.assertNotIn(forbidden,json.dumps(read))

    def test_analysis_requires_valid_source_locations_and_excludes_extra_fields(self):
        entry,ref,doc,analysis=self.fixture()
        for bad in [dict(analysis,remediation='Upgrade it.'),dict(analysis,source_evidence=[]),dict(analysis,mechanism='vulnerable')]:
            with self.assertRaises(PolicyError):content.analysis_record(self.s,bad)
        bad=json.loads(json.dumps(analysis));bad['source_evidence'][0]['end_line']=99
        with self.assertRaises(PolicyError):content.analysis_record(self.s,bad)
        self.s.db.execute('UPDATE knowledge_documents SET body_text=? WHERE id=?',('tampered',doc))
        with self.assertRaisesRegex(PolicyError,'digest mismatch'):content.analysis_record(self.s,analysis)
        self.assertIsNone(content.case_analysis(self.s,entry['id']))

    def test_source_fetch_is_pinned_bounded_and_never_executes_content(self):
        entry,ref,doc,analysis=self.fixture();sentinel=self.root/'executed'
        body=('from pathlib import Path\nPath('+repr(str(sentinel))+').write_text("bad")\n').encode()
        with patch.object(content,'_get',return_value=body) as get:
            result=self.e.call('knowledge_source_fetch',{'reference_id':ref,'paths':['poc.py'],'commit_sha':'b'*40})
        self.assertFalse(sentinel.exists());self.assertFalse(result['code_executed'])
        self.assertEqual(get.call_args.args[0],'https://raw.githubusercontent.com/fixture/parser/'+'b'*40+'/poc.py')
        document=result['documents'][0]
        read=content.source_read(self.s,document['id'],start_line=2,limit=1)
        self.assertEqual(read['lines'][0]['line'],2)
        with patch.object(content,'_get',side_effect=AssertionError('network')):
            cached=content.source_fetch(self.s,ref,['poc.py'],commit_sha='b'*40,offline=True)
        self.assertEqual(cached['cache'],'offline')

    def test_source_rejects_arbitrary_paths_refs_and_changed_pinned_body(self):
        entry,ref,doc,analysis=self.fixture()
        with patch.object(content,'_get',side_effect=AssertionError('must not fetch')):
            for paths in [['../escape.py'],['https://elsewhere.invalid/x.py'],['bin.exe'],[None]]:
                with self.assertRaises(PolicyError):content.source_fetch(self.s,ref,paths,commit_sha='a'*40)
            with self.assertRaises(PolicyError):content.source_fetch(self.s,'unknown',['x.py'])
            with self.assertRaises(PolicyError):content.source_fetch(self.s,ref,['x.py'],commit_sha='main')
        original=self.s.db.execute('SELECT body_sha256 FROM knowledge_documents WHERE id=?',(doc,)).fetchone()[0]
        with patch.object(content,'_get',return_value=b'different body'):
            result=content.source_fetch(self.s,ref,['src/parser.js'],commit_sha='a'*40)
        self.assertEqual(result['status'],'partial');self.assertIn('hash changed',result['errors'][0]['error'])
        self.assertEqual(self.s.db.execute('SELECT body_sha256 FROM knowledge_documents WHERE id=?',(doc,)).fetchone()[0],original)

    def test_bundled_documents_are_provenance_only_until_fetched(self):
        doc=self.s.db.execute('SELECT id FROM knowledge_documents LIMIT 1').fetchone()[0]
        result=content.source_read(self.s,doc)
        self.assertFalse(result['content_available']);self.assertRegex(result['document']['commit_sha'],'^[0-9a-f]{40}$')
        self.assertRegex(result['document']['body_sha256'],'^[0-9a-f]{64}$')

    def test_bootstrap_has_all_x_cases_and_pinned_discovery_provenance(self):
        cases={}
        for ref in self.s.db.execute('SELECT entry_id,provenance FROM knowledge_references'):
            origins=[p['source_url'] for p in json.loads(ref['provenance']) if p.get('provider')=='x_public_discovery']
            if origins:cases.setdefault(ref['entry_id'],set()).update(origins)
        self.assertEqual(len(cases),100)
        self.assertEqual(self.s.db.execute('SELECT count(*) FROM knowledge_documents WHERE body_text IS NOT NULL').fetchone()[0],0)
        revisions=set()
        for ident,origins in cases.items():
            for url in origins:self.assertRegex(url,r'^https://x\.com/[^/]+/status/\d+$')
            analysis=content.case_analysis(self.s,ident)
            self.assertTrue(analysis['active']);self.assertFalse(analysis['verified_exploit'])
            stored=self.s.db.execute('SELECT data,content_sha256 FROM knowledge_case_analysis WHERE entry_id=?',(ident,)).fetchone()
            self.assertEqual(digest(stored['data'].encode()),stored['content_sha256'])
            documents={r['id']:r for r in self.s.db.execute('SELECT * FROM knowledge_documents WHERE entry_id=?',(ident,))}
            case_revisions={(r['repository'].lower(),r['commit_sha']) for r in documents.values()}
            self.assertEqual(len(case_revisions),1);revisions.update(case_revisions)
            for anchor in analysis['source_evidence']:
                doc=documents[anchor['document_id']]
                self.assertEqual(anchor['body_sha256'],doc['body_sha256'])
                self.assertRegex(doc['commit_sha'],r'^[0-9a-f]{40}$')
                self.assertRegex(anchor['span_sha256'],r'^[0-9a-f]{64}$')
                self.assertLessEqual(1,anchor['start_line'])
                self.assertLessEqual(anchor['start_line'],anchor['end_line'])
                self.assertLessEqual(anchor['end_line'],doc['line_count'])
        self.assertEqual(len(revisions),100)

    def test_readme_lists_every_bundled_case_and_its_discovery_links(self):
        root=Path(__file__).resolve().parents[1];readme=(root/'README.md').read_text()
        listed=re.findall(r'^\| `(CVE-\d{4}-\d+|case:[\w.:-]+)` \|',readme,re.M)
        ids={r[0] for r in self.s.db.execute('SELECT entry_id FROM knowledge_case_analysis')}
        self.assertEqual(len(listed),110);self.assertEqual(set(listed),ids)
        for ref in self.s.db.execute('SELECT entry_id,provenance FROM knowledge_references'):
            origins=[p['source_url'] for p in json.loads(ref['provenance']) if p.get('provider')=='x_public_discovery']
            if origins:
                line=next(line for line in readme.splitlines() if line.startswith('| `'+ref['entry_id']+'` |'))
                for url in origins:self.assertIn('[X]('+url+')',line)
        self.assertIn('[knowledge/bootstrap.sql](knowledge/bootstrap.sql)',readme)
        self.assertFalse((root/'knowledge/collections').exists())

    def test_new_cases_reach_traffic_and_javascript_tools_without_network(self):
        ident='CVE-2026-114509'
        eid=self.ingest('const guard="Laravel TokenGuard"; const credential="api_token"; fetch("/api/status");',typ='text/javascript')
        with patch.object(socket,'create_connection',side_effect=AssertionError('network')):
            traffic=self.e.call('evidence_read',{'evidence_id':eid})
            bundle=self.e.call('bundle_analyze',{})
            page=self.e.call('bundle_search',{'analysis_id':bundle['id'],'kind':'asset'})
            read=self.e.call('bundle_read',{'analysis_id':bundle['id'],'source_id':page['items'][0]['source_id']})
        for hints in [traffic['knowledge'],bundle['knowledge'],page['knowledge'],read['knowledge']]:
            item=next(x for x in hints['items'] if x['entry_id']==ident)
            self.assertEqual(item['match_status'],'reference_lead');self.assertFalse(item['verified_exploit'])
            self.assertTrue(item['prerequisites']);self.assertTrue(item['refutations'])
        self.assertEqual(self.s.db.execute('SELECT count(*) FROM attempts').fetchone()[0],0)
        for text in ['Laravel application status', 'api_token credential form', 'Laravel Keras from_config']:
            hints=content.match_text(self.s,text,'negative-control')
            self.assertNotIn(ident,[x['entry_id'] for x in hints['items']])

    def test_x_snapshot_reimport_preserves_private_edit_and_rejected_source(self):
        ident='CVE-2026-114509'
        self.s.db.execute('UPDATE knowledge_entries SET title=? WHERE id=?',('Private assessment title',ident))
        ref=self.s.db.execute("SELECT id FROM knowledge_references WHERE entry_id=? AND relation='poc_reference'",(ident,)).fetchone()[0]
        self.c.review_reference(ref,'rejected','Private review found a missing condition.')
        self.s.db.execute("UPDATE knowledge_meta SET value='previous-content-revision' WHERE key='bootstrap_revision'")
        Catalog(self.s)
        self.assertEqual(self.s.db.execute('SELECT title FROM knowledge_entries WHERE id=?',(ident,)).fetchone()[0],'Private assessment title')
        self.assertFalse(content.case_analysis(self.s,ident)['active'])
        self.assertEqual(self.s.db.execute('SELECT review_status FROM knowledge_references WHERE id=?',(ref,)).fetchone()[0],'rejected')

    def test_snapshot_adds_analysis_to_existing_metadata_and_refreshes_fts(self):
        ident='CVE-2026-114509'
        self.s.db.execute('DELETE FROM knowledge_case_analysis WHERE entry_id=?',(ident,))
        self.c.upsert({'id':ident,'title':'Private metadata title','family':'auth','kind':'cve_reference',
                      'prerequisites':['Metadata needs source review.'],'proof':['No local proof established.'],
                      'refutations':['Unverified metadata only.'],'sources':['https://cveawg.mitre.org/api/cve/'+ident],
                      'license':'Project-authored test metadata'})
        self.s.db.execute("UPDATE knowledge_meta SET value='previous-revision' WHERE key='bootstrap_revision'")
        self.s.db.execute("UPDATE knowledge_meta SET value='1' WHERE key='analysis_index_revision'")
        catalog=Catalog(self.s)
        self.assertTrue(content.case_analysis(self.s,ident)['active'])
        self.assertIn(ident,[x['id'] for x in catalog.search('api_token')['items']])
        self.assertEqual(self.s.db.execute('SELECT title FROM knowledge_entries WHERE id=?',(ident,)).fetchone()[0],'Private metadata title')

    def test_traffic_tools_automatically_attach_grounded_cases_without_network(self):
        eid=self.ingest('Next.js protected route /admin',request_headers='X-Middleware-Subrequest: recorded-value\r\n')
        with patch.object(socket,'create_connection',side_effect=AssertionError('network')):
            page=self.e.call('evidence_search',{})
            read=self.e.call('evidence_read',{'evidence_id':eid})
            candidates=self.e.call('candidate_list',{})
        for hints in [page['items'][0]['knowledge'],read['knowledge'],candidates['items'][0]['knowledge']]:
            item=next(x for x in hints['items'] if x['entry_id']=='CVE-2025-29927')
            self.assertEqual(item['evidence_ids'],[eid]);self.assertIn('source_evidence',item)
            self.assertEqual(item['match_status'],'reference_lead');self.assertFalse(item['verified_exploit'])
        self.assertEqual(self.s.db.execute('SELECT count(*) FROM attempts').fetchone()[0],0)

    def test_generic_words_and_unanalyzed_metadata_do_not_match(self):
        self.fixture()
        hints=content.match_text(self.s,'user account file XML library Next query data','synthetic')
        self.assertEqual(hints['total_matches'],0)
        hints=content.match_text(self.s,'FixtureParser.parseXML(input)','synthetic')
        self.assertEqual(hints['total_matches'],0)

    def test_bundle_analysis_and_reads_attach_cases_beyond_legacy_body_limit(self):
        self.ingest(' '* (2*1024*1024+100)+'var webpack=1; var base=document.currentScript.src;',typ='text/javascript')
        with patch.object(socket,'create_connection',side_effect=AssertionError('network')):
            summary=self.e.call('bundle_analyze',{})
            self.assertTrue(any(x['entry_id']=='CVE-2024-43788' for x in summary['knowledge']['items']))
            page=self.e.call('bundle_search',{'analysis_id':summary['id'],'kind':'asset'})
            sid=page['items'][0]['source_id']
            read=self.e.call('bundle_read',{'analysis_id':summary['id'],'source_id':sid,'offset':2*1024*1024+100})
        self.assertTrue(any(x['entry_id']=='CVE-2024-43788' for x in page['knowledge']['items']))
        self.assertTrue(any(x['entry_id']=='CVE-2024-43788' for x in read['knowledge']['items']))

    def test_existing_bundle_search_picks_up_new_analysis_and_rejection_invalidates_it(self):
        entry,ref,doc,analysis=self.fixture();self.ingest('FixtureParser.parseXML(input);',typ='text/javascript')
        summary=self.e.call('bundle_analyze',{});self.assertFalse(summary['knowledge']['items'])
        content.analysis_record(self.s,analysis)
        page=self.e.call('bundle_search',{'analysis_id':summary['id'],'kind':'asset'})
        self.assertEqual(page['knowledge']['items'][0]['entry_id'],entry['id'])
        self.c.review_reference(ref,'rejected','This source is not sufficient for the case.')
        self.assertFalse(self.e.call('bundle_search',{'analysis_id':summary['id'],'kind':'asset'})['knowledge']['items'])
        self.assertFalse(self.c.search('content-fixture')['items'])

    def test_retirement_preserves_edited_cases_and_reviewed_links(self):
        entry,ref,doc,analysis=self.fixture();data=self.s.db.execute('SELECT data FROM knowledge_entries WHERE id=?',(entry['id'],)).fetchone()[0]
        self.s.db.execute("UPDATE knowledge_meta SET value='older-revision' WHERE key='bootstrap_revision'")
        with patch('burp_runtime.knowledge_migrations.LEGACY_HASHES',{entry['id']:digest(data.encode())}):Catalog(self.s)
        self.assertIsNone(self.s.db.execute('SELECT id FROM knowledge_entries WHERE id=?',(entry['id'],)).fetchone())
        entry,ref,doc,analysis=self.fixture('case:preserved');data=self.s.db.execute('SELECT data FROM knowledge_entries WHERE id=?',(entry['id'],)).fetchone()[0]
        self.c.review_reference(ref,'metadata_reviewed','Keep this privately reviewed source.')
        self.s.db.execute("UPDATE knowledge_meta SET value='older-revision' WHERE key='bootstrap_revision'")
        with patch('burp_runtime.knowledge_migrations.LEGACY_HASHES',{entry['id']:digest(data.encode())}):Catalog(self.s)
        self.assertIsNotNone(self.s.db.execute('SELECT id FROM knowledge_entries WHERE id=?',(entry['id'],)).fetchone())

    def test_analyzed_read_excludes_unrelated_bulk_references(self):
        entry,ref,doc,analysis=self.fixture();content.analysis_record(self.s,analysis)
        entry['poc_references']=[{'url':'https://github.com/unrelated/repo'+str(n)} for n in range(25)]
        self.c.upsert(entry)
        self.assertEqual(self.c.read(entry['id'])['reference_total'],1)
        self.assertGreater(self.c.read(entry['id'],include_rejected=True)['reference_total'],20)

    def test_retirement_keeps_private_edited_entry(self):
        entry,ref,doc,analysis=self.fixture();data=self.s.db.execute('SELECT data FROM knowledge_entries WHERE id=?',(entry['id'],)).fetchone()[0]
        entry['title']='Privately edited parser case';self.c.upsert(entry)
        self.s.db.execute("UPDATE knowledge_meta SET value='older-revision' WHERE key='bootstrap_revision'")
        with patch('burp_runtime.knowledge_migrations.LEGACY_HASHES',{entry['id']:digest(data.encode())}):Catalog(self.s)
        self.assertEqual(self.c.read(entry['id'])['title'],'Privately edited parser case')

    def test_failed_snapshot_rolls_back_retirement(self):
        entry,ref,doc,analysis=self.fixture();data=self.s.db.execute('SELECT data FROM knowledge_entries WHERE id=?',(entry['id'],)).fetchone()[0]
        bad=self.root/'bad';(bad/'knowledge').mkdir(parents=True);(bad/'knowledge'/'bootstrap.sql').write_text('INSERT INTO absent_table VALUES(1);')
        self.s.db.execute("UPDATE knowledge_meta SET value='older-revision' WHERE key='bootstrap_revision'")
        with patch('burp_runtime.knowledge_db.ROOT',bad),patch('burp_runtime.knowledge_migrations.LEGACY_HASHES',{entry['id']:digest(data.encode())}):
            with self.assertRaises(Exception):Catalog(self.s)
        self.assertIsNotNone(self.s.db.execute('SELECT id FROM knowledge_entries WHERE id=?',(entry['id'],)).fetchone())
        self.assertIsNotNone(self.s.db.execute('SELECT id FROM knowledge_references WHERE id=?',(ref,)).fetchone())
