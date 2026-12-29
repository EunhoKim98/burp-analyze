"""Normalized project-local SQLite knowledge catalog, provenance and FTS search."""
from __future__ import annotations
import json
import re
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit,urlunsplit
from .policy import PolicyError
from .store import digest,dump,now
from .knowledge_content import CONTENT_SCHEMA

ROOT=Path(__file__).resolve().parents[1]
BOOTSTRAP_REVISION='2026-12-29-x-public-100'
REVIEW_STATES={'unreviewed','metadata_reviewed','content_reviewed','rejected'}
SCHEMA='''
CREATE TABLE IF NOT EXISTS knowledge_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS knowledge_entries(
 id TEXT PRIMARY KEY,family TEXT NOT NULL,kind TEXT NOT NULL,title TEXT NOT NULL,
 publication_state TEXT NOT NULL,review_status TEXT NOT NULL,data TEXT NOT NULL,
 search_text TEXT NOT NULL,updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS knowledge_family ON knowledge_entries(family,kind,review_status);
CREATE TABLE IF NOT EXISTS knowledge_products(
 entry_id TEXT NOT NULL REFERENCES knowledge_entries(id),vendor TEXT NOT NULL,product TEXT NOT NULL,
 versions TEXT NOT NULL,PRIMARY KEY(entry_id,vendor,product));
CREATE INDEX IF NOT EXISTS knowledge_product_name ON knowledge_products(product,vendor);
CREATE TABLE IF NOT EXISTS knowledge_references(
 id TEXT PRIMARY KEY,entry_id TEXT NOT NULL REFERENCES knowledge_entries(id),url TEXT NOT NULL,
 relation TEXT NOT NULL,provider TEXT NOT NULL,review_status TEXT NOT NULL,license TEXT NOT NULL,
 provenance TEXT NOT NULL,metadata TEXT NOT NULL,review_note TEXT NOT NULL DEFAULT '',
 reviewed_at TEXT,last_seen TEXT NOT NULL,UNIQUE(entry_id,url));
CREATE INDEX IF NOT EXISTS knowledge_ref_entry ON knowledge_references(entry_id,relation,review_status);
CREATE TABLE IF NOT EXISTS knowledge_revisions(
 entry_id TEXT NOT NULL,content_sha256 TEXT NOT NULL,data TEXT NOT NULL,recorded_at TEXT NOT NULL,
 PRIMARY KEY(entry_id,content_sha256));
CREATE TABLE IF NOT EXISTS knowledge_fetches(
 provider TEXT NOT NULL,cve_id TEXT NOT NULL,source_url TEXT NOT NULL,body_sha256 TEXT NOT NULL,
 body_json TEXT NOT NULL,etag TEXT,last_modified TEXT,fetched_at TEXT NOT NULL,
 PRIMARY KEY(provider,cve_id,body_sha256));
CREATE INDEX IF NOT EXISTS knowledge_fetch_latest ON knowledge_fetches(provider,cve_id,fetched_at);
CREATE TABLE IF NOT EXISTS knowledge_sync_runs(
 id TEXT PRIMARY KEY,started_at TEXT NOT NULL,finished_at TEXT,status TEXT NOT NULL,data TEXT NOT NULL);
'''


def reference_url(value):
    if not isinstance(value,str) or len(value)>4096 or re.search(r'[\x00-\x20\x7f\\]',value):raise PolicyError('Invalid knowledge reference URL')
    try:
        p=urlsplit(value)
        if p.scheme not in {'http','https'} or not p.hostname or p.username or p.password:raise ValueError()
        authority=p.hostname.lower()+(':'+str(p.port) if p.port else '')
        return urlunsplit((p.scheme.lower(),authority,p.path or '/',p.query,''))
    except (ValueError,UnicodeError):raise PolicyError('Knowledge references require absolute HTTP(S) URLs without credentials')


def validate_entry(entry):
    required={'id','family','title','prerequisites','proof','refutations','sources','license'}
    if not isinstance(entry,dict) or not required<=entry.keys():raise PolicyError('Knowledge requires provenance, license, prerequisites, proof and refutations')
    if {'remediation','recommendation','recommendations','mitigation','solution','fix'} & entry.keys():raise PolicyError('Remediation and recommendation fields are excluded from investigation knowledge')
    if not isinstance(entry['id'],str) or not re.fullmatch(r'(?:CVE-\d{4}-\d{4,}|case:[\w.:-]{1,160}|pattern:[a-z-]{1,40})',entry['id']):raise PolicyError('Invalid knowledge ID')
    if not isinstance(entry['title'],str) or not entry['title'].strip() or len(entry['title'])>1000:raise PolicyError('Invalid knowledge title')
    for field in ['prerequisites','proof','refutations','sources']:
        if not isinstance(entry[field],list) or (field!='sources' and not entry[field]) or any(not isinstance(v,str) or not v.strip() for v in entry[field]):raise PolicyError('Knowledge conditions/sources must be nonempty strings in lists')
    if not isinstance(entry.get('family'),str) or entry.get('family') not in {'file-access','sqli','xxe','xss','idor','auth','ssrf','redirect','cors','csrf','ssti','deserialization','business','graphql','secret','cache','header','rce','unclassified'}:raise PolicyError('Unknown knowledge family')
    if not isinstance(entry.get('kind'),str) or entry.get('kind') not in {'reasoning_pattern','cve_reference','case_reference'}:raise PolicyError('Invalid knowledge kind')
    if entry['family']=='unclassified' and entry['kind']!='cve_reference':raise PolicyError('Only CVE references may have an unclassified family')
    if entry['kind']!='reasoning_pattern' and not entry['sources']:raise PolicyError('Knowledge provenance is required')
    for url in entry['sources']:reference_url(url)
    if not isinstance(entry['license'],str) or not entry['license']:raise PolicyError('Knowledge license/provenance terms are required')
    if entry.get('review_status','unreviewed') not in REVIEW_STATES:raise PolicyError('Invalid knowledge review status')
    if len(dump(entry).encode())>2*1024*1024:raise PolicyError('Knowledge entry exceeds 2 MiB')


class Catalog:
    def __init__(self,store,bootstrap=True):
        self.store=store;self.db=store.db;self.db.executescript(SCHEMA+CONTENT_SCHEMA);self.fts=False
        if 'active' not in {r[1] for r in self.db.execute('PRAGMA table_info(knowledge_case_analysis)')}:self.db.execute('ALTER TABLE knowledge_case_analysis ADD COLUMN active INTEGER NOT NULL DEFAULT 1')
        try:
            exists=self.db.execute("SELECT 1 FROM sqlite_master WHERE name='knowledge_fts'").fetchone()
            self.db.executescript('''
            CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts USING fts5(id UNINDEXED,title,search_text,content='knowledge_entries',content_rowid='rowid');
            CREATE TRIGGER IF NOT EXISTS knowledge_ai AFTER INSERT ON knowledge_entries BEGIN
              INSERT INTO knowledge_fts(rowid,id,title,search_text) VALUES(new.rowid,new.id,new.title,new.search_text); END;
            CREATE TRIGGER IF NOT EXISTS knowledge_ad AFTER DELETE ON knowledge_entries BEGIN
              INSERT INTO knowledge_fts(knowledge_fts,rowid,id,title,search_text) VALUES('delete',old.rowid,old.id,old.title,old.search_text); END;
            CREATE TRIGGER IF NOT EXISTS knowledge_au AFTER UPDATE ON knowledge_entries BEGIN
              INSERT INTO knowledge_fts(knowledge_fts,rowid,id,title,search_text) VALUES('delete',old.rowid,old.id,old.title,old.search_text);
              INSERT INTO knowledge_fts(rowid,id,title,search_text) VALUES(new.rowid,new.id,new.title,new.search_text); END;
            ''')
            if not exists:self.db.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES('rebuild')")
            self.fts=True
        except sqlite3.OperationalError:
            self.fts=False
        if bootstrap:
            marker=self.db.execute('SELECT value FROM knowledge_meta WHERE key=?',('bootstrap_revision',)).fetchone()
            if marker is None or marker[0]!=BOOTSTRAP_REVISION:
                path=ROOT/'knowledge/bootstrap.sql'
                if not path.is_file():raise PolicyError('Bundled knowledge snapshot is missing')
                # This is a version-controlled project data snapshot, never downloaded SQL.
                try:
                    from .knowledge_migrations import retirement_sql
                    self.db.create_function('knowledge_sha256',1,lambda text:digest(text.encode()),deterministic=True)
                    self.db.executescript('BEGIN IMMEDIATE;\n'+retirement_sql()+path.read_text(encoding='utf-8')+'\nCOMMIT;')
                except Exception:
                    if self.db.in_transaction:self.db.rollback()
                    raise
                self.db.execute('INSERT OR REPLACE INTO knowledge_meta VALUES(?,?)',('bootstrap_revision',BOOTSTRAP_REVISION))
            legacy=self.db.execute("SELECT max(updated) FROM objects WHERE kind='knowledge'").fetchone()[0]
            old=self.db.execute("SELECT value FROM knowledge_meta WHERE key='legacy_migrated_at'").fetchone()
            if legacy and (not old or old[0]!=legacy):
                errors=[]
                for row in store.all('knowledge'):
                    item=dict(row);item.setdefault('kind','cve_reference' if str(item.get('id','')).startswith('CVE-') else 'case_reference');item.setdefault('review_status','unreviewed')
                    try:self.upsert(item,source='legacy_project_import',preserve_editorial=False)
                    except PolicyError as exc:errors.append({'id':item.get('id'),'error':str(exc)})
                self.db.execute('INSERT OR REPLACE INTO knowledge_meta VALUES(?,?)',('legacy_migration_errors',dump(errors)))
                self.db.execute('INSERT OR REPLACE INTO knowledge_meta VALUES(?,?)',('legacy_migrated_at',legacy))

        indexed=self.db.execute("SELECT value FROM knowledge_meta WHERE key='analysis_index_revision'").fetchone()
        if not indexed or indexed[0]!=BOOTSTRAP_REVISION:
            with self.store.transaction():
                for row in self.db.execute('SELECT e.id,e.data,a.data AS analysis FROM knowledge_entries e JOIN knowledge_case_analysis a ON a.entry_id=e.id').fetchall():
                    entry=json.loads(row['data']);analysis=json.loads(row['analysis'])
                    text=dump({key:entry[key] for key in ['id','family','title','affected'] if key in entry})+' '+dump({key:analysis[key] for key in ['mechanism','prerequisites','proof','refutations','match_rules']})
                    self.db.execute('UPDATE knowledge_entries SET search_text=? WHERE id=?',(text,row['id']))
                self.db.execute("INSERT OR REPLACE INTO knowledge_meta VALUES('analysis_index_revision',?)",(BOOTSTRAP_REVISION,))

    def upsert(self,entry,source='manual',preserve_editorial=False):
        entry=dict(entry);entry.setdefault('kind','case_reference');entry.setdefault('review_status','unreviewed');entry.setdefault('publication_state','PUBLISHED');entry['verified_exploit']=False
        validate_entry(entry)
        old=self.db.execute('SELECT data FROM knowledge_entries WHERE id=?',(entry['id'],)).fetchone()
        if preserve_editorial and old:
            previous=json.loads(old[0])
            for field in ['title','family','signals','prerequisites','proof','refutations','applicability','mechanism','chain_inputs','chain_outputs','review_status']:
                if previous.get('editorial_reviewed') and field in previous:entry[field]=previous[field]
            if previous.get('editorial_reviewed'):entry['editorial_reviewed']=True
        entry.setdefault('import_source',source)
        products=entry.get('affected',[])
        if not isinstance(products,list) or len(products)>1000:raise PolicyError('Invalid affected-product list')
        search_text=' '.join([entry['id'],entry['family'],entry['title'],dump(entry.get('signals',[])),dump(entry.get('prerequisites',[])),dump(entry.get('proof',[])),dump(entry.get('refutations',[])),dump(products),str(entry.get('summary',''))])
        search_text+=' '+str(entry.get('mechanism',''))
        analysis=self.db.execute('SELECT data FROM knowledge_case_analysis WHERE entry_id=?',(entry['id'],)).fetchone()
        if analysis:
            current=json.loads(analysis[0]);search_text+=' '+dump({key:current[key] for key in ['mechanism','match_rules']})
        serialized=dump(entry);sha=digest(serialized.encode());at=now()
        with self.store.transaction():
            self.db.execute('''INSERT INTO knowledge_entries VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET family=excluded.family,kind=excluded.kind,title=excluded.title,publication_state=excluded.publication_state,review_status=excluded.review_status,data=excluded.data,search_text=excluded.search_text,updated_at=excluded.updated_at''',(entry['id'],entry['family'],entry['kind'],entry['title'],entry['publication_state'],entry['review_status'],serialized,search_text,at))
            self.db.execute('INSERT OR IGNORE INTO knowledge_revisions VALUES(?,?,?,?)',(entry['id'],sha,serialized,at))
            self.db.execute('DELETE FROM knowledge_products WHERE entry_id=?',(entry['id'],))
            for p in products:
                if not isinstance(p,dict):raise PolicyError('Affected products must be objects')
                vendor,product=str(p.get('vendor',''))[:500],str(p.get('product',''))[:500]
                self.db.execute('INSERT OR REPLACE INTO knowledge_products VALUES(?,?,?,?)',(entry['id'],vendor,product,dump(p.get('versions',[]))))
            origin=entry.get('source_provenance',{})
            refs=[{'url':url,'relation':'source','provider':source,'license':entry['license'],**origin} for url in entry['sources']]
            pocs=entry.get('poc_references',[])
            if not isinstance(pocs,list):raise PolicyError('PoC references must be a list')
            refs+=pocs
            if not isinstance(refs,list) or len(refs)>2000:raise PolicyError('Too many knowledge references')
            for ref in refs:self._reference(entry['id'],ref,source,at)
        return self.summary(entry['id'])

    def _reference(self,entry_id,ref,provider,at):
        if not isinstance(ref,dict):raise PolicyError('References must be objects')
        url=reference_url(ref.get('url'));relation=ref.get('relation','poc_candidate');provider=str(ref.get('provider',provider))[:100]
        if relation not in {'source','advisory','poc_candidate','poc_reference'}:raise PolicyError('Unknown reference relation')
        ident='kr-'+digest((entry_id+'\n'+url).encode())[:24]
        old=self.db.execute('SELECT * FROM knowledge_references WHERE id=?',(ident,)).fetchone();provenance=[] if old is None else json.loads(old['provenance'])
        origin={'provider':provider,'source_url':ref.get('source_url',url),'body_sha256':ref.get('body_sha256'),'retrieved_at':ref.get('retrieved_at',at)}
        if origin['source_url']:reference_url(origin['source_url'])
        if origin not in provenance:provenance.append(origin)
        # A fresh feed never upgrades a reviewed/rejected reference or silently erases its review.
        review=old['review_status'] if old else ref.get('review_status','unreviewed')
        if review not in REVIEW_STATES:review='unreviewed'
        if old and old['relation'] in {'poc_candidate','poc_reference'} and relation=='source':relation=old['relation']
        metadata={k:ref[k] for k in ['repository'] if k in ref}
        self.db.execute('''INSERT INTO knowledge_references(id,entry_id,url,relation,provider,review_status,license,provenance,metadata,review_note,reviewed_at,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET relation=excluded.relation,provider=excluded.provider,license=excluded.license,provenance=excluded.provenance,metadata=excluded.metadata,last_seen=excluded.last_seen''',(ident,entry_id,url,relation,provider,review,str(ref.get('license','Unknown; link metadata only; source code not copied')),dump(provenance[-20:]),dump(metadata),old['review_note'] if old else '',old['reviewed_at'] if old else None,at))

    def read(self,entry_id,include_rejected=False,limit=20,offset=0):
        if isinstance(limit,bool) or isinstance(offset,bool) or not isinstance(limit,int) or not isinstance(offset,int) or not 1<=limit<=100 or offset<0:raise PolicyError('Invalid reference pagination')
        row=self.db.execute('SELECT data,updated_at FROM knowledge_entries WHERE id=?',(entry_id,)).fetchone()
        if not row:raise PolicyError('Unknown knowledge entry')
        item=json.loads(row['data']);refs=[]
        from .knowledge_content import case_analysis
        analysis=case_analysis(self.store,entry_id)
        clause=" AND review_status!='rejected'" if not include_rejected else ''
        params=[entry_id]
        if analysis and not include_rejected:
            docs=[a['document_id'] for a in analysis['source_evidence']]
            clause+=' AND (id IN (SELECT reference_id FROM knowledge_documents WHERE id IN ('+','.join('?' for _ in docs)+')) OR url=?)'
            params+=docs+['https://cveawg.mitre.org/api/cve/'+entry_id]
        total=self.db.execute('SELECT count(*) FROM knowledge_references WHERE entry_id=?'+clause,params).fetchone()[0]
        for r in self.db.execute('SELECT * FROM knowledge_references WHERE entry_id=?'+clause+' ORDER BY relation,url LIMIT ? OFFSET ?',params+[limit,offset]):
            if not include_rejected and r['review_status']=='rejected':continue
            refs.append({'id':r['id'],'url':r['url'],'relation':r['relation'],'provider':r['provider'],'review_status':r['review_status'],'license':r['license'],'provenance':json.loads(r['provenance']),'metadata':json.loads(r['metadata']),'review_note':r['review_note'],'reviewed_at':r['reviewed_at'],'last_seen':r['last_seen']})
        item.pop('upstream_description',None)
        sources=item.get('sources',[])
        if not include_rejected:
            rejected={r[0] for r in self.db.execute("SELECT url FROM knowledge_references WHERE entry_id=? AND review_status='rejected'",(entry_id,))}
            sources=[url for url in sources if reference_url(url) not in rejected]
        item['source_count']=len(sources);item['sources']=sources[:20]
        item['reference_total']=total;item['reference_next_offset']=offset+limit if total>offset+limit else None
        item['references']=refs;item['poc_references']=[r for r in refs if r['relation'] in {'poc_candidate','poc_reference'}];item['catalog_updated_at']=row['updated_at'];item['verified_exploit']=False
        from .knowledge_content import case_analysis
        analysis=case_analysis(self.store,entry_id)
        if analysis:
            lean={k:item[k] for k in ['id','title','family','kind','affected','publication_state','references','reference_total','reference_next_offset'] if k in item}
            lean.update(analysis);lean['verified_exploit']=False
            return lean
        return {k:item[k] for k in ['id','title','family','kind','affected','publication_state','prerequisites','proof','refutations','references','reference_total','reference_next_offset','verified_exploit'] if k in item}

    def search(self,query='',family=None,product=None,kind=None,review_status=None,limit=20,offset=0,include_rejected=False,include_unanalyzed=False):
        if not isinstance(query,str) or len(query)>1000 or isinstance(limit,bool) or isinstance(offset,bool) or not isinstance(limit,int) or not isinstance(offset,int) or not 1<=limit<=100 or offset<0:raise PolicyError('Invalid knowledge search pagination/query')
        where=[];params=[];join='';order='e.id';terms=re.findall(r'[\w.-]+',query,flags=re.U)[:16]
        if terms:
            if self.fts:
                join=' JOIN knowledge_fts ON knowledge_fts.rowid=e.rowid';where.append('knowledge_fts MATCH ?');params.append(' OR '.join('"'+x.replace('"','""')+'"' for x in terms));order='bm25(knowledge_fts),e.id'
            else:
                where.append('('+' OR '.join('e.search_text LIKE ? ESCAPE \'\\\'' for _ in terms)+')');params.extend('%'+x.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%' for x in terms)
        for field,value in [('family',family),('kind',kind),('review_status',review_status)]:
            if value is not None:
                if not isinstance(value,str):raise PolicyError('Invalid knowledge filter')
                where.append('e.'+field+'=?');params.append(value)
        if product:
            if not isinstance(product,str) or len(product)>500:raise PolicyError('Invalid product filter')
            where.append('EXISTS(SELECT 1 FROM knowledge_products p WHERE p.entry_id=e.id AND (p.product LIKE ? ESCAPE \'\\\' OR p.vendor LIKE ? ESCAPE \'\\\'))');value='%'+product.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%';params.extend([value,value])
        if not isinstance(include_unanalyzed,bool) or not isinstance(include_rejected,bool):raise PolicyError('Knowledge visibility flags must be boolean')
        if not include_unanalyzed:where.append('EXISTS(SELECT 1 FROM knowledge_case_analysis a WHERE a.entry_id=e.id AND a.active=1)')
        if not include_rejected:where.extend(["e.publication_state!='REJECTED'","e.review_status!='rejected'"])
        clause=' WHERE '+' AND '.join(where) if where else ''
        total=self.db.execute('SELECT count(*) FROM knowledge_entries e'+join+clause,params).fetchone()[0]
        rows=self.db.execute('SELECT e.id FROM knowledge_entries e'+join+clause+' ORDER BY '+order+' LIMIT ? OFFSET ?',params+[limit,offset]).fetchall()
        return {'items':[self.summary(r['id']) for r in rows],'total_matches':total,'next_offset':offset+limit if total>offset+limit else None,'search_engine':'sqlite_fts5' if self.fts else 'sqlite_literal_fallback'}

    def summary(self,entry_id):
        row=self.db.execute('SELECT data FROM knowledge_entries WHERE id=?',(entry_id,)).fetchone()
        data=json.loads(row[0]);fields=['id','title','family','kind','review_status','publication_state','prerequisites','proof','refutations','applicability','signals']
        item={key:data[key] for key in fields if key in data}
        item['products']=[{'vendor':p.get('vendor'),'product':p.get('product')} for p in data.get('affected',[])[:10]]
        item['reference_count']=self.db.execute('SELECT count(*) FROM knowledge_references WHERE entry_id=?',(entry_id,)).fetchone()[0]
        item['poc_candidate_count']=self.db.execute("SELECT count(*) FROM knowledge_references WHERE entry_id=? AND relation IN ('poc_candidate','poc_reference') AND review_status!='rejected'",(entry_id,)).fetchone()[0]
        from .knowledge_content import case_analysis
        analysis=case_analysis(self.store,entry_id)
        if analysis:
            item={k:data[k] for k in ['id','title','family','kind']};item.update({k:analysis[k] for k in ['mechanism','prerequisites','proof','refutations','source_evidence','limitations','analysis_sha256']});item['review_status']='content_reviewed'
        item['verified_exploit']=False
        return item

    def review_reference(self,reference_id,status,note):
        if status not in REVIEW_STATES or not isinstance(note,str) or not note.strip() or len(note)>4000:raise PolicyError('Reference review needs a valid status and nonempty note')
        if not self.db.execute('SELECT 1 FROM knowledge_references WHERE id=?',(reference_id,)).fetchone():raise PolicyError('Unknown reference')
        if status=='rejected':
            from .knowledge_content import case_analysis
            owner=self.db.execute('SELECT entry_id FROM knowledge_references WHERE id=?',(reference_id,)).fetchone()[0]
            analysis=case_analysis(self.store,owner)
            if analysis:
                docs=[a['document_id'] for a in analysis['source_evidence']]
                used=self.db.execute('SELECT 1 FROM knowledge_documents WHERE reference_id=? AND id IN ('+','.join('?' for _ in docs)+')',[reference_id]+docs).fetchone()
                if used:self.db.execute('UPDATE knowledge_case_analysis SET active=0 WHERE entry_id=?',(owner,))
        self.db.execute('UPDATE knowledge_references SET review_status=?,review_note=?,reviewed_at=? WHERE id=?',(status,note,now(),reference_id));self.store.audit('knowledge_reference_reviewed',{'id':reference_id,'status':status})
        return {'id':reference_id,'review_status':status,'review_note':note,'assessed_by':'calling_agent','exploit_execution_verified':False}

    def status(self):
        recent=[dict(r) for r in self.db.execute(
            'SELECT id,started_at,finished_at,status FROM knowledge_sync_runs ORDER BY started_at DESC LIMIT 3')]
        errors=self.db.execute("SELECT value FROM knowledge_meta WHERE key='legacy_migration_errors'").fetchone()
        return {
            'recent_sync_runs':recent,
            'legacy_migration_errors':json.loads(errors[0]) if errors else [],
            'active_cases':self.db.execute('SELECT count(*) FROM knowledge_case_analysis WHERE active=1').fetchone()[0],
            'cached_source_documents':self.db.execute('SELECT count(*) FROM knowledge_documents WHERE body_text IS NOT NULL').fetchone()[0],
            'analyzed_cases':self.db.execute('SELECT count(*) FROM knowledge_case_analysis').fetchone()[0],
            'source_documents':self.db.execute('SELECT count(*) FROM knowledge_documents').fetchone()[0],
            'automatic_matches':self.db.execute('SELECT count(*) FROM knowledge_matches').fetchone()[0],
            'entries':self.db.execute('SELECT count(*) FROM knowledge_entries').fetchone()[0],
            'entry_kinds':dict(self.db.execute('SELECT kind,count(*) FROM knowledge_entries GROUP BY kind').fetchall()),
            'references':self.db.execute('SELECT count(*) FROM knowledge_references').fetchone()[0],
            'poc_reference_candidates':self.db.execute("SELECT count(*) FROM knowledge_references WHERE relation IN ('poc_candidate','poc_reference') AND review_status!='rejected'").fetchone()[0],
            'reference_review_counts':dict(self.db.execute('SELECT review_status,count(*) FROM knowledge_references GROUP BY review_status').fetchall()),
            'search_engine':'sqlite_fts5' if self.fts else 'sqlite_literal_fallback',
            'database':str(self.store.root/'evidence.sqlite'),
            'sync_runs':self.db.execute('SELECT count(*) FROM knowledge_sync_runs').fetchone()[0],
            'note':'Source-analyzed cases are reference leads; applicability and impact require target evidence.'
        }
