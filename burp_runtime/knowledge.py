"""Project-authored reasoning patterns and the project-local SQLite catalog interface."""
from __future__ import annotations

from .policy import PolicyError


SEEDS = [('file-access',
  'File and object access boundaries',
  ['download', 'export', 'file', 'path'],
  'Know the harmless test object content and its permitted readers.',
  'Compare authorized and boundary-crossing reads of the same test object and verify object content.',
  'Exclude ordinary error pages, public content, caches and incorrect object identification.'),
 ('sqli',
  'SQL interpretation',
  ['sql', 'query', 'search', 'filter', 'SQLSTATE', 'SQLException'],
  'Identify a reachable input and a repeatable normal response.',
  'Link a permitted response difference to SQL interpretation using repeated baseline and discriminating '
  'controls.',
  'Exclude input validation, ordinary filtering, caches and changing data.'),
 ('xxe',
  'XML external entity processing',
  ['xml', 'soap', 'DOCTYPE', 'entity'],
  'Identify an XML processing path and an owner-prepared harmless local canary; external callbacks are '
  'excluded.',
  'Compare normal XML with response-visible resolution of the configured canary.',
  'Reflection, XML errors and internal entity substitution alone do not prove XXE.'),
 ('xss',
  'Browser output context',
  ['html', 'script', 'innerHTML', 'document.write'],
  'Connect controllable input to a browser sink and identify the affected principal.',
  'Link response/DOM context to an allowed harmless execution marker and browser reproduction.',
  'Distinguish reflection, HTML insertion and self-console execution from victim-context script execution.'),
 ('idor',
  'Object ownership and authorization',
  ['user', 'account', 'object', 'member', 'tenant'],
  'Know the test object owner and the requesting account permissions.',
  'Compare access to the same protected test object by a principal without permission.',
  'Public objects, own objects, similar sizes and guessed third-party IDs are insufficient.'),
 ('auth',
  'Authentication state transitions',
  ['login', 'oauth', 'token', 'mfa', 'session'],
  'Know the authentication stages and an observed protected read function.',
  'Check whether a protected read succeeds before required authentication stages.',
  'Token or cookie issuance alone does not establish complete authentication.'),
 ('ssrf',
  'Server-side resource requests',
  ['url', 'webhook', 'fetch', 'proxy', 'remote'],
  'Have evidence of server-side fetching and an explicitly allowed test resource.',
  'Link designated response-visible test content to server-side processing without callbacks.',
  'Exclude client-side fetches, reflection and URL validation errors; blind paths remain unresolved.'),
 ('redirect',
  'Redirect trust boundaries',
  ['redirect', 'returnurl', 'next', 'location'],
  'Identify the redirect and any downstream function that trusts its destination.',
  'Establish destination control and downstream prerequisites separately; do not auto-follow.',
  'A redirect alone does not establish authentication bypass or data disclosure.'),
 ('cors',
  'Cross-origin browser reads',
  ['access-control-allow-origin', 'cors', 'origin'],
  'Identify a protected response and actual browser credential/origin conditions.',
  'Demonstrate an unauthorized browser origin reading the protected response.',
  'Header reflection or a wildcard alone does not establish credentialed cross-origin reading.'),
 ('csrf',
  'Request principal and intent',
  ['csrf', 'xsrf', 'samesite', 'referer'],
  'Identify the security meaning of a state-changing function.',
  'Current policy excludes state changes; retain static evidence and an unresolved candidate.',
  'A missing token alone does not establish CSRF.'),
 ('ssti',
  'Server template evaluation',
  ['template', 'render', 'view', 'jinja', 'freemarker'],
  'Find evidence that user input reaches server-side template evaluation.',
  'Use permitted harmless evaluation markers and controls to distinguish evaluation from reflection.',
  'Client-side evaluation and normal substitution do not establish server code execution.'),
 ('deserialization',
  'Deserialization trust boundaries',
  ['serialize', 'objectinput', 'pickle', 'yaml'],
  'Identify the input format and evidence of server-side deserialization.',
  'Record permitted read-only differences and static evidence; do not run gadgets, commands or file writes.',
  'Format errors, class names and stacks alone do not establish code execution.'),
 ('business',
  'Business state and permission invariants',
  ['approval', 'workflow', 'status', 'permission', 'role'],
  'Know workflow stages, account roles and expected permission rules.',
  'Investigate observed read-boundary inconsistencies; approvals, edits and payments are excluded.',
  'Unknown business rules or missing role accounts leave the claim unresolved.'),
 ('graphql',
  'GraphQL read authorization',
  ['graphql', 'query', 'operationName'],
  'Identify an observed bounded read operation and its object permission relationships.',
  'Compare authorization of a small existing read operation.',
  'Exclude mutations, batches and recursive/expensive queries; introspection alone is not high-risk proof.'),
 ('secret',
  'Credential and information exposure',
  ['secret', 'password', 'apikey', 'stack', 'exception'],
  'Identify the exposure location, information purpose and intended public availability.',
  'Record sensitivity and reachability without using discovered credentials at arbitrary services.',
  'Distinguish public keys, samples and inactive values.'),
 ('cache',
  'Cache keys and response isolation',
  ['cache', 'vary', 'x-cache', 'age'],
  'Identify a shared cache and the principals/inputs that vary its responses.',
  'Review captured evidence and isolated test-key reads; shared-cache poisoning/invalidation are excluded.',
  'Exclude private/browser caching and legitimate shared content.'),
 ('header',
  'Header trust boundaries',
  ['host', 'forwarded', 'location', 'header'],
  'Identify a security-sensitive consumer of the header.',
  'Discriminate trust-boundary effects in permitted reads; do not split raw requests.',
  'Header reflection alone does not establish account takeover or cache poisoning.'),
 ('rce',
  'Server code execution candidates',
  ['exec', 'command', 'shell', 'runtime', 'eval'],
  'Connect controllable input to a reachable execution sink.',
  'Command execution is outside current allowed effects; retain static evidence and prerequisite '
  'vulnerabilities.',
  'Errors, versions and deserialization candidates do not establish successful RCE.')]


def seeds():
    return [{"id": "pattern:" + family, "family": family, "title": title,
             "signals": signals, "prerequisites": [pre], "proof": [proof],
             "refutations": [refute], "chain_inputs": [], "chain_outputs": [],
             "sources": [], "license": "project-authored", "kind": "reasoning_pattern",
             "verified_exploit": False} for family, title, signals, pre, proof, refute in SEEDS]


def catalog(store):
    from .knowledge_db import Catalog
    return Catalog(store)


def entries(store):
    """Compatibility helper; normal callers use bounded SQL search instead."""
    import json
    return [json.loads(row[0]) for row in catalog(store).db.execute('SELECT data FROM knowledge_entries ORDER BY id')]


def search(store, **args):
    return catalog(store).search(**args)


def read(store, **args):
    return catalog(store).read(**args)


def status(store):
    return catalog(store).status()


def sync(store, **args):
    from .knowledge_providers import sync as sync_metadata
    return sync_metadata(store, **args)


def review_reference(store, **args):
    return catalog(store).review_reference(**args)


def add(store, entry):
    if not isinstance(entry,dict) or not str(entry.get('id','')).startswith(('CVE-','case:')):
        raise PolicyError('Imported IDs must start with CVE- or case:')
    entry=dict(entry);entry.setdefault('review_status','unreviewed')
    entry.setdefault('kind','cve_reference' if entry['id'].startswith('CVE-') else 'case_reference')
    entry['editorial_reviewed']=entry['review_status'] in {'metadata_reviewed','content_reviewed'}
    result=catalog(store).upsert(entry,source='manual')
    store.audit('knowledge_imported',{'id':entry['id']})
    return result
