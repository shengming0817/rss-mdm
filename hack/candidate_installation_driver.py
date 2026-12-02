#!/usr/bin/env python3
"""Real Compose journey: add a tenant to the running shared installation."""
import hashlib
import http.client
import json
from pathlib import Path
import ssl
import socket
import struct
import subprocess
import time
import uuid
from urllib.parse import urlsplit, urlencode


def check(value, reason):
    if not value: raise RuntimeError(reason)


def until(predicate, seconds=180):
    # Product readiness includes the baseline owner's bounded retry after 60s.
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            if predicate():return
        except (OSError,http.client.HTTPException):pass
        time.sleep(.5)
    raise RuntimeError('Compose readiness deadline')


class Installation:
    def __init__(self, root, compose, project, environment=None):
        self.root=root;self.compose_file=compose;self.project=project;self.ports_file=None
        self.prefix=['docker','compose','--env-file',str(environment or root/'.env'),'-p',project,'-f',str(compose)]

    def compose(self,*args,rejected=None,retry_busy=False):
        files=['-f',str(self.ports_file)] if self.ports_file else []
        deadline=time.monotonic()+90
        while True:
            result=subprocess.run([*self.prefix,*files,*args],capture_output=True,text=True,timeout=600)
            if (not retry_busy or not result.returncode or 'busy: preserve the operation' not in result.stderr
                    or time.monotonic()>=deadline): break
            time.sleep(.5)
        if rejected is not None:
            check(result.returncode != 0 and rejected in result.stderr, 'expected product rejection: '+rejected)
            return ''
        if result.returncode:raise RuntimeError('Compose action failed: '+args[0])
        return result.stdout.strip()

    def script(self,source):
        return self.compose('run','--rm','--no-deps','--user','10001:10001','-T','--entrypoint','python3','init','-c',source)

    def read(self,path):
        return self.script('from pathlib import Path;print(Path('+repr(path)+').read_text(),end="")')

    def product(self,command,path='/var/lib/rss-mdm/installation-input.json',rejected=None,*,retry_busy=False):
        return self.compose('run','--rm','--no-deps','--user','10001:10001','--entrypoint','/usr/local/bin/rss-mdm-installer','init',command,'--config',path,rejected=rejected,retry_busy=retry_busy)

    def cleanup(self):
        self.compose('down','--volumes','--remove-orphans')


class Browser:
    def __init__(self, origin, ca, port):
        self.origin=origin;self.url=urlsplit(origin);self.cookie='';self.csrf='';self.port=port
        self.context=ssl.create_default_context(cafile=str(ca))
        self.tenant=None

    def request(self, method, path, body=None, operation=None, content_type=None, headers=None):
        headers={'Origin':self.origin,'X-Identity-Request':'1'} if headers is None else dict(headers)
        if self.cookie:headers['Cookie']=self.cookie
        if self.csrf:headers['X-CSRF-Token']=self.csrf
        if operation:headers['Idempotency-Key']=operation
        if content_type:headers['Content-Type']=content_type
        connection=http.client.HTTPSConnection(self.url.hostname,self.url.port or 443,context=self.context,timeout=20)
        try:
            connection.sock=self.context.wrap_socket(socket.create_connection(("127.0.0.1",self.port),timeout=20),server_hostname=self.url.hostname)
            connection.request(method,path,body,headers)
            response=connection.getresponse()
            cookies=response.headers.get_all('set-cookie') or []
            if cookies:self.cookie='; '.join(value.split(';',1)[0] for value in cookies)
            return response.status,response.headers,response.read()
        finally:connection.close()

    def call(self, method, path, data=None, operation=None):
        body=json.dumps(data) if data is not None else None
        for attempt in range(4):
            status,headers,raw=self.request(method,path,body,operation,'application/json' if body is not None else None)
            if status!=429 or attempt==3 or (method!='GET' and operation is None):break
            delay=headers.get('Retry-After','1')
            if not delay.isdecimal() or int(delay)>5:break
            time.sleep(max(1,int(delay)))
        if raw and headers.get('Content-Type','').startswith('application/json'):
            value=json.loads(raw)
        elif path=='/' and status==200:
            value=raw.decode('utf-8')
        else:
            value=None
        if isinstance(value,dict) and value.get('csrfToken'):self.csrf=value['csrfToken']
        return status,value

    def ready(self):
        status,value=self.call('GET','/readyz')
        return status==200 and isinstance(value,dict) and value.get('ready') is True

    def login(self, tenant, login, password):
        status,_=self.call('POST','/api/v1/identity/tenants/'+tenant+'/login',dict(login=login,password=password))
        check(status==200,'real account login')
        self.tenant=tenant

    def business_path(self, path):
        check(self.tenant is not None, 'authenticated tenant')
        return '/api/v1/tenants/'+self.tenant+path


def installer_fixture():
    """Format-only PE for publication and byte checks. Never run on a device."""
    # ref: crates/content-service/tests/fixtures/installers.rs exe_machine.
    body = bytearray(1024)
    body[:2] = b'MZ'
    struct.pack_into('<I', body, 0x3c, 0x80)
    body[0x80:0x84] = b'PE\0\0'
    for offset,value in [(0x84,0x8664),(0x86,1),(0x94,240),(0x96,0x22),(0x98,0x20b),(0x98+68,3)]:
        struct.pack_into('<H',body,offset,value)
    for offset,value in [(16,0x1000),(32,4096),(36,512),(56,8192),(60,512),(108,16)]:
        struct.pack_into('<I',body,0x98+offset,value)
    section=0x98+240
    body[section:section+5]=b'.text'
    for offset,value in [(8,1),(12,4096),(16,512),(20,512),(36,0x60000020)]:
        struct.pack_into('<I',body,section+offset,value)
    body[512]=0xc3
    return bytes(body)


def qualify_agent_packages(operator, peer, visitor):
    catalogue='/api/v1/agent/enroll/packages'

    def scoped(path, browser):
        return path+'?'+urlencode({'tenantId':browser.tenant})

    def call(browser, method, path, data=None, expected=200):
        time.sleep(.2)
        status,value=browser.call(method,path,data)
        check(status==expected,f'Agent package {method} {path}: expected {expected}, got {status}')
        return value

    for tenant in (operator,peer):
        check(call(visitor,'GET',scoped(catalogue,tenant))==[],'anonymous initial catalogue is empty')

    body=installer_fixture()
    digest=hashlib.sha256(body).digest()
    uploads=operator.business_path('/agent-packages/uploads')
    started=call(operator,'POST',uploads,dict(operationId=str(uuid.uuid4()),filename='candidate-agent.exe',
        length=len(body),sha256=list(digest)))
    href=started['href']
    check(href.startswith('/') and not href.startswith('//') and not urlsplit(href).netloc,'installer upload URI')
    time.sleep(.2)
    status,_,_=operator.request('PATCH',href+'?offset=0',body,content_type='application/octet-stream')
    check(status==200,'installer bytes accepted')
    call(operator,'POST',href+'/complete',expected=201)
    package_id=started['packageId']
    inspected=call(operator,'GET',uploads+'/'+package_id)
    check(inspected['inspection']['status']=='parsed','fixture installer parsed')
    call(operator,'POST',operator.business_path('/agent-packages/save'),dict(operationId=str(uuid.uuid4()),
        packageId=package_id,version='3204-fixture',target=dict(platform='windows',architecture='x86_64')))
    release=call(operator,'POST',operator.business_path('/agent-packages'),
        dict(operationId=str(uuid.uuid4()),packageId=package_id))
    detail=catalogue+'/'+str(uuid.UUID(release['releaseId']))
    content=detail+'/content'
    check(release['tenantId']==operator.tenant and release['installerSha256']==list(digest),'published fixture identity')
    check(call(visitor,'GET',scoped(catalogue,operator))==[release],'anonymous published catalogue')
    check(call(peer,'GET',scoped(catalogue,operator))==[release],'session does not choose the public tenant')
    check(call(visitor,'GET',scoped(detail,operator))==release,'anonymous published detail')

    time.sleep(.2)
    status,headers,download=visitor.request('GET',scoped(content,operator))
    check(status==200 and download==body and hashlib.sha256(download).digest()==digest,'anonymous installer download')
    time.sleep(.2)
    head,head_headers,head_body=visitor.request('HEAD',scoped(content,operator))
    check(head==200 and not head_body and head_headers['Content-Length']==headers['Content-Length']==str(len(body)),
        'anonymous installer HEAD')
    time.sleep(.2)
    status,range_headers,part=visitor.request('GET',scoped(content,operator),headers={'Range':'bytes=1-3'})
    check(status==206 and part==body[1:4] and range_headers['Content-Range']==f'bytes 1-3/{len(body)}'
        and headers['ETag'] and range_headers['ETag']==headers['ETag'],'anonymous installer resume')
    check(call(visitor,'GET',scoped(catalogue,peer))==[],'tenant B catalogue excludes tenant A')
    call(visitor,'GET',scoped(detail,peer),expected=404)
    call(visitor,'GET',scoped(content,peer),expected=404)
    call(visitor,'POST',scoped(catalogue,operator),expected=405)
    check(not visitor.cookie,'anonymous package requests did not acquire a session')
    return scoped(content,operator), body


def storage_roundtrip(owner, business):
    """One stopped product database, restored by the same pinned PostgreSQL image."""
    path = business.business_path('/user-attribute-definitions/' + str(uuid.uuid4()))
    definition = dict(key='restoreProof',displayName='Restore proof',source=dict(kind='identity_local'),
        pointer='/extensions/restoreProof',valueType='string',maxLength=64,maxItems=None,
        minimum=None,maximum=None,enabled=True,sensitive=False,visibility='both',
        displayUse='profile',required=False,useExistingObservation=False)
    request = dict(operationId=str(uuid.uuid4()),expectedRevision=0,value=definition)
    status, receipt = business.call('PUT', path, request)
    check(status == 200, 'candidate pre-backup write')
    configuration = json.loads(owner.read('/var/lib/rss-mdm/installation-input.json'))
    database = configuration['database']['name']
    check(database not in ('postgres','template0','template1'), 'owned product database')
    owner.compose('stop','server','maintenance')
    quoted = "'" + database.replace("'", "''") + "'"
    active = owner.compose('exec','-T','postgres','psql','-U','postgres','-d','postgres','-XAt','-v','ON_ERROR_STOP=1',
        '-c', 'SELECT count(*) FROM pg_stat_activity WHERE datname=' + quoted)
    check(active == '0', 'product writers stopped before archive')
    archive = '/tmp/candidate-product-' + uuid.uuid4().hex + '.dump'
    try:
        owner.compose('exec','-T','postgres','pg_dump','-U','postgres','--format=custom','--create','--file',archive,'--dbname',database)
        owner.compose('exec','-T','postgres','chmod','600',archive)
        owner.compose('exec','-T','postgres','dropdb','-U','postgres',database)
        owner.compose('exec','-T','postgres','pg_restore','-U','postgres','--create','--exit-on-error','--dbname','postgres',archive)
    finally:
        owner.compose('exec','-T','postgres','rm','-f',archive)
    owner.compose('up','-d','--no-deps','server','maintenance')
    until(business.ready)
    status, replay = business.call('PUT', path, request)
    check(status == 200 and replay == receipt, 'candidate restored original write receipt')
    status, record = business.call('GET', path)
    check(status == 200 and record is not None, 'candidate restored product read')
    request = dict(operationId=str(uuid.uuid4()),expectedRevision=1,
        value=dict(definition,displayName='After recovery'))
    status, changed = business.call('PUT', path, request)
    check(status == 200 and changed['definition']['revision'] == 2, 'candidate post-restore write')


def observe_runtime(browser,runtime):
    status,value=browser.call('GET','/readyz')
    check(status==200 and value['ready'],'host readiness')
    observed=value['observation'];binding=runtime['runtime_binding']
    for public,private in [('hostId','host_id'),('operationId','operation_id'),('revision','revision'),('materialDigest','material_digest')]:
        check(observed[public]==binding[private],'exact runtime '+public)
    check(observed['instanceId']==runtime['identity']['instance_id'],'exact installation')
    check(uuid.UUID(observed['processGeneration']).int!=0,'live process generation')
    return observed


def qualify(owner,origin,port, *, volume=False, storage_provider=None):
    owner.compose('up','-d','postgres')
    owner.compose('run','--rm','init')
    exported=owner.read('/var/lib/rss-mdm/runtime/gateway/gateway-ports.compose.yaml')
    owner.ports_file=owner.root/'gateway-ports.compose.yaml'
    owner.ports_file.write_text(exported)
    model=json.loads(owner.compose('config','--format','json'))
    from gateway_fixture import Gateway
    import importlib.util
    spec=importlib.util.spec_from_file_location('candidate_gateway_renderer',owner.root/'render_gateway.py')
    renderer=importlib.util.module_from_spec(spec);spec.loader.exec_module(renderer)
    Gateway('',model['services']['gateway']['ports'],renderer).publish(owner.ports_file,isolated=True,published={urlsplit(origin).port or 443:port})
    first=json.loads(owner.read('/var/lib/rss-mdm/installation/installation.json'))['receipt']
    check(first['stage']=='initialized','seed initialization')
    check(first['platformPrincipalId']!=first['administratorId'],'independent administrators')
    ca=owner.root/'inputs/gateway-ca.crt'
    business=Browser(origin,ca,port)
    password=(owner.root/'inputs/administrator-password').read_text().strip()
    lock = None
    try:
        if volume:
            # Pause only this baseline so GET is tested before the first authorized upload.
            lock = subprocess.Popen([*owner.prefix,'exec','-T','postgres','psql','-XqAt','-U','postgres','-d','mdm'],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
            tenant=str(uuid.UUID(first['tenantId']))
            lock.stdin.write(f"SELECT pg_advisory_lock(hashtextextended('{tenant}',2863)); SELECT 'locked';\n")
            lock.stdin.flush()
            check(lock.stdout.readline().strip()=='' and lock.stdout.readline().strip()=='locked','baseline paused')
        owner.compose('up','-d')
        until(business.ready)
        business.login(first['tenantId'],'administrator',password)
        if volume:
            for route in ('/settings/catalog','/storage/connections')*2:
                check(business.call('GET',business.business_path(route))[0]==200,'pre-write volume status')
            check(owner.compose('exec','-T','postgres','psql','-XAt','-U','postgres','-d','mdm','-c',
                'SELECT count(*) FROM mdm_content.generations')=='0','volume reads created no generation')
            owner.compose('exec','-T','server','test','!','-e','/var/lib/rss-mdm-content/'+tenant)
    finally:
        if lock:
            lock.stdin.close()
            lock.wait(timeout=15)
    status,public=business.call('GET','/api/v1/mdm-host/config.json')
    check(status==200 and set(public)=={'serviceId','canonicalOrigin','managementTenant'}
          and public['canonicalOrigin']==origin,'current public host contract')
    platform=Browser(origin,ca,port)
    platform.login(public['managementTenant'],'platform',(owner.root/'inputs/platform-password').read_text().strip())

    def completed(operation):
        status,receipt=platform.call('GET','/api/v1/tenant-administration/provisionings/'+operation)
        check(status==200,'original provisioning receipt')
        result=receipt['result']
        check(set(result)=={'tenantId','administratorId','phase','blocked','entryPath'},'current provisioning contract')
        return result['phase']=='configured'

    until(lambda:completed(first['operationId']))
    for route in ('/authorization','/resources','/asset-fields'):
        status,value=business.call('GET',business.business_path(route))
        check(status==200,'first tenant default business: '+route)
        if route=='/asset-fields':check((value['asset'] if route=='/asset-fields' else value)['items'],'installed default business: '+route)

    runtime_path='/var/lib/rss-mdm/installation/runtime.json'
    original_runtime=owner.read(runtime_path)
    original_input=owner.read('/var/lib/rss-mdm/installation-input.json')
    until(business.ready)
    prior=observe_runtime(business,json.loads(original_runtime))
    def resources():
        # Snapshot actual process/deployment resources, not lazy connection occupancy.
        ids=owner.compose('ps','--status','running','--quiet').split()
        containers=json.loads(subprocess.check_output(['docker','inspect',*ids],text=True))
        check(all(not any(m['Destination'].endswith('docker.sock') for m in c['Mounts']) for c in containers),'no Docker socket')
        published=[binding['HostPort'] for c in containers for bindings in (c.get('NetworkSettings',{}).get('Ports') or {}).values() for binding in (bindings or [])]
        check(published==[str(port)],'only gateway entry is published')
        identities=owner.compose('exec','-T','postgres','psql','-U','postgres','-d','postgres','-XAt','-v','ON_ERROR_STOP=1',
            '-c',"SELECT 'database:'||datname FROM pg_database UNION ALL SELECT 'role:'||rolname FROM pg_roles ORDER BY 1")
        return sorted(ids),identities,owner.compose('config','--format','json'),owner.read('/var/lib/rss-mdm/runtime/gateway/gateway-ports.compose.yaml')
    before=resources()
    operation=str(uuid.uuid4())
    request=dict(name='Second organization',administratorLogin='administrator',administratorPassword='Second-compose-admin-2026!')
    status,created=platform.call('POST','/api/v1/tenant-administration/provisionings',request,operation)
    check(status in (200,202) or (status==503 and created=={'code':'operation_unknown'}),'shared second tenant admission: '+str(status)+' '+str(created))
    until(lambda:completed(operation))
    status,receipt=platform.call('GET','/api/v1/tenant-administration/provisionings/'+operation)
    second=receipt['result']
    check(second['tenantId']!=first['tenantId'] and second['administratorId']!=first['administratorId'],'distinct tenant and administrator')
    check(second['entryPath']=='/tenants/'+second['tenantId'] and second['blocked'] is None,'configured tenant entry')
    check(resources()==before and owner.read(runtime_path)==original_runtime,'shared containers, listeners, database roles and deployment')
    until(business.ready)
    check(observe_runtime(business,json.loads(original_runtime))==prior,'same running process serves new tenant')
    peer=Browser(origin,ca,port)
    status,_=peer.call('POST','/api/v1/identity/tenants/'+second['tenantId']+'/login',dict(login='administrator',password=password))
    check(status==401,'first tenant password rejected in second tenant')
    peer.login(second['tenantId'],'administrator',request['administratorPassword'])
    for route in ('/authorization','/resources','/asset-fields'):
        status,value=peer.call('GET',peer.business_path(route))
        check(status==200,'second tenant default business: '+route)
        if route=='/asset-fields':check((value['asset'] if route=='/asset-fields' else value)['items'],'second tenant initialized defaults: '+route)
    for session,path in ((business,peer.business_path('/resources')),(peer,business.business_path('/resources')),(platform,peer.business_path('/resources'))):
        check(session.call('GET',path)[0] in (401,403),'session cannot cross business tenant')
    status,replayed=platform.call('POST','/api/v1/tenant-administration/provisionings',request,operation)
    check(status==200 and replayed['result']==second,'original provisioning replay')

    tenants=[];cursor=None
    while True:
        query=dict(limit=1)
        if cursor:query['cursor']=cursor
        status,page=platform.call('GET','/api/v1/tenant-administration/tenants?'+urlencode(query))
        check(status==200,'tenant directory page')
        tenants.extend(row['tenantId'] for row in page['items'])
        cursor=page['nextCursor']
        if cursor is None:break
    check(len(tenants)==len(set(tenants)) and set(tenants)=={public['managementTenant'],first['tenantId'],second['tenantId']},'complete tenant directory across pages')
    if not volume:
        def unbound(session):
            for route in ('/settings/catalog','/storage/connections','/storage/migrations'):
                status, directory = session.call('GET',session.business_path(route))
                check(status == 200, 'unbound storage read ' + route)
                if route.endswith('connections'):
                    check(directory['activeRevision'] is None and directory['versionCount'] == 0, 'empty connection directory')
                if route.endswith('migrations'):
                    check(directory['activeGeneration'] is None and directory['storageRevision'] == 0, 'empty migration directory')
        for session in (business, peer, business, peer):
            unbound(session)
        rows = owner.compose('exec','-T','postgres','psql','-U','postgres','-d','mdm','-XAt','-c',
            'SELECT (SELECT count(*) FROM mdm_content.settings)+(SELECT count(*) FROM mdm_content.generations)')
        check(rows == '0', 'management reads left tenants unbound')
        check(all(mount['target'] != '/var/lib/rss-mdm-content' for mount in model['services']['server']['volumes']), 'no content volume mounted')
        if storage_provider:
            storage_provider(owner, business, peer, Browser(origin,ca,port))
            check(observe_runtime(business,json.loads(original_runtime)) == prior, 'tenant S3 enabled in original process')
    owner.compose('run','--rm','init')
    check(owner.read('/var/lib/rss-mdm/installation-input.json')==original_input,'immutable installation input')
    check(json.loads(owner.read('/var/lib/rss-mdm/installation/installation.json'))['receipt']==first,'stable installation replay')
    status,static=business.call('GET','/')
    check(status==200 and isinstance(static,str) and '<html' in static.lower(),'console static response')
    storage_roundtrip(owner,business)
    peer.login(second['tenantId'],'administrator',request['administratorPassword'])
    check(peer.call('GET',peer.business_path('/resources'))[0]==200,'second tenant survives shared database recovery')
    check(completed(operation),'original provisioning survives recovery')
    if volume:
        qualify_agent_packages(business,peer,Browser(origin,ca,port))
    return dict(status='passed',checks=['seed_and_replay','current_host_and_provisioning_contract','same_process_second_tenant',
        'shared_deployment_and_database_resources','real_administrators_and_default_business','tenant_session_isolation',
        'tenant_directory_pagination','provisioning_replay','same_candidate_product_restore'] +
        (['explicit_volume_roundtrip'] if volume else ['unbound_storage_reads']) +
        (['tenant_s3_binding_roundtrip'] if storage_provider else []))
