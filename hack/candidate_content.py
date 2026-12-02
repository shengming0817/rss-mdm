"""Real versioned RustFS for the opt-in production installation journey."""
import json
import secrets
import shutil
import subprocess
import time
import uuid

from candidate_installation_driver import check, qualify_agent_packages, until


def grant_identity(admin, prefix, bucket='content'):
    key, secret = secrets.token_hex(10), secrets.token_hex(24)
    policy = dict(Version='2012-10-17',Statement=[
        dict(Effect='Allow',Action=['s3:GetBucketVersioning'], Resource=['arn:aws:s3:::'+bucket]),
        dict(Effect='Allow',Action=['s3:PutObject','s3:GetObject','s3:GetObjectVersion','s3:DeleteObjectVersion',
            's3:AbortMultipartUpload','s3:ListMultipartUploadParts'],Resource=['arn:aws:s3:::'+bucket+'/'+prefix+'/*'])])
    admin('PUT','/rustfs/admin/v3/add-canned-policy?name='+key,json.dumps(policy).encode())
    admin('PUT','/rustfs/admin/v3/add-user?accessKey='+key,json.dumps(dict(secretKey=secret,status='enabled')).encode())
    admin('PUT','/rustfs/admin/v3/set-user-or-group-policy?isGroup=false&policyName='+key+'&userOrGroup='+key)
    return dict(accessKey=key,secretKey=secret)


class RustFS:
    def __init__(self, owner, inputs, image):
        self.name = owner.project + '-s3'
        self.inputs = inputs
        self.image = image
        self.started = False
        self.mount = owner.root / 'rustfs'
        self.trust = owner.root / 's3-trust'
        self.trust.mkdir(exist_ok=True)
        self.mount.mkdir(mode=0o755)
        for source, name in [('rustfs.crt', 'rustfs_cert.pem'), ('rustfs.key', 'rustfs_key.pem'), ('ca.crt', 'ca.crt')]:
            shutil.copy(inputs/source, self.mount/name)
        for name in ('access-key', 'secret-key'):
            (self.mount/name).write_text(secrets.token_hex(16))

    def close(self):
        if self.started:
            subprocess.run(['docker','rm','-fv',self.name],check=True,stdout=subprocess.DEVNULL)

    def admin(self, method, path, body=b'', mime='application/json'):
        # Private ephemeral fixture. Pass request material through stdin.
        result = subprocess.run(['docker','exec','-i',self.name,'sh','-ec',
            'exec curl -sS --fail --cacert /tls/ca.crt --aws-sigv4 aws:amz:us-east-1:s3 '
            '--user "$(cat /tls/access-key):$(cat /tls/secret-key)" -X "$1" -H "Content-Type: $3" '
            '--data-binary @- "https://rustfs:9000$2"', 'curl', method, path, mime],
            input=body,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=20)
        check(result.returncode==0, 'RustFS fixture provisioning '+method+' '+path.split('?')[0])

    def identity(self, prefix, bucket='content'):
        return grant_identity(self.admin, prefix, bucket)

    def verify(self, owner, business, peer, visitor):
        # Test secrets are inside a private temporary parent with no published provider ports.
        for path in self.mount.iterdir():
            path.chmod(0o644)
        subprocess.run(['docker','run','-d','--name',self.name,'--network',owner.project+'_default',
            '--network-alias','rustfs','--user','0:0','-v',str(self.mount)+':/tls:ro',
            '-e','RUSTFS_ACCESS_KEY_FILE=/tls/access-key','-e','RUSTFS_SECRET_KEY_FILE=/tls/secret-key',
            '-e','RUSTFS_TLS_PATH=/tls','-e','RUSTFS_CONSOLE_ENABLE=false',self.image,'/data'],
            check=True,stdout=subprocess.DEVNULL)
        self.started = True
        until(lambda: subprocess.run(['docker','exec',self.name,'curl','-fsS','--cacert','/tls/ca.crt',
            'https://rustfs:9000/health/ready'],capture_output=True).returncode==0)
        self.admin('PUT','/content')
        self.admin('PUT','/content?versioning',b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>', 'application/xml')
        verifier = self.identity('*/.rss-qualification')
        for name, value in verifier.items():
            (self.trust/name).write_text(value)
        shutil.copy(self.inputs/'ca.crt', self.trust/'ca.crt')
        shared = '/var/lib/rss-mdm/installation/s3-trust/'
        verifier_files = dict(access_key_file=shared+'accessKey',secret_key_file=shared+'secretKey')
        owner.compose('run','--rm','--no-deps','-v',str(self.trust)+':/trust:ro','--entrypoint','sh','init',
            '-ec','install -d -m 700 -o 10001 -g 10001 "$1"; for f in ca.crt accessKey secretKey; do '
            'install -m 600 -o 10001 -g 10001 "/trust/$f" "$1/$f"; done','sh',shared)
        target = dict(endpoint='https://rustfs:9000',region='us-east-1',bucket='content',prefix='managed')
        host_id = json.loads(owner.read('/var/lib/rss-mdm/installation/installation.json'))['receipt']['hostId']
        runtime = '/var/lib/rss-mdm/installation/rss-mdm-'+uuid.UUID(host_id).hex+'/requested-runtime.json'
        loaded = json.loads(owner.read(runtime))
        db = dict(loaded['access_database'], user='mdm_owner', password_file='/var/lib/rss-mdm/installation/database-mdm_owner.password')
        locator = dict(directory='/var/lib/rss-mdm/installation',owner_database=db)
        def approve(selected):
            request = dict(installation=locator,tenant=business.tenant,change=dict(kind='approve_s3',profile=dict(
                id=selected['prefix'],target=selected,ca_file=shared+'ca.crt',boundary_verifier=verifier_files)))
            file='/var/lib/rss-mdm/content-profile.json'
            owner.script("from pathlib import Path; import os; os.umask(0o077); Path("+repr(file)+").write_text("+repr(json.dumps(request))+")")
            owner.product('configure-material-profile',file,retry_busy=True)
        approve(target)
        route = business.business_path('/storage/connections')
        def submit(credentials, expected, selected=target):
            operation = str(uuid.uuid4())
            body = dict(expectedRevision=expected,target=selected,credentials=credentials)
            for _ in range(2):
                status, receipt = business.call('POST',route,body,operation)
                check(status==202 and receipt['operationId']==operation, 'original candidate replay')
            return operation
        def receipt(operation):
            return business.call('GET',route+'/operations/'+operation)[1]
        # A credential that can read the independent verifier object must be rejected.
        rejected = submit(self.identity('*'),0)
        until(lambda: receipt(rejected)['state']=='rejected')
        check(business.call('GET',route)[1]['activeRevision'] is None,'failed proof left tenant unbound')
        original_credentials = self.identity(business.tenant+'/managed')
        def stage_verifier(filename):
            owner.compose('run','--rm','--no-deps','-v',str(self.trust)+':/trust:ro','--entrypoint','sh','init','-ec',
                'install -m 600 -o 10001 -g 10001 "/trust/$1" "$2/secret.new" && mv "$2/secret.new" "$2/secretKey"', 'sh',filename,shared)
        (self.trust/'unavailable').write_text(secrets.token_hex(24))
        stage_verifier('unavailable')
        first = submit(original_credentials,1)
        until(lambda: receipt(first)['failureReason']=='provider_qualification_failed')
        stage_verifier('secretKey')
        until(lambda: business.call('GET',route)[1]['activeRevision']==2)
        migrations = business.business_path('/storage/migrations')
        original = business.call('GET',migrations)[1]['activeGeneration']
        check(original and peer.call('GET',peer.business_path('/storage/migrations'))[1]['activeGeneration'] is None,'tenant isolation')
        def baseline(tenant):
            return owner.compose('exec','-T','postgres','psql','-U','postgres','-d','mdm','-XAt','-c',
                "SELECT phase||':'||coalesce(blocked,'') FROM mdm_initialization.baselines WHERE tenant_id='"+str(uuid.UUID(tenant))+"'")
        until(lambda: baseline(business.tenant)=='configured:', seconds=360)
        check(baseline(peer.tenant)=='blocked:content_unbound','B content defaults remain deferred')
        check(business.call('GET',business.business_path('/resources'))[1]['items'],'A default resources published')
        path, expected = qualify_agent_packages(business,peer,visitor)
        submit(self.identity(business.tenant+'/managed'),2)
        until(lambda: business.call('GET',route)[1]['activeRevision']==3)
        check(business.call('GET',migrations)[1]['activeGeneration']==original,'same-marker rotation')
        self.admin('DELETE','/rustfs/admin/v3/remove-user?accessKey='+original_credentials['accessKey'])
        check(visitor.request('GET',path)[2]==expected, 'new credentials read the original content')
        check(business.call('GET',route)[1]['applied']['revision']==3, 'running process loaded rotated credentials')
        approve(dict(target,prefix='new'))
        changed = submit(self.identity(business.tenant+'/new'),3,dict(target,prefix='new'))
        until(lambda: receipt(changed)['failureReason']=='migration_required')
        check(business.call('GET',route)[1]['activeRevision']==3,'different target preserves source')
        private = '/var/lib/rss-mdm/content-migration.json'
        def request_migration():
            operation = str(uuid.uuid4())
            revision = business.call('GET',migrations)[1]['storageRevision']
            check(business.call('POST',migrations,dict(expectedStorageRevision=revision,targetRevision=4),operation)[0]==202,'migration admission')
            request = dict(runtime_file=runtime,tenant=business.tenant,operation_id=operation,owner_database=db)
            owner.script("from pathlib import Path; import os; os.umask(0o077); Path("+repr(private)+").write_text("+repr(json.dumps(request))+")")
            return operation
        operation = request_migration()
        # Hold the same shared fence as an in-flight upload. Only the owner performs cutover or cancellation.
        lock = subprocess.Popen([*owner.prefix,'exec','-T','postgres','psql','-XqAt','-U','postgres','-d','mdm'],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        try:
            tenant=str(uuid.UUID(business.tenant))
            lock.stdin.write(f"SELECT pg_advisory_lock_shared(hashtextextended('{tenant}',30041)); SELECT 'locked';\n")
            lock.stdin.flush()
            check(lock.stdout.readline().strip()=='' and lock.stdout.readline().strip()=='locked','content admission fence')
            blocked = json.loads(owner.product('maintain-content-storage',private))
            check(blocked['blockedReason']=='content_operations_active','migration froze before copy')
        finally:
            lock.stdin.close()
            lock.wait(timeout=15)
        expiring = self.identity(business.tenant+'/managed')
        expiring['expiresAt']=int(time.time())+65
        expiry_op=submit(expiring,4)
        until(lambda: receipt(expiry_op)['failureReason']=='activation_waiting_for_maintenance')
        until(lambda: receipt(expiry_op)['failureReason']=='credentials_expired')
        resume=submit(self.identity(business.tenant+'/managed'),5)
        until(lambda: receipt(resume)['failureReason']=='activation_waiting_for_maintenance')
        status,cancelled=business.call('POST',migrations+'/operations/'+operation+'/cancel')
        check(status==200 and cancelled['phase']=='cancelled','original migration cancelled')
        until(lambda: business.call('GET',route)[1]['activeRevision']==6)
        check(visitor.request('GET',path)[2]==expected,'waiting rotation resumed on the original content')
        request_migration()
        until(lambda: json.loads(owner.product('maintain-content-storage', private))['phase']=='committed')
        check(visitor.request('GET',path)[2]==expected, 'migrated bytes')
        check(receipt(changed)['failureReason'] is None,'committed migration cleared its candidate reason')
        uploads = business.business_path('/agent-packages/uploads')
        import hashlib
        body = dict(operationId=str(uuid.uuid4()),filename='outage-agent.exe',length=len(expected),sha256=list(hashlib.sha256(expected).digest()))
        status, session = business.call('POST',uploads,body)
        check(status==201 or status==200,'established upload before provider outage')
        subprocess.run(['docker','stop',self.name],check=True,stdout=subprocess.DEVNULL)
        check(visitor.request('GET',path)[0]==503,'unavailable content')
        status,_,_=business.request('PATCH',session['href']+'?offset=0',expected,content_type='application/octet-stream')
        check(status==503,'provider outage rejects upload data')
        check(business.call('GET',route)[1]['activeRevision']==4,'outage preserves bound revision')
        check(peer.call('GET',peer.business_path('/settings/catalog'))[0]==200,'unaffected tenant management')
        submit(dict(accessKey='replacement',secretKey='replacement-secret'),6)
