from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import hashlib, json, os, stat
import service_tag_preflight as s
root=Path(__file__).resolve().parents[2]
assert root.resolve()==root and root.parts[-4:]==('tmp','foster-70b-comparison-20261205','replacement','infra')
work=root/'work'/'route-qa'
assert work.resolve()==work and work.is_dir()
now=datetime.now(timezone.utc)
t0=now-timedelta(minutes=5)
stamp=now-timedelta(minutes=8)
tag={'name':s.REGIONAL_TAG,'properties':{'region':s.REGION,'systemService':'AzureStorage','addressPrefixes':['57.150.58.0/23','2603:1030:e02:2::/64']}}
base={'schema':1,'source':s.SOURCE,'subscription_id':s.SUBSCRIPTION,'max_age_seconds':s.MAX_AGE_SECONDS,'checked_at_utc':stamp.isoformat(),'arm_response_sha256':'a'*64,'tag':tag}
counts={}
def inc(k): counts[k]=counts.get(k,0)+1
def rejects(fn):
    try:fn()
    except (ValueError, OSError, KeyError):inc('rejections')
    else: raise AssertionError('unexpected success')
with TemporaryDirectory(dir=work,prefix='test-tag-cache-') as tmp:
    here=Path(tmp).resolve()
    assert here.parent==work
    def save(obj):
        raw=(json.dumps(obj,sort_keys=True,indent=2)+'\n').encode(); pin=hashlib.sha256(raw).hexdigest()
        (here/f'service-tag-{pin}.json').write_bytes(raw)
        return pin
    with patch.object(s,'checked_work',return_value=here), patch.object(s.subprocess,'run',side_effect=AssertionError('no network commands')), patch.object(s.http.client,'HTTPSConnection',side_effect=AssertionError('no HTTP network')):
        pin=save(base); assert s.read_cache(pin,now=now,start_utc=t0.isoformat())==base;inc('accepted')
        for dt in [stamp+timedelta(seconds=s.MAX_AGE_SECONDS+1),stamp-timedelta(microseconds=1)]:
            rejects(lambda: s.read_cache(pin,now=dt))
        rejects(lambda: s.read_cache(pin,now=now,start_utc=(stamp-timedelta(microseconds=1)).isoformat()))
        rejects(lambda: s.read_cache('../bogus',now=now))
        for key, val in [('schema',2),('source','https://example.invalid/'),('subscription_id','another-id'),('max_age_seconds',s.MAX_AGE_SECONDS+1),('arm_response_sha256','g'*64),('checked_at_utc',stamp.replace(tzinfo=None).isoformat()),('checked_at_utc','never')]:
            bad=deepcopy(base); bad[key]=val; invalid=save(bad); rejects(lambda:s.read_cache(invalid,now=now))
        buf=(here/f'service-tag-{pin}.json').read_bytes()
        (here/f'service-tag-{pin}.json').write_bytes(buf+b' ');rejects(lambda:s.read_cache(pin,now=now))
        (here/f'service-tag-{pin}.json').unlink();(here/f'service-tag-{pin}.json').symlink_to((here/'impersonator.json').name);(here/'impersonator.json').write_bytes(buf);rejects(lambda:s.read_cache(pin,now=now))
    assert s.retry_seconds(429,{'Retry-After':'420'},'',now)>=425;inc('retry_accepted')
    assert s.retry_seconds(503,{'x-ms-retry-after-ms':'450000'},'RetryableErrorDueToTooManyCallsToThisOperation',now)>=455;inc('retry_accepted')
    assert s.retry_seconds(429,{},'should be retried in 11 minutes',now)>=665;inc('retry_accepted')
    assert s.retry_seconds(400,{},'BadRequest',now) is None;inc('retry_accepted')
print(json.dumps({'tag_cache_qa':counts,'test_artifacts_retained':0,'authenticated_network_calls':0}))
